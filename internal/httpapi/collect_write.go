// 本文件是被动收集的**写侧**：开、关、装证书、卸证书，以及"抓到的字节怎么入库"。
//
// # 为什么入库不在这里自己写 SQL
//
// 与"用户手工粘贴一个包"走完全同一条路（pipeline.Ingest）。这条纪律在 spec 里是 I1：
// 任何输入都必须变成请求记录，且只有一份实现。代理要是自己 INSERT，去重键、证据校验、
// 批次归属就会各有一份，迟早对不上。
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/collect"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

type collectStartInput struct {
	ProjectID int64  `json:"project_id"`
	Addr      string `json:"addr"`
	LAN       bool   `json:"lan"`
}

func (s *Server) handleCollectStart(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in collectStartInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON："+err.Error())
		return
	}
	if in.ProjectID == 0 {
		writeErr(w, http.StatusBadRequest, "必须指定 project_id：被动收集要绑一个项目")
		return
	}
	// 项目必须存在。一个手误的 id 不许被悄悄折成默认项目（与 pipeline.Ingest 同一条规矩）。
	if _, err := s.registry.ProjectName(in.ProjectID); err != nil {
		if errors.Is(err, store.ErrProjectNotFound) {
			writeErr(w, http.StatusNotFound, "项目不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "读取项目失败："+err.Error())
		return
	}
	ca, err := s.openCollectCA()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "证书不可用，代理无法启动："+err.Error())
		return
	}

	s.collect.mu.Lock()
	defer s.collect.mu.Unlock()
	if s.collect.proxy != nil {
		writeErr(w, http.StatusConflict, "已经在运行了：先停止再改地址或项目")
		return
	}
	pid := in.ProjectID
	p, err := collect.Start(context.Background(), collect.Config{
		Addr:      in.Addr,
		ProjectID: pid,
		LAN:       in.LAN,
		// 目标范围的第一个执行点：不在范围内的请求**发不出去**。
		// 第二个执行点在 pipeline.Ingest（粘贴导入与 MCP 也走那条），两处共用同一份策略。
		Gate: projectGate{s: s, projectID: pid},
	}, ca, collectSink{s: s, projectID: pid})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.collect.proxy = p
	writeJSONStatus(w, http.StatusCreated, map[string]any{
		"running":    true,
		"listen":     p.Addr(),
		"project_id": pid,
		"lan":        in.LAN,
	})
}

func (s *Server) handleCollectStop(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	s.collect.mu.Lock()
	p := s.collect.proxy
	s.collect.proxy = nil
	s.collect.mu.Unlock()
	if p == nil {
		writeErr(w, http.StatusConflict, "没有在运行")
		return
	}
	if err := p.Stop(); err != nil {
		writeErr(w, http.StatusInternalServerError, "停止失败："+err.Error())
		return
	}
	writeJSON(w, map[string]any{"running": false})
}

func (s *Server) handleCollectCAInstall(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	ca, err := s.openCollectCA()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := collect.InstallUserRoot(ca.CertPath()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, s.collectCAReport())
}

func (s *Server) handleCollectCAUninstall(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	ca, err := s.openCollectCA()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	fp := ca.FingerprintSHA1()
	if st := collect.DetectCert(fp); st.State == "missing" {
		writeErr(w, http.StatusNotFound, "当前用户与本机的根证书存储里都没有这张证书")
		return
	}
	// 只删当前用户那一份：本机（所有用户）那一份要管理员权限，且可能是别人装的。
	if err := collect.UninstallUserRoot(fp); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, s.collectCAReport())
}

// collectSink 把一次抓包交给 pipeline.Ingest —— 与"用户手工粘贴一个包"完全同一条路。
//
// 这是 spec 不变式 I1 在被动收集这一侧的落点：collect 包不认识数据库，也不认识项目；
// 它只会说"我抓到了这些字节"。
type collectSink struct {
	s         *Server
	projectID int64
}

func (cs collectSink) Capture(ctx context.Context, c collect.Capture) error {
	db, release, err := cs.s.registry.AcquireProjectDB(cs.projectID)
	if err != nil {
		return err
	}
	defer release()

	status := c.Status
	// 响应走 _b64 通道：文本通道在到达服务端之前已经过一次 UTF-8 解码，非 UTF-8 的字节
	// 会被换成 U+FFFD（见 pipeline.IngestInput 的说明）。抓包必须逐字节保真。
	headers := base64.StdEncoding.EncodeToString(c.RespHeaders)
	body := base64.StdEncoding.EncodeToString(c.RespBody)
	_, err = pipeline.Ingest(db, pipeline.IngestInput{
		Raw: string(c.RequestRaw),
		// 我们入库的是 origin-form（`GET /path`），报文里没有 scheme——不显式声明的话，
		// `http://example.com/` 与 `https://example.com/` 会被当成同一条合并（实测 hits 从
		// 2 涨到 5 而记录只有一条）。scheme 是去重键的一部分，必须传。
		Scheme:         c.Scheme,
		Source:         "proxy",
		ProjectID:      cs.projectID,
		RespStatus:     &status,
		RespHeadersB64: &headers,
		RespBodyB64:    &body,
	})
	return err
}
