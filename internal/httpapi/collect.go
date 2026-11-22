// 本文件是被动收集的**读侧**：状态与证书下载。写动作在 collect_write.go。
//
// # 为什么读侧与写侧分文件
//
// internal/httpapi/reads_test.go 有一条守卫：读侧文件里不许出现任何会写库的调用。一个文件里
// 同时放 GET 与写端点，那条守卫就只能对整份文件弃权（projectcreate.go / kb_dict_write.go 都是
// 为了这件事拆出来的）。所以"看状态"和"开代理"从一开始就不在同一个文件里。
package httpapi

import (
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/collect"
)

// collectState 是进程级的采集状态。同一时刻最多一个监听器（spec P4）。
type collectState struct {
	mu    sync.Mutex
	proxy *collect.Proxy
}

// collectCADir 是 CA 的存放位置：`<data>/ca/`。
//
// 与 `<data>/kb/` 平级而不是塞进 kb：CA 不是知识，它属于这台机器的运行配置，
// 清空知识库不该顺手让用户的证书失效。
func (s *Server) collectCADir() string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, "ca")
}

// openCollectCA 加载（必要时生成）CA。它只在用户真的要用代理时才调用：
// 一个从不使用被动收集的用户不该在数据目录里凭空多出一张能签任意域名的私钥。
func (s *Server) openCollectCA() (*collect.CA, error) {
	dir := s.collectCADir()
	if dir == "" {
		return nil, errors.New("没有数据目录，无法生成证书")
	}
	ca, _, err := collect.OpenCA(dir)
	if err != nil {
		return nil, err
	}
	return ca, nil
}

// collectStatusResponse 是 GET /api/collect/status 的形状（spec §3.1）。
type collectStatusResponse struct {
	Running     bool             `json:"running"`
	Listen      string           `json:"listen"`
	ProjectID   int64            `json:"project_id"`
	ProjectName string           `json:"project_name"`
	StartedAt   string           `json:"started_at"`
	Stats       collect.Snapshot `json:"stats"`
	CA          *collectCAReport `json:"ca"`
}

// collectCAReport 把 CA 的事实与"装没装"的结论放在一起。
//
// `install_state` 是**三态**（installed / missing / unknown）：注册表读不动时给 unknown，
// 绝不把"读失败"说成"没装"——那会让用户去重装一张已经存在的证书。
type collectCAReport struct {
	Present     bool   `json:"present"`
	Subject     string `json:"subject"`
	CommonName  string `json:"common_name"`
	Fingerprint string `json:"fingerprint_sha1"`
	NotAfter    string `json:"not_after"`
	Path        string `json:"path"`
	collect.CertState
}

func (s *Server) handleCollectStatus(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	s.collect.mu.Lock()
	p := s.collect.proxy
	s.collect.mu.Unlock()

	out := collectStatusResponse{CA: s.collectCAReport()}
	if p != nil {
		out.Running = true
		out.Listen = p.Addr()
		out.ProjectID = p.ProjectID()
		out.StartedAt = p.StartedAt().Format(time.RFC3339)
		out.Stats = p.Snapshot()
		if name, err := s.registry.ProjectName(p.ProjectID()); err == nil {
			out.ProjectName = name
		}
	}
	noStore(w)
	writeJSON(w, out)
}

// collectCAReport 报告证书情况；还没生成时 present=false 并说明什么时候会生成。
//
// 它**不生成** CA，用的是 OpenCAExisting：这条路径由 GET /api/collect/status 与证书接口调用，
// 而 GET 不该在磁盘上留下一张能签任意域名的私钥。生成发生在用户第一次点"开启"时
// （collect_write.go 的 handleCollectStart → openCollectCA）。
func (s *Server) collectCAReport() *collectCAReport {
	dir := s.collectCADir()
	if dir == "" {
		return &collectCAReport{Present: false, CertState: collect.CertState{
			State: "unknown",
			Why:   "没有数据目录，读不到本地 CA",
		}}
	}
	ca, ok, err := collect.OpenCAExisting(dir)
	if err != nil {
		return &collectCAReport{Present: false, CertState: collect.CertState{
			State: "unknown",
			Why:   "读不到本地 CA：" + err.Error(),
		}}
	}
	if !ok {
		return &collectCAReport{Present: false, CertState: collect.CertState{
			State: "missing",
			Why:   "还没有生成证书：第一次开启被动收集时生成，之后一直复用同一张",
		}}
	}
	fp := ca.FingerprintSHA1()
	return &collectCAReport{
		Present:     true,
		Subject:     ca.Subject(),
		CommonName:  ca.CommonName(),
		Fingerprint: fp,
		NotAfter:    ca.NotAfter().Format(time.RFC3339),
		Path:        ca.CertPath(),
		CertState:   collect.DetectCert(fp),
	}
}

// handleCollectCAFile 让用户下载 ca.crt 去装到手机/浏览器里。
func (s *Server) handleCollectCAFile(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	ca, err := s.openCollectCA()
	if err != nil {
		writeErr(w, http.StatusNotFound, "还没有证书："+err.Error())
		return
	}
	pem := ca.CertPEM()
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="vhk-ca.crt"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(pem)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(pem)
}
