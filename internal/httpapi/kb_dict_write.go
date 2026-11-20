// 本文件是字典导入的**写侧**：POST /api/kb/dict/preview 与 POST /api/kb/dict/import。
//
// # 为什么单独一个文件
//
// internal/httpapi/reads_test.go 逐行扫"读侧文件"的源码，拒绝任何写库入口。kb_dict.go 是
// 纯读（值列表、值详情），所以它在读侧清单上；本文件会写 kb.db，刻意不进去——同一个文件里
// 有 GET 与 POST，那条守卫就只能对整份文件弃权，于是下一次有人往 GET 里加一句写库，守卫是绿的。
//
// # 两次调用而不是一次
//
// 归一化会改变字节（GBK → UTF-8、CRLF → LF），并在失败时拒绝。让"预览"与"写盘"是两个显式
// 的调用，作者就有机会在看到"我以为 2000 条，其实 40 条"时停手。写盘带 expected_values_sha256，
// 预览与写盘之间文件被改过时拒绝（不是"写最新的"——那会让入库内容与作者确认的内容不一致）。
package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
)

// dictDB 打开字典库（必要时创建）。**只给写端点用**：导入与值级编辑是唯一允许建库的路径。
func (s *Server) dictDB(ctx context.Context) (*kb.DictDB, error) {
	root := s.kbRoot()
	if root == "" {
		return nil, errors.New("没有数据目录")
	}
	db, err := kb.OpenDictDB(kb.DictDBPath(root))
	if err != nil {
		return nil, err
	}
	return db, nil
}

// dictPreviewInput 是 POST /api/kb/dict/preview 的请求体。
//
// EntryID 是**唯一的输入**：值文件路径从条目头里读（`values_file`），不由调用方指定。
// 让调用方指定路径等于把"任意文件读取"做成一个公开端点——`ResolveKBRootPath` 会挡越界，
// 但根本不需要走到那一步：条目头里已经有它。
type dictPreviewInput struct {
	EntryID string `json:"entry_id"`
}

// dictImportInput 是 POST /api/kb/dict/import 的请求体。
type dictImportInput struct {
	EntryID string `json:"entry_id"`
	// ExpectedValuesSHA256 是预览时给出的哈希；给了就必须一致。空表示"不校验"（脚本化导入）。
	ExpectedValuesSHA256 string `json:"expected_values_sha256"`
}

// handleKbDictPreview 返回预览，**不写任何东西**。
func (s *Server) handleKbDictPreview(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in dictPreviewInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	entryID := strings.TrimSpace(in.EntryID)
	if entryID == "" {
		writeErr(w, http.StatusBadRequest, "缺少 entry_id")
		return
	}
	root := s.kbRoot()
	if root == "" {
		writeErr(w, http.StatusInternalServerError, "没有数据目录")
		return
	}

	entry := kb.ScanRoot(root).Find(entryID)
	if entry == nil {
		writeErr(w, http.StatusNotFound, "没有这条字典："+entryID)
		return
	}
	if entry.Kind != "dictionary" {
		writeErr(w, http.StatusBadRequest, entryID+" 不是字典（kind="+entry.Kind+"）")
		return
	}

	// dictDBIfPresent：预览是纯读，不能因为它把 kb.db 建出来。
	db, dbErr := s.dictDBIfPresent()
	if dbErr == nil && db != nil {
		defer db.Close()
	}
	preview, err := kb.PreviewImport(root, entryID, entry.StringField("values_file"), db)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	noStore(w)
	writeJSON(w, preview)
}

// handleKbDictImport 归一化并写进 kb.db。
//
// 状态码分工（页面据此决定是"改地址"还是"重试"）：
//   - 400：请求形状不对（缺 entry_id、body 不是 JSON）；
//   - 404：没有这个条目；
//   - 409：文件在预览与写盘之间变了（**不是** 400：调用方没错，是文件变了）；
//   - 422：文件本身不能用（解不开、没有值、超限）——这是数据问题，重试没用；
//   - 500：库打不开、写失败。
func (s *Server) handleKbDictImport(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in dictImportInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	entryID := strings.TrimSpace(in.EntryID)
	if entryID == "" {
		writeErr(w, http.StatusBadRequest, "缺少 entry_id")
		return
	}
	root := s.kbRoot()
	if root == "" {
		writeErr(w, http.StatusInternalServerError, "没有数据目录")
		return
	}
	entry := kb.ScanRoot(root).Find(entryID)
	if entry == nil {
		writeErr(w, http.StatusNotFound, "没有这条字典："+entryID)
		return
	}
	if entry.Kind != "dictionary" {
		writeErr(w, http.StatusBadRequest, entryID+" 不是字典（kind="+entry.Kind+"）")
		return
	}

	raw, full, err := kb.LoadValuesFile(root, entry.StringField("values_file"))
	if err != nil {
		if errors.Is(err, kb.ErrPathEscape) {
			// 路径越界是条目文件写错了，不是服务器坏了：422。
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeErr(w, http.StatusUnprocessableEntity, "值文件读不到："+err.Error())
		return
	}

	db, err := s.dictDB(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "字典库打不开："+err.Error())
		return
	}
	defer db.Close()

	res, err := kb.ApplyImport(r.Context(), db, entryID, raw, in.ExpectedValuesSHA256)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "changed between preview and import"):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, kb.ErrUndecodable),
			errors.Is(err, kb.ErrNoValues),
			errors.Is(err, kb.ErrTooLarge):
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	// 把"写的是哪个文件"带上：同一份字典可能有多个 values_file（历史上改过名），
	// 读者需要确认这次真的写的是它想写的那一个。
	writeJSONStatus(w, http.StatusOK, struct {
		EntryID string `json:"entry_id"`
		File    string `json:"file"`
		*kb.ImportResult
	}{EntryID: entryID, File: filepath.ToSlash(full), ImportResult: res})
}
