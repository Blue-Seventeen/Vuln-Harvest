// 本文件是字典导入的**写侧**：POST /api/kb/dict/preview 与 POST /api/kb/dict/import。
//
// # 为什么单独一个文件
//
// internal/httpapi/reads_test.go 逐行扫"读侧文件"的源码，拒绝任何写库入口。kb_dict.go 是
// 纯读（值列表、值详情），所以它在读侧清单上；本文件会写 dictionary.db，刻意不进去——同一个
// 文件里有 GET 与 POST，那条守卫就只能对整份文件弃权，于是下一次有人往 GET 里加一句写库，守卫是绿的。
//
// # 两次调用而不是一次
//
// 归一化会改变字节（GBK → UTF-8、CRLF → LF），并在失败时拒绝。让"预览"与"写盘"是两个显式
// 的调用，作者就有机会在看到"我以为 2000 条，其实 40 条"时停手。写盘带 expected_values_sha256，
// 预览与写盘之间文件被改过时拒绝（不是"写最新的"——那会让入库内容与作者确认的内容不一致）。
//
// # v4：输入是一个**值文件路径**，不是条目标题
//
// 字典库没有条目了（spec §17.5 J）：导入 = 选一个文件 → 给它打分类/标签 → 倒进池。
// 路径由调用方给（页面从文件选择器里取），但**必须相对 KB 根**：`ResolveKBRootPath` 挡住
// `../` 与绝对路径，所以这个端点不能被用来读任意文件。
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
type dictPreviewInput struct {
	// File 是**相对 KB 根**的值文件路径，如 `dictionaries/dirsearch/values.txt`。
	File string `json:"file"`
	// Categories 会**改变预览结果**：归到路径类的那批值要去掉前导斜杠（spec §17.5 Q）。
	//
	// 它原先不在预览里（"分类是写下去的参数，预览不写盘就不该接受"）。分类能改值之后，
	// 那条理由不成立了：不带分类的预览会显示一批**不会被入库的样子**，作者核对的是错的东西。
	Categories []string `json:"categories"`
}

// dictImportInput 是 POST /api/kb/dict/import 的请求体。
type dictImportInput struct {
	File string `json:"file"`
	// ExpectedValuesSHA256 是预览时给出的哈希；给了就必须一致。空表示"不校验"（脚本化导入）。
	ExpectedValuesSHA256 string `json:"expected_values_sha256"`
	// Categories / Tags 打给这批值（只增不减）。这是"这组值什么时候用"的唯一表达方式——
	// 字典库没有条目，所以分类与标签必须在导入时就带上，否则倒进池的值就是一盘散沙。
	Categories []string `json:"categories"`
	Tags       []string `json:"tags"`
}

// normaliseImportPath 把调用方给的路径规整成"相对 KB 根的斜杠路径"，并挡掉越界。
//
// 规整而不是直接拒：用户从资源管理器拿到的路径可能是反斜杠的（`dictionaries\x\values.txt`），
// 直接拒会让他以为"这个文件不能导"。但**不解析**成绝对路径再转相对——那会让 `../` 看起来
// 合法。规则很简单：必须是相对路径，且 ResolveKBRootPath 认它。
func normaliseImportPath(root, raw string) (string, error) {
	rel := strings.TrimSpace(raw)
	if rel == "" {
		return "", errors.New("缺少 file（相对知识库目录的值文件路径）")
	}
	rel = filepath.ToSlash(rel)
	rel = strings.TrimPrefix(rel, "./")
	if filepath.IsAbs(rel) || (len(rel) > 1 && rel[1] == ':') {
		return "", errors.New("file 必须是相对知识库目录的路径，不能是绝对路径：" + rel)
	}
	if _, err := kb.ResolveKBRootPath(root, rel); err != nil {
		return "", err
	}
	return rel, nil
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
	root := s.kbRoot()
	if root == "" {
		writeErr(w, http.StatusInternalServerError, "没有数据目录")
		return
	}
	rel, err := normaliseImportPath(root, in.File)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	// dictDBIfPresent：预览是纯读，不能因为它把 dictionary.db 建出来。
	db, dbErr := s.dictDBIfPresent()
	if dbErr == nil && db != nil {
		defer db.Close()
	}
	preview, err := kb.PreviewImport(root, rel, nonNilStrings(in.Categories), db)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	noStore(w)
	writeJSON(w, preview)
}

// handleKbDictImport 归一化并写进 dictionary.db。
//
// 状态码分工（页面据此决定是"改地址"还是"重试"）：
//   - 400：请求形状不对（body 不是 JSON）；
//   - 409：文件在预览与写盘之间变了（**不是** 400：调用方没错，是文件变了）；
//   - 422：文件本身不能用（解不开、没有值、超限、路径越界）——这是数据问题，重试没用；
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
	root := s.kbRoot()
	if root == "" {
		writeErr(w, http.StatusInternalServerError, "没有数据目录")
		return
	}
	rel, err := normaliseImportPath(root, in.File)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	raw, full, err := kb.LoadValuesFile(root, rel)
	if err != nil {
		if errors.Is(err, kb.ErrPathEscape) {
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

	res, err := kb.ApplyImport(r.Context(), db, rel, raw, in.ExpectedValuesSHA256, in.Categories, in.Tags)
	if err != nil {
		var invalid *kb.DictInvalidError
		switch {
		case strings.Contains(err.Error(), "changed between preview and import"):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, kb.ErrUndecodable),
			errors.Is(err, kb.ErrNoValues),
			errors.Is(err, kb.ErrTooLarge),
			// 分类不在封闭词表里 / 路径类的值去掉斜杠之后为空：都是"这份数据本身不能用"，
			// 重试没用，改数据才有用。原先落到 default 的 500，页面会把它当成"服务器出错"
			// 而给出"重试"的暗示——那是在骗人。
			errors.Is(err, kb.ErrPathValueEmpty):
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
		case errors.As(err, &invalid):
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	// 把"写的是哪个文件"带上：读者需要确认这次真的写的是它想写的那一个。
	writeJSONStatus(w, http.StatusOK, struct {
		File       string   `json:"file"`
		Categories []string `json:"applied_categories"`
		*kb.ImportResult
	}{
		File:         filepath.ToSlash(full),
		Categories:   nonNilStrings(in.Categories),
		ImportResult: res,
	})
}

// nonNilStrings 保证页面拿到的是数组而不是 null（JS 里 for...of null 会炸）。
func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
