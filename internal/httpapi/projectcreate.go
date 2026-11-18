// 本文件是**项目写侧**：POST /api/projects。它是 httpapi 这一层唯一会建库行的端点。
//
// 为什么单独一个文件（而不是塞进读侧的 projects.go）：internal/httpapi/reads_test.go 逐行扫
// "读侧文件"的源码，拒绝任何 Exec / 写库的 store 入口。一个文件里同时放着 GET 与 POST，
// 那条守卫就只能对整份文件弃权——于是下一次有人往 GET 里加一句写库，守卫是绿的。
//
// 校验分三层，各自说清自己的那件事：
//   - 这一层：HTTP 形状（只收 POST、只收这个结构、未知字段是 400）；
//   - store.CreateProject：名称非空、重名拒绝、日期格式（ErrProjectNameRequired /
//     ErrProjectNameTaken / ErrProjectDateInvalid）；
//   - schema_v2.sql 的 project_name_must_be_unique_insert 触发器：绕过上面两层直接 INSERT
//     的写入（这是第二道，不是第一道）。
package httpapi

import (
	"errors"
	"io"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// createProjectInput 是 POST /api/projects 的请求体。
//
// 三个字段都是**字符串**而不是指针：这个端点没有"省略 = 保留旧值"的合并语义（每次调用都是
// 新建一行），所以"没给"就等于"空"这一件事，用不着那套三态区分（对比 IngestInput 的响应证据）。
//
// AuthorizedUntil 是 YYYY-MM-DD 或者空串（空串 = 这个项目还没有授权信息，落成 scope_json='{}'）。
// Notes 是自由文本。
type createProjectInput struct {
	Name            string `json:"name"`
	AuthorizedUntil string `json:"authorized_until"`
	Notes           string `json:"notes"`
}

// handleCreateProject 建一个项目并返回它的卡片读数（与 GET /api/projects 的一项同形，201）。
//
// 三种失败各有状态码，措辞不重复：
//   - 名称空 / 日期格式不对 → 400（调用方传错）；
//   - 重名 → 409（冲突，而不是"另一个 400"：这不是语法错误，是这个库里已经有这个东西）；
//   - 其余 → 500。
//
// **重名不会被静默改名**：自动改成「甲方 (2)」会让操作者以为自己正在往「甲方」里导数据。
func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in createProjectInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := store.CreateProject(s.db, in.Name, in.AuthorizedUntil, in.Notes)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrProjectNameRequired), errors.Is(err, store.ErrProjectDateInvalid):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, store.ErrProjectNameTaken):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSONStatus(w, http.StatusCreated, created)
}
