// 本文件是**项目删除侧**：DELETE /api/projects/{id}。
//
// 删除是真删：关闭该项目库的句柄 → 删掉它的数据库文件（含 -wal/-shm/-journal）→ 从注册表
// 删掉那一行。它不是"标记为已删除"：用户要的是磁盘上那个文件不再存在，而一个标记位会让
// "删了"与"还在"同时为真。
//
// # 二次确认
//
// body 是 {"confirm":"<项目名>"}，名字对不上就是 400。这是**机器可验证**的确认：一个只会
// 点按钮的客户端没法"确认"，而一个脚本必须先把项目名读出来才能删。名字不匹配不是"少了一
// 个参数"，而是"你要删的不是你以为的那个"——所以它和"项目不存在"（404）分开说。
//
// # 路径边界
//
// 文件路径只来自注册表里该项目自己的 db_path，且必须落在数据目录内、形状必须是本布局写过的
// 两种（<data>/vh.db 或 <data>/projects/<id>.db）。任何越界都在**删任何东西之前**拒绝
// （store.ErrProjectPathRefused → 500，响应里带着拒绝原因）：一个被外部改过的注册表不能
// 借这个接口删掉数据目录里的其它文件。
package httpapi

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// deleteProjectInput 是 DELETE 的请求体。Confirm 用指针是为了把"没有这个字段"与"给了空串"
// 都说成 400，而不是让一个空串看起来像一次合法的确认。
type deleteProjectInput struct {
	Confirm *string `json:"confirm"`
}

// deleteProjectResponse 是删除成功的响应。带 id 与 name：删掉之后再去 GET 列表已经看不到
// 这一项，响应里留着它，脚本才能把"我删的是哪一个"记进日志。
type deleteProjectResponse struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
}

// handleDeleteProject 删除一个项目；body 的 confirm 必须是这个项目当前的名字。
//
// 状态码：
//   - 400：confirm 缺失/为空，或者与项目名不匹配（ErrProjectConfirmMismatch）；
//   - 404：id 对应的项目不存在（ErrProjectNotFound）；
//   - 500：注册表/文件系统出错，或者 db_path 越界被拒绝（ErrProjectPathRefused，响应里的
//     错误文本就是拒绝原因）。500 是刻意的：这不是调用方传错了什么，而是服务端发现自己的
//     数据不可信，因此什么都没删。
func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodDelete {
		writeErr(w, http.StatusMethodNotAllowed, "DELETE only")
		return
	}
	projectID, err := projectIDFromPath(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var in deleteProjectInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Confirm == nil || *in.Confirm == "" {
		writeErr(w, http.StatusBadRequest,
			`DELETE needs {"confirm":"<the project name>"}: a deletion is irreversible, so it has to name its target`)
		return
	}
	if err := s.registry.DeleteProject(projectID, *in.Confirm); err != nil {
		switch {
		case errors.Is(err, store.ErrProjectConfirmMismatch):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, store.ErrProjectNotFound):
			writeErr(w, http.StatusNotFound, err.Error())
		case errors.Is(err, store.ErrProjectDBBusy):
			// 原始错误链（Windows 的 "The process cannot access the file..."、具体路径、
			// 重试次数）只进服务端日志；JSON 里给用户一句能行动的中文。
			log.Printf("delete project %d (%q): %v", projectID, *in.Confirm, err)
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf(
				"无法删除项目「%s」的库文件：文件仍被占用。请重试；若持续失败，请关闭正在使用该库的操作后重试。",
				*in.Confirm))
		default:
			// 包括 ErrProjectPathRefused（越界）：500 且原样给出拒绝原因，让操作者看见
			// "哪个路径被拒、为什么"。这一层不改写它。
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, deleteProjectResponse{ID: projectID, Name: *in.Confirm, Deleted: true})
}
