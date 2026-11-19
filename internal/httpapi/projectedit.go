// 本文件是**项目写侧**：PATCH /api/projects/{id}（编辑名称 / 备注）。
//
// 它单独一个文件，理由与 projectcreate.go 相同：读侧文件要被"不许写库"的守卫逐行扫，
// 写端点住在自己的文件里，那条守卫就不需要对整份文件弃权。
//
// 合并语义是**只改传了的字段**：
//   - 字段不出现 → 保持原值；
//   - name 出现且为空串（或全空白）→ 400。
//
// `authorized_until` 已随"项目授权到期"整体移除；再传它是未知字段（400），而不是静默忽略。
//
// 重名是 409（与新建同一条规则、同一个措辞），不静默改名：改名会悄悄破坏按名字引用的
// 链接、报告与人的记忆，而 API 返回的却是一个 200。
package httpapi

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// updateProjectInput 是 PATCH /api/projects/{id} 的请求体。Name / Notes 用指针：nil =
// 这次没有改它；没给的字段保持原值。
type updateProjectInput struct {
	Name  *string `json:"name"`
	Notes *string `json:"notes"`
}

// handleUpdateProject 只改传了的字段，返回更新后的项目对象（与 GET /api/projects 的一项同形）。
func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPatch {
		writeErr(w, http.StatusMethodNotAllowed, "PATCH only")
		return
	}
	projectID, err := projectIDFromPath(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var in updateProjectInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	patch := store.ProjectPatch{Name: in.Name, Notes: in.Notes}
	updated, err := s.registry.UpdateProject(projectID, patch)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrProjectNameRequired):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, store.ErrProjectNameTaken):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, store.ErrProjectNotFound):
			writeErr(w, http.StatusNotFound, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, updated)
}

// projectIDFromPath 解析 /api/projects/{id} 的 {id}。非正整数是 400（调用方传错），
// "这个项目不存在"由各 handler 在查注册表之后回答 404——两件事不能混成一个。
func projectIDFromPath(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("project id must be a positive integer, got " + strconv.Quote(raw))
	}
	return id, nil
}
