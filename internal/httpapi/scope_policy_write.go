// 本文件是目标范围的**写侧**：保存策略。读侧与执行点在 scope_policy.go。
//
// # 为什么保存要先整份校验
//
// 保存是用户的动作：他按下按钮的那一刻，应该就知道"第 3 条写错了"。而读取路径上的策略是
// "坏一条丢一条、其余照常生效"（见 internal/scope 的 Parse）——那是对既有配置的宽容，
// 不是对新输入的宽容。两者如果反过来，用户会以为存进去了。
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/scope"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

type scopePolicySaveInput struct {
	ProjectID int64        `json:"project_id"`
	Policy    scope.Policy `json:"policy"`
}

func (s *Server) handleScopePolicySave(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in scopePolicySaveInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON："+err.Error())
		return
	}
	if in.ProjectID == 0 {
		writeErr(w, http.StatusBadRequest, "必须指定 project_id：范围属于某个项目")
		return
	}

	// 归一化 + 校验：任何一条规则写错都拒绝整份保存（与读取时的"坏一条丢一条"相反）。
	encoded, err := in.Policy.Encode()
	if err != nil {
		// 422 而不是 400：报文本身是合法 JSON，是里面的规则写错了。400 会让用户去查 JSON 语法。
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	db, release, err := s.registry.AcquireProjectDB(in.ProjectID)
	if err != nil {
		if errors.Is(err, store.ErrProjectNotFound) {
			writeErr(w, http.StatusNotFound, "项目不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "打开项目库失败："+err.Error())
		return
	}
	defer release()

	if err := store.SaveProjectScopeJSON(db, in.ProjectID, encoded); err != nil {
		if errors.Is(err, store.ErrProjectNotFound) {
			writeErr(w, http.StatusNotFound, "项目不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 回读一次：保存成功但读回来不一样（例如被别处覆盖）必须当场暴露，而不是等用户
	// 下次打开页面才发现。
	back, err := store.LoadProjectScopeJSON(db, in.ProjectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "保存后回读失败："+err.Error())
		return
	}
	if back != encoded {
		writeErr(w, http.StatusConflict, "保存后回读的内容与写入的不一致（可能有别处同时在写这个项目）")
		return
	}
	policy, warnings, err := scope.Parse([]byte(back))
	if err != nil {
		warnings = append(warnings, "回读解析失败："+err.Error())
	}
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, map[string]any{
		"project_id": in.ProjectID,
		"policy":     policy,
		"raw":        back,
		"warnings":   warnings,
		"kinds":      scope.Kinds,
	})
}
