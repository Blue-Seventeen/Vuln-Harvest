// 本文件是**项目读侧**：GET /api/projects，项目管理页那张卡片列表的唯一数据来源。
//
// 它与这份文件旁边的 projectcreate.go 是刻意的两个文件：读侧要被
// TestReadSideCannotWriteToTheDatabase 逐行扫（不许有 Exec、不许碰写库入口），写侧则是
// 这一层唯一会建行的端点。混在一个文件里，那条守卫就只能对一个文件整体弃权——而"读端点
// 不许写库"正是它存在的理由。
//
// 这里没有任何整形：卡片上的每个数字（批次数 / 请求数 / 发现数 / 最后活动）由
// store.LoadProjectSummaries 一条 SQL 算完，授权天数由 store.ReadAuthorization 折好。
// 这一层只决定状态码与 JSON 外壳。
package httpapi

import (
	"net/http"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// projectListResponse 是 GET /api/projects 的响应形状。
//
// 包一层 {"items": [...]} 而不是直接一个数组：以后要加"按名字排序/包含已归档"这类参数时，
// 响应有地方放元信息；而数组形式的 API 只有"加一个顶层键就破坏所有调用方"这一条演化路径。
// 空集合编成 []（store.LoadProjectSummaries 返回非 nil 空切片），不是 null。
type projectListResponse struct {
	Items []store.ProjectSummary `json:"items"`
}

// handleProjects 列出全部项目及其卡片读数。只读。
//
// 参数一个也没有：项目管理页要的是"全部项目"，按项目过滤的项目列表是同一个集合的子集，
// 而多一个参数就多一个"页面上显示的和 API 说的是两件事"的机会。
func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	items, err := store.LoadProjectSummaries(s.db, time.Now())
	if err != nil {
		// 真正的读故障（库读不动）是 500。**一条坏的 scope_json 不是这类**：它只让那一张卡片
		// 的授权格显示"读不动"（见 ProjectSummary.ScopeWarning），项目管理页——应用首页——
		// 照常打开。把首页折成 500 会让一个历史坏数据变成一次"应用坏了"。
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, projectListResponse{Items: items})
}
