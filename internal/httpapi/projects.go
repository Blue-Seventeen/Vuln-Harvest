// 本文件是**项目读侧**：GET /api/projects，项目管理页那张卡片列表的唯一数据来源。
//
// 它与这份文件旁边的 projectcreate.go / projectedit.go / projectdelete.go 是刻意的分开：
// 读侧要被 TestReadSideCannotWriteToTheDatabase 逐行扫（不许有 Exec、不许碰写库入口），
// 写侧则是这一层会建行/改行/删行的端点。混在一个文件里，那条守卫就只能对一个文件整体
// 弃权——而"读端点不许写库"正是它存在的理由。
//
// 多库布局之后，卡片上的每个数字各有来源，而且这个来源是**逐项说清**的：
//   - id/name/notes/status/authorized_until/created_at 来自注册表（projects.db）；
//   - run_count/request_count/finding_count/last_activity 来自**各自的项目库**；
//   - db_path/size_bytes 是那个项目库文件的绝对路径与实测字节数。
//
// 这里没有任何整形：拼接由 store.Registry.LoadProjectSummaries 一处完成，这一层只决定
// 状态码与 JSON 外壳。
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
// 空集合编成 []（store.Registry.LoadProjectSummaries 返回非 nil 空切片），不是 null。
type projectListResponse struct {
	Items []store.ProjectSummary `json:"items"`
}

// handleProjects 列出全部项目及其卡片读数。只读。
//
// 参数一个也没有：项目管理页要的是"全部项目"，按项目过滤的项目列表是同一个集合的子集，
// 而多一个参数就多一个"页面上显示的和 API 说的是两件事"的机会。
//
// 一项坏数据（例如注册表里 authorized_until 被外部改成坏日期）不会让首页 500：它只让那一张
// 卡片的授权格显示"读不动"（见 ProjectSummary.ScopeWarning）。真正的读故障（注册表或某个
// 项目库读不动）才是 500——那种事需要被看见，而不是被折成一张空卡片。
func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	items, err := s.registry.LoadProjectSummaries(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, projectListResponse{Items: items})
}
