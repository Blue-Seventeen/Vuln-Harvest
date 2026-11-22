// 本文件是「资产视图」的读端点：GET /api/assets。
//
// 它只读：数据来自 store.LoadAssetTree 的两条聚合查询，没有写库、没有发包。三个视图
// （树 / 卡片墙 / 明细表）读的是同一份响应——同一件事在三个视图里数字不一样，是这一页最
// 容易犯的错，而它只有一个根因：前端各自去算。
package httpapi

import (
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	projectID, db, release, err := s.scopedProjectDB(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if release != nil {
		defer release()
	}
	if projectID == 0 || db == nil {
		// 一个项目都没有：空树，不是 500。页面会显示"先建一个项目"。
		noStore(w)
		writeJSON(w, store.AssetTree{Hosts: []store.AssetHost{}})
		return
	}
	tree, err := store.LoadAssetTree(db)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	noStore(w)
	writeJSON(w, tree)
}
