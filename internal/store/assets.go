// 本文件是「资产视图」的读模型：从已经抓到的请求里**推导**出资产的层级，
// 而不是从一张资产表里读出来（这个 build 里没有资产表，也不做主动探测）。
//
// # 层级与"包含"的真相
//
// 界面上是一条链：
//
//	主机 → 端点（method + scheme + path + status）→ 参数
//
// V1 只做到这一层。更上面的根域名/组织与更下面的 IP/端口需要 DNS 与探测，那是操作中枢里
// 主动探测的事，这里不假装有：返回的形状是**两级 + 参数**，不是一棵任意深的树。一个把缺失
// 层级画出来的界面，比不画更容易被误读成"这些层级已经探过了"。
//
// # 为什么不按 run 过滤
//
// 一个项目库只装一个项目的数据，资产是"这个项目到目前为止见过的全部主机"，跨批次累积。
// 按批次看是「请求记录」页的事（那里有 ?run=）。
package store

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// AssetEndpoint 是一个端点：method + scheme + path + status 相同的一组请求。
//
// 状态码参与分组：`/admin` 返回过 200 与 500 是两条不同的观察，合并成一条会让"它现在还能
// 不能访问"这个问题失去答案。
type AssetEndpoint struct {
	Method   string `json:"method"`
	Scheme   string `json:"scheme"`
	Path     string `json:"path"`
	Status   int64  `json:"status"`
	Requests int64  `json:"requests"`
	// High 是挂在这个端点上的高危发现数。
	High int64 `json:"high"`
	// ParamKeys 是这条路径的查询参数名（来自 request.query_keys，逗号分隔）。
	ParamKeys []string `json:"param_keys"`
	// RequestID 是这个端点里最新那条请求，界面用它跳到「请求记录」。
	RequestID int64 `json:"request_id"`
}

// AssetHost 是一台主机（host_key）在项目里的全部已知端点。
type AssetHost struct {
	HostKey   string          `json:"host_key"`
	Requests  int64           `json:"requests"`
	High      int64           `json:"high"`
	Schemes   []string        `json:"schemes"`
	Statuses  []int64         `json:"statuses"`
	FirstSeen string          `json:"first_seen"`
	LastSeen  string          `json:"last_seen"`
	Endpoints []AssetEndpoint `json:"endpoints"`
}

// AssetTree 是资产视图要的全部东西：树 / 卡片墙 / 明细表三个视图读的是**同一份**数据，
// 因为"同一件事在三个视图里数字不一样"是这个页面最容易犯的错。
type AssetTree struct {
	Hosts      []AssetHost `json:"hosts"`
	HostsN     int64       `json:"hosts_n"`
	EndpointsN int64       `json:"endpoints_n"`
	ParamsN    int64       `json:"params_n"`
	RequestsN  int64       `json:"requests_n"`
	HighN      int64       `json:"high_n"`
}

// LoadAssetTree 从 request + finding 推导资产层级。
//
// 两条查询、都在 SQL 侧聚合：一条按端点分组（主机层由端点行在 Go 里合并，省一次往返），
// 一条按 (host, path) 数高危。**不把 request 整表读进内存**——真实项目的请求数是几万条起，
// 而一个资产页不该为此付出全表扫描的代价。
func LoadAssetTree(db *sql.DB) (AssetTree, error) {
	highByEndpoint := map[string]int64{}
	highByHost := map[string]int64{}
	hrows, err := db.Query(`
		SELECT r.host_key, r.path, COUNT(*)
		FROM finding f JOIN request r ON r.id = f.request_id
		WHERE f.severity IN ('Critical', 'High')
		GROUP BY r.host_key, r.path`)
	if err != nil {
		return AssetTree{}, fmt.Errorf("query high findings by endpoint: %w", err)
	}
	for hrows.Next() {
		var host, path string
		var n int64
		if err := hrows.Scan(&host, &path, &n); err != nil {
			hrows.Close()
			return AssetTree{}, fmt.Errorf("scan high finding: %w", err)
		}
		highByEndpoint[host+"\x00"+path] += n
		highByHost[host] += n
	}
	if err := hrows.Err(); err != nil {
		hrows.Close()
		return AssetTree{}, fmt.Errorf("iterate high findings: %w", err)
	}
	hrows.Close()

	// GROUP_CONCAT(DISTINCT query_keys) 把同一端点下所有参数集合拼起来，再在 Go 里拆开去重：
	// 只取 MAX 会漏掉"同一路径既有 ?a=1 也有 ?a=1&b=2"里的 b。
	rows, err := db.Query(`
		SELECT host_key, method, scheme, path, resp_status,
		       COUNT(*) AS n, MAX(id) AS last_id,
		       MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
		       COALESCE(GROUP_CONCAT(DISTINCT query_keys), '') AS all_keys
		FROM request
		GROUP BY host_key, method, scheme, path, resp_status
		ORDER BY host_key, path, method`)
	if err != nil {
		return AssetTree{}, fmt.Errorf("query asset endpoints: %w", err)
	}
	defer rows.Close()

	byHost := map[string]*AssetHost{}
	paramSet := map[string]bool{}
	for rows.Next() {
		var (
			host, method, scheme, path string
			status, n, lastID          int64
			firstSeen, lastSeen        string
			allKeys                    string
		)
		if err := rows.Scan(&host, &method, &scheme, &path, &status, &n, &lastID,
			&firstSeen, &lastSeen, &allKeys); err != nil {
			return AssetTree{}, fmt.Errorf("scan asset endpoint: %w", err)
		}
		ep := AssetEndpoint{
			Method:    method,
			Scheme:    scheme,
			Path:      path,
			Status:    status,
			Requests:  n,
			High:      highByEndpoint[host+"\x00"+path],
			ParamKeys: splitQueryKeys(allKeys),
			RequestID: lastID,
		}
		for _, k := range ep.ParamKeys {
			paramSet[k] = true
		}

		h := byHost[host]
		if h == nil {
			h = &AssetHost{HostKey: host, Schemes: []string{}, Statuses: []int64{}, Endpoints: []AssetEndpoint{}}
			byHost[host] = h
		}
		h.Endpoints = append(h.Endpoints, ep)
		h.Requests += n
		h.Schemes = appendUnique(h.Schemes, scheme)
		h.Statuses = appendUnique(h.Statuses, status)
		if h.FirstSeen == "" || firstSeen < h.FirstSeen {
			h.FirstSeen = firstSeen
		}
		if lastSeen > h.LastSeen {
			h.LastSeen = lastSeen
		}
	}
	if err := rows.Err(); err != nil {
		return AssetTree{}, fmt.Errorf("iterate asset endpoints: %w", err)
	}

	// 主机按名字排序输出（map 的遍历顺序不稳定，而三个视图要能逐行对照）。
	names := make([]string, 0, len(byHost))
	for name := range byHost {
		names = append(names, name)
	}
	sort.Strings(names)

	out := AssetTree{Hosts: make([]AssetHost, 0, len(names))}
	for _, name := range names {
		h := byHost[name]
		h.High = highByHost[name]
		sort.Slice(h.Statuses, func(i, j int) bool { return h.Statuses[i] < h.Statuses[j] })
		out.Hosts = append(out.Hosts, *h)
		out.EndpointsN += int64(len(h.Endpoints))
		out.RequestsN += h.Requests
		out.HighN += h.High
	}
	out.HostsN = int64(len(out.Hosts))
	out.ParamsN = int64(len(paramSet))
	return out, nil
}

// splitQueryKeys 把 query_keys（逗号分隔的键名，可能来自多行拼接）拆成去重后的参数名。
//
// 空串返回空切片而不是 nil：JSON 里 `null` 与 `[]` 在页面上是两句不同的话。
func splitQueryKeys(raw string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, k := range strings.Split(raw, ",") {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// appendUnique 往切片里加一个还没出现过的值（scheme 与 status 在小范围内去重）。
func appendUnique[T comparable](list []T, v T) []T {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
