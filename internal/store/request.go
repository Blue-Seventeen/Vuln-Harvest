package store

import (
	"database/sql"
	"fmt"
	"net/url"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// now 返回本产品统一的落库时间戳：UTC + RFC3339（秒级）。
//
// 秒级精度是刻意的：库里的时间列都是 TEXT，同一格式的 UTC 串按字典序比较即等于按时间
// 比较，读取方（报告、去重合并的判断）不必再解析。代价是同一秒内的两次观测时间戳相同，
// 因此凡是"更新鲜"的断言都写成 >=，而不是 >。
func now() string { return time.Now().UTC().Format(time.RFC3339) }

// EnsureRun 创建一个采集批次并返回其 ID。
//
// 一次 CLI 运行就是一个 run：request/finding 全部挂在它下面（ON DELETE CASCADE），
// 所以这里没有"复用今天已有的 run"之类的逻辑——每次调用都新开一条。
// scope_json 与 status 交给 schema 的默认值（'{}' / 'running'），本函数只管种子。
func EnsureRun(db *sql.DB, seedKind, seedValue string) (int64, error) {
	res, err := db.Exec(
		`INSERT INTO run(seed_kind, seed_value, started_at) VALUES(?,?,?)`,
		seedKind, seedValue, now(),
	)
	if err != nil {
		return 0, fmt.Errorf("insert run: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("last insert id for run: %w", err)
	}
	return id, nil
}

// InsertOrMergeRequest 把一条请求按 dedup_key 落库：首次观测插入，重复观测合并。
//
// 去重键由 httpreq.DedupKey(方法, 规范 URL, 请求体) 决定，其中规范 URL 必须由
// url.Parse(rec.URLRaw) + httpreq.CanonicalURL 得到。不存在"用 Scheme/HostKey/Path
// 拼一个规范 URL"的捷径：那样会丢掉 query，于是 /a?x=1 与 /a?y=2 算成同一个键、
// 被静默合并成一条记录——T3 那轮 canonicalisation 的全部意义就此作废。
// URLRaw 解析失败时返回错误而不是退回某种退化键：宁可这一次导入失败并说清原因，
// 也不要把两条不同的目标悄悄并成一条。
//
// 插入与合并是同一条语句（INSERT ... ON CONFLICT(run_id, dedup_key) DO UPDATE ...
// RETURNING），没有 SELECT-then-write 的检查/使用时间窗：两个调用方并发写同一个键时，
// 后到的那条不会因为"先查后写"之间被别人插入而撞唯一索引失败。merged 由 RETURNING
// 回来的 hit_count 判断（>1 即合并过），而不是由"查到了没有"推断。
//
// 合并语义（合并 = 同一个请求又观测到一次）：
//   - 保留首次观测的 first_seen、source 与 req_* 列（method/scheme/host_key/path/
//     query_keys/url_raw/req_headers/req_body）：它们是"这个请求长什么样"的证据，
//     不该被后来的观测改写成另一个样子；
//   - last_seen、raw_ref 与 resp_* 刷新为最新一次观测：最新的响应才是当前的事实，
//     旧原始包在原始包存储落地后由它自己保存（M1 只记 raw_ref）；
//   - hit_count 累加。
//
// 请求头不参与去重键，所以同一个 POST 带着不同的 Cookie 仍算同一个请求、走合并路径；
// 落库保留的是首次那份请求证据（见上一条），最新一次的响应则被记下。
func InsertOrMergeRequest(db *sql.DB, runID int64, source string, rec httpreq.Record, rawRef string) (id int64, merged bool, err error) {
	u, err := url.Parse(rec.URLRaw)
	if err != nil {
		return 0, false, fmt.Errorf("parse url_raw %q: %w", rec.URLRaw, err)
	}
	dedup := httpreq.DedupKey(rec.Method, httpreq.CanonicalURL(u), rec.ReqBody)

	ts := now()
	var hitCount int
	err = db.QueryRow(
		`INSERT INTO request(run_id, source, method, scheme, host_key, path, query_keys, url_raw,
		        req_headers, req_body, resp_status, resp_headers, resp_body,
		        dedup_key, hit_count, first_seen, last_seen, raw_ref)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)
		 ON CONFLICT(run_id, dedup_key) DO UPDATE SET
		     hit_count    = hit_count + 1,
		     last_seen    = excluded.last_seen,
		     raw_ref      = excluded.raw_ref,
		     resp_status  = excluded.resp_status,
		     resp_headers = excluded.resp_headers,
		     resp_body    = excluded.resp_body
		 RETURNING id, hit_count`,
		runID, source, rec.Method, rec.Scheme, rec.HostKey, rec.Path, rec.QueryKeys, rec.URLRaw,
		rec.ReqHeaders, rec.ReqBody, rec.RespStatus, rec.RespHeaders, rec.RespBody,
		dedup, ts, ts, rawRef,
	).Scan(&id, &hitCount)
	if err != nil {
		return 0, false, fmt.Errorf("insert or merge request: %w", err)
	}
	return id, hitCount > 1, nil
}
