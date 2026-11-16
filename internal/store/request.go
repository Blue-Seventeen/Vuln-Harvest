package store

import (
	"database/sql"
	"errors"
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

// LatestRunID 返回最近一个采集批次的 id；库里一个批次都没有时返回 0。
//
// "没有"不是错误：怎么把这件事说给调用方听是调用方的判断（HTTP 界面会顺手建一个批次，
// MCP 必须说"先导入点什么"）。这里只回答"有没有、是哪一批"。
//
// 读侧只经这一条路径：MCP 省略 run_id 时的默认范围就是它，所以"默认读哪一批"只有一处定义。
func LatestRunID(db *sql.DB) (int64, error) {
	var id int64
	if err := db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM run`).Scan(&id); err != nil {
		return 0, fmt.Errorf("read the latest run id: %w", err)
	}
	return id, nil
}

// RunExists 报告一个批次是否存在。不存在的批次与"存在但为空"是两件事，
// 调用方必须能分开说，否则"查第 42 批"会静默得到一份空结果。
func RunExists(db *sql.DB, runID int64) (bool, error) {
	var one int
	err := db.QueryRow(`SELECT 1 FROM run WHERE id=?`, runID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look up run %d: %w", runID, err)
	}
	return true, nil
}

// InsertOrMergeRequest 把一条请求按 dedup_key 落库：首次观测插入，重复观测合并。
//
// 去重键由 httpreq.DedupKey(方法, 规范 URL, 请求体) 决定，其中规范 URL 必须由
// url.Parse(rec.URLRaw) + httpreq.CanonicalURL 得到。不存在"用 Scheme/HostKey/Path
// 拼一个规范 URL"的捷径：那样会丢掉 query，于是 /a?x=1 与 /a?y=2 算成同一个键、
// 被静默合并成一条记录——T3 那轮 canonicalisation 的全部意义就此作废。
// URLRaw 解析失败时返回错误而不是退回某种退化键：宁可这一次导入失败并说清原因，
// 也不要把两条不同的目标悄悄并成一条。同样地，解析成功但不是绝对 URL（空串、相对路径）
// 也报错：url.Parse 对这些输入不报错，它们的规范 URL 会退化（空串规范化为 "://?"），
// 于是所有这类记录共用一个去重键、被静默并成一条。记录层的两个解析入口都保证给出
// 带 scheme 与 host 的绝对 URL，所以这条守卫拦的只是调用方的错误。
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
//   - hit_count 累加，last_seen 刷新为这次观测的时间；
//   - 响应证据（resp_*）与它的 raw_ref **同进同出，且只在这一条观测真的带响应时才刷新**：
//     判据是 resp_status <> 0、resp_headers 非空、resp_body 非 NULL 三者有其一。
//     带响应时四列一起换成这次观测的值（最新的响应才是当前的事实）；不带响应时四列
//     原样保留——否则一条只抓到请求、没抓到响应的观测会用 0/NULL 覆盖掉已知的响应，
//     并把 raw_ref 指向一个没有响应的包，响应证据就被静默销毁了。
//     存储的响应证据与它的 raw_ref 因此永远来自同一次观测，读的人不会拿到"status 来自
//     A、raw_ref 指向 B"的错配。
//
// 请求头不参与去重键，所以同一个 POST 带着不同的 Cookie 仍算同一个请求、走合并路径；
// 落库保留的是首次那份请求证据（见上一条），最新一次的响应则被记下。
//
// resp_body 的 NULL 与空 BLOB 是两种意思，判据依赖这个区别：nil 表示"这次没抓到响应体"
// （不构成一条响应证据），[]byte{} 表示"抓到了，就是空的"（构成）。已实测 pinned 驱动
// 把 nil []byte 绑成 NULL、把空 []byte 绑成零长 BLOB。
//
// 那条三选一的判据在 SQL 里写了四遍（SQL 没有局部变量可用），所以改一处必须改四处；
// CASE 的 ELSE 分支用不带前缀的列名——在 upsert 的 DO UPDATE 里它指**原行**，
// 而 excluded. 前缀指"这次想插入的那一行"。
func InsertOrMergeRequest(db *sql.DB, runID int64, source string, rec httpreq.Record, rawRef string) (id int64, merged bool, err error) {
	u, err := url.Parse(rec.URLRaw)
	if err != nil {
		return 0, false, fmt.Errorf("parse url_raw %q: %w", rec.URLRaw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return 0, false, fmt.Errorf("store: url_raw must be absolute, got %q", rec.URLRaw)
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
		     raw_ref      = CASE WHEN
		             excluded.resp_status <> 0
		             OR length(excluded.resp_headers) > 0
		             OR excluded.resp_body IS NOT NULL
		         THEN excluded.raw_ref ELSE raw_ref END,
		     resp_status  = CASE WHEN
		             excluded.resp_status <> 0
		             OR length(excluded.resp_headers) > 0
		             OR excluded.resp_body IS NOT NULL
		         THEN excluded.resp_status ELSE resp_status END,
		     resp_headers = CASE WHEN
		             excluded.resp_status <> 0
		             OR length(excluded.resp_headers) > 0
		             OR excluded.resp_body IS NOT NULL
		         THEN excluded.resp_headers ELSE resp_headers END,
		     resp_body    = CASE WHEN
		             excluded.resp_status <> 0
		             OR length(excluded.resp_headers) > 0
		             OR excluded.resp_body IS NOT NULL
		         THEN excluded.resp_body ELSE resp_body END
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
