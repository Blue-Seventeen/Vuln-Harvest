package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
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
// "没有"不是错误：怎么把这件事说给调用方听是调用方的判断。两个读入口现在都不写库——
// HTTP 界面在库里没有批次时渲染一份说清"没有"的报告（它以前会顺手 INSERT 一条 run，那正是
// wave 2 修掉的跨站 GET 写入口），MCP 则必须说"先导入点什么"。这里只回答"有没有、是哪一批"。
//
// 读侧只经这一条路径：MCP 省略 run_id 时的默认范围与 HTTP 报告导出的默认批次都是它，
// 所以"默认读哪一批"只有一处定义。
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

// upsertRequestSQL 落一条请求：首次观测插入，再次观测合并。
//
// 合并语义（合并 = 同一个请求又观测到一次）：
//   - 保留首次观测的 first_seen、source 与 req_* 列（method/scheme/scheme_captured/host_key/
//     path/query_keys/url_raw/request_line/req_headers/req_body）：它们是"这个请求长什么样"
//     的证据，不该被后来的观测改写成另一个样子；
//   - hit_count 累加，last_seen 刷新为这次观测的时间；
//   - 响应证据三列（resp_status / resp_headers / resp_body）**每列各带一个"我有没有东西
//     要说"的谓词**：状态只在这次观测的状态非 0 时刷新，响应头只在这次观测的响应头非空时
//     刷新，响应体只在这次观测的响应体非 NULL（= 抓到了）时刷新。**不是**三列共用一个组谓词。
//     组谓词（"三选一成立就四列一起换"）会把 {status:200, headers:"", body:NULL} 这种
//     "只拿到状态、没抓到体"的观测变成一次销毁：已存的响应头与响应体被换成 ”/NULL，而
//     "没抓到体"与"没有体"从此不可区分——那是把证据抹掉，不是更新。
//     分列谓词之后，一条后到的观测只会替换它真的带来的东西，其余原样保留。
//   - raw_ref 跟着"这一列有东西要说"走：三列里**任何一列**这次有话要说（状态非 0、头部非空、
//     体非 NULL），raw_ref 就换成这次观测的包引用。注意判据是"有没有话要说"，**不是"值有没有
//     变"**：一条再次报出同一个状态 200 的观测照样把 raw_ref 指过来，尽管库里那一格一个字节
//     都没变。也就是说 raw_ref 记的是"最后一位发言人"，不是"最后一位改变了什么的人"。
//
// **raw_ref 与三列并不保证出自同一个包，也不保证指向"当前值的主人"。** 分列谓词之后，一行里的
// 响应证据可以是多次观测的并集（状态来自 B、响应头与响应体来自 A），而 raw_ref 只有一个，它
// 指向**最近一次声称有响应证据的观测**——那个包可能只贡献了一个与旧值相同的状态，也可能只
// 贡献了一行响应头。这是"不销毁没被替换的证据"与"一行只有一个包引用"这两条一起带来的结果，
// 不是疏漏：要说清"这段体现在是哪一包抓的"时，raw_ref 只是一个上界（不早于它）；要逐列溯源
// 就得给每列各存一个包引用（M2/M3 的话题），M1 不做。
//
// 属性测试与这条规则逐字对应：TestMergePropertyNeverLosesCapturedEvidence 的判据是
// "contributed > 0 则 raw_ref = 这次的引用"，而 contributed 数的是"这一列有没有话要说"
// （c.status != 0、c.headers != ""、体非零值），与"值变没变"无关。同一条规则的单点用例是
// TestRawRefMovesEvenWhenTheNewValueEqualsTheOld。
//
// resp_body 的 NULL 与空 BLOB 是两种意思，判据依赖这个区别：nil 表示"这次没抓到响应体"
// （不构成一条响应证据），[]byte{} 表示"抓到了，就是空的"（构成）。已实测 pinned 驱动
// 把 nil []byte 绑成 NULL、把空 []byte 绑成零长 BLOB；httpreq.Raw 的零值与空切片正好对应
// 这两者（见 httpreq/evidence.go）。由此得出**空体也算一次替换**：一条明确报告"体是空的"
// 的观测会把库里的体换成零长 BLOB 并把 raw_ref 指过来；只有"压根没提到体"（NULL/零值 Raw）
// 才保留旧值。导入端点的 `"resp_body": ""` 走的就是前一条——它是有信息的，不是"没说"。
//
// resp_headers **没有**这个区分：列是 `TEXT NOT NULL DEFAULT ”`，"抓到了一个空头部块"与
// "这次没抓到头部"都是 ”，于是分列判据只能把 ” 当成"没东西要说"，一条没有头的观测会让库里
// 保留上一包的头部块。这条不对称是已知的（响应体靠 NULL 与空 BLOB 天然可区分，头部列没有
// NULL 可用），写在 schema_v1.sql 的 resp_headers 列旁边；要对称就得把该列改成可空，那是一次
// 需要重建表的 schema 变更，M1 不做。
//
// raw_ref 那个 CASE 在 SQL 里写了三遍（SQL 没有局部变量可用），所以改一处必须改三处；
// CASE 的 ELSE 分支用不带前缀的列名——在 upsert 的 DO UPDATE 里它指**原行**，
// 而 excluded. 前缀指"这次想插入的那一行"。
//
// 这套分列谓词之外还有一道机械守卫：schema_v1.sql 里的 request_evidence_never_cleared
// 触发器。它按列判定（任何一列从"有"退回"没有"就 ABORT），所以当有人把这四个 CASE 合并回
// 一个组谓词、或干脆写成无条件刷新时，SQLite 会在写入前报错而不是安静地抹掉证据。
const upsertRequestSQL = `INSERT INTO request(run_id, source, method, scheme, scheme_captured,
        host_key, path, query_keys, url_raw, request_line, req_headers, req_body,
        resp_status, resp_headers, resp_body, dedup_key, hit_count, first_seen, last_seen, raw_ref)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)
    ON CONFLICT(run_id, dedup_key) DO UPDATE SET
        hit_count        = hit_count + 1,
        last_seen        = excluded.last_seen,
        raw_ref          = CASE WHEN excluded.resp_status <> 0
                                 OR length(excluded.resp_headers) > 0
                                 OR excluded.resp_body IS NOT NULL
                            THEN excluded.raw_ref ELSE raw_ref END,
        resp_status      = CASE WHEN excluded.resp_status <> 0
                            THEN excluded.resp_status ELSE resp_status END,
        resp_headers     = CASE WHEN length(excluded.resp_headers) > 0
                            THEN excluded.resp_headers ELSE resp_headers END,
        resp_body        = CASE WHEN excluded.resp_body IS NOT NULL
                            THEN excluded.resp_body ELSE resp_body END
    RETURNING id, hit_count`

// InsertOrMergeRequest 把一条请求按 dedup_key 落库：首次观测插入，重复观测合并。
//
// # 去重键
//
// 键由 httpreq.DedupKey(方法, rec.URLNormalized(), 请求体) 决定。URLNormalized() 是**现算**的：
// scheme + HostKey + url_raw 的路径段（逐字节，不解码、不重新转义）+ 规范化后的 query。
// 路径段保持转义形态是承重的：用 url.Parse(u.Path) 那种解码形态会让 /a%2Fb ≡ /a/b、
// /%61dmin ≡ /admin、/a%2f b ≡ /a%2Fb 三对不同的 request-target 共享一个键，后到的那条
// 只剩 hit_count+1（T3 canonicalisation 的全部意义就此作废，而且对一个靠编码路径证明
// WAF 绕过的工具，这是把证据合并掉的方向）。
//
// 不存在"用 Scheme/HostKey/Path 拼一个规范 URL"的捷径：那样会丢掉 query，于是 /a?x=1 与
// /a?y=2 算成同一个键、被静默合并成一条记录。
//
// # 证据校验（写路径的把关）
//
// 证据字段是 httpreq.Raw，正常路径（ParseRaw/ParseCurl）交过来的只能是输入字节的切片，
// 所以"重新渲染的值"在类型上就写不成证据。但类型管不了边界，也管不了"有人用别的缓冲区
// 伪造一段 Raw"，所以这里逐个字段校验，失败就一行都不写：
//   - 每个证据字段必须是某个缓冲区内的合法区间（否则无法保证它就是抓到的字节）；
//   - scheme 与 host_key 必须已经派生（空值会让规范 URL 退化成 "://?"，所有记录共用一个键）；
//   - url_raw 必须是 origin-form 的 target（以 "/" 开头）或 absolute URL（含 "://"），
//     空串与相对路径都拒绝——它们的规范 URL 会退化，同样导致"所有这类记录并成一条"；
//   - 有 request_line 时，url_raw 必须是 request_line 的一段连续子串。这一条正是把
//     "url_raw 又变回 u.String() 的重建值"钉死在落库口上：重渲染出来的绝对 URL 不在
//     原文请求行里，于是第一次导入就失败，而不是等到对比证据的人发现。
//
// # 并发
//
// 插入与合并是同一条语句（INSERT ... ON CONFLICT(run_id, dedup_key) DO UPDATE ... RETURNING），
// 没有 SELECT-then-write 的检查/使用时间窗：两个调用方并发写同一个键时，后到的那条不会因为
// "先查后写"之间被别人插入而撞唯一索引失败。merged 由 RETURNING 回来的 hit_count 判断
// （>1 即合并过），而不是由"查到了没有"推断。
//
// 请求头不参与去重键，所以同一个 POST 带着不同的 Cookie 仍算同一个请求、走合并路径；
// 落库保留的是首次那份请求证据（见 upsertRequestSQL），最新一次的响应则被记下。
func InsertOrMergeRequest(db *sql.DB, runID int64, source string, rec httpreq.Record, rawRef string) (id int64, merged bool, err error) {
	if err := validateEvidence(rec); err != nil {
		return 0, false, err
	}
	dedup := httpreq.DedupKey(rec.Method, rec.URLNormalized(), rec.ReqBody.Bytes())

	ts := now()
	var hitCount int
	err = db.QueryRow(
		upsertRequestSQL,
		runID, source, rec.Method, rec.Scheme, boolToInt(rec.SchemeCaptured),
		rec.HostKey, rec.Path, rec.QueryKeys,
		rec.URLRaw.String(), rec.RequestLine.String(),
		rec.ReqHeaders.String(), rec.ReqBody.Bytes(),
		rec.RespStatus, rec.RespHeaders.String(), rec.RespBody.Bytes(),
		dedup, ts, ts, rawRef,
	).Scan(&id, &hitCount)
	if err != nil {
		return 0, false, fmt.Errorf("insert or merge request: %w", err)
	}
	return id, hitCount > 1, nil
}

// validateEvidence 是落库前的证据守卫，返回的错误点名是哪一列不对。
//
// 每条错误都说"是哪个字段、为什么"：一句话里既要有列名（能立刻定位到调用方），也要说清
// 判据（不是"非法"，而是"不是输入切片"/"不是 target"/"不在请求行里"）。
func validateEvidence(rec httpreq.Record) error {
	for _, f := range []struct {
		column string
		raw    httpreq.Raw
	}{
		{"url_raw", rec.URLRaw},
		{"request_line", rec.RequestLine},
		{"req_headers", rec.ReqHeaders},
		{"req_body", rec.ReqBody},
		{"resp_headers", rec.RespHeaders},
		{"resp_body", rec.RespBody},
	} {
		if !f.raw.Valid() {
			return fmt.Errorf("store: %s is not a slice of the input it was parsed from", f.column)
		}
	}

	if rec.Scheme == "" || rec.HostKey == "" {
		return fmt.Errorf("store: a request needs a derived scheme and host_key, got scheme=%q host_key=%q",
			rec.Scheme, rec.HostKey)
	}

	target := rec.URLRaw.String()
	if !httpreq.ExpressibleTarget(target) {
		return fmt.Errorf("store: url_raw %q is neither an origin-form request-target nor an absolute URL", target)
	}

	// url_raw 与 request_line 必须互相一致：两者都取自同一段输入，target 就在请求行里。
	// 重渲染出来的绝对 URL 不满足这一条（这也是它落不了库的机械原因）。
	if line := rec.RequestLine.String(); line != "" && !strings.Contains(line, target) {
		return fmt.Errorf("store: url_raw %q is not a slice of request_line %q it was parsed from", target, line)
	}
	return nil
}

// boolToInt 把布尔列值转成 SQLite 的 0/1，不用驱动对 bool 的隐式转换：
// 显式绑定让"这个列里到底是什么"不必依赖驱动版本。
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
