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
// status 交给 schema 的默认值（'running'），本函数只管种子；project_id 绑到**最早的那个项目**
// 上——Migrate 保证至少有一个项目（首次启动建"默认项目"），所以这里的子查询不会拿到 NULL，
// 拿不到时触发器 run_project_must_exist_insert 会显式拒绝，而不是写进一行 project_id=0。
//
// 生产路径上没有它的调用方（写入只有一个入口：InsertOrMergeIntoDefaultRun 在写事务里自己
// 建那一批）。它留在这里是因为**夹具**需要一个"显式开一批"的原语：store 自己的用例与
// internal/mcp、internal/report、cmd/vhk 的用例都用它构造"库里已有几批数据"的形状。也就是说
// 它的调用方全部是测试；哪天有生产代码调它，那句话就该重新审一遍——两个入口各自建批，正是
// 本轮在默认批次上关掉的那扇门。
func EnsureRun(db *sql.DB, seedKind, seedValue string) (int64, error) {
	res, err := db.Exec(
		`INSERT INTO run(project_id, seed_kind, seed_value, started_at)
		 SELECT (SELECT MIN(id) FROM project), ?, ?, ?`,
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

// RawRefInline 是本 build 写进 request.raw_ref 的唯一值。
//
// 它是**常量**，因为 M1 不归档原始报文（C2/M2 才做）：没有可指向的外部对象，编一个引用会
// 被读成一个能解析的地址，而它解析不到任何东西。所以 "inline" 的意思是"这一行的证据就在
// 这一行里"，不是一个包引用。upsertRequestSQL 里那段"跟着有无话要说的观测移动 raw_ref"的
// CASE 因此对**本 build 写下的每一行**都没有可观察效果（值永远还是 "inline"）；它被保留是
// 因为列在合并契约里，而 store 层测试用一个真实引用（"raw/1"）驱动它——生产路径上没有任何
// 代码走过那条规则。读 raw_ref 时不要把它当成溯源信息。
const RawRefInline = "inline"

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
//     体非 NULL），raw_ref 就被换成这次观测传进来的引用。注意判据是"有没有话要说"，**不是
//     "值有没有变"**：一条再次报出同一个状态 200 的观测照样把 raw_ref 指过来，尽管库里那一格
//     一个字节都没变。
//
// **这段规则在本 build 的生产路径上没有可观察效果，别把它读成溯源。** pipeline.Ingest 是唯一
// 的生产调用方，它永远传 store.RawRefInline（常量 "inline"），所以每一行的 raw_ref 都是同一个
// 字符串，"移动"看不见。这段 CASE 被保留是因为 raw_ref 在合并契约里、而 store 层的测试用一个
// 真实引用驱动它（例：TestRawRefMovesEvenWhenTheNewValueEqualsTheOld 传 "raw/2"）；一旦有
// 第二个调用方传入真引用，它才会开始有内容。M1 不提供逐列溯源——那要给每列各存一个包引用，
// 是 M2/M3 的话题。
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
// 这套分列谓词之外还有一道机械守卫：schema_v1.sql 里的 response_evidence_never_cleared
// 触发器。它按列判定（任何一列从"有"退回"没有"就 ABORT），所以当有人把这四个 CASE 合并回
// 一个组谓词、或干脆写成无条件刷新时，SQLite 会在写入前报错而不是安静地抹掉证据。名字里
// 写的是 "response"：请求侧的列不在它的守卫之内（见 schema_v1.sql 里那一行说明）。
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
//
// # 生产路径上只有一个写入口
//
// 本函数（写进调用方指定的批次）现在**没有生产调用方**：pipeline.Ingest 走的是
// InsertOrMergeIntoDefaultRun（批次解析与插入同事务）。留着它的理由是夹具——store 自己的用例
// 与 internal/mcp、internal/report、cmd/vhk 的用例要用"写进这一批"来构造多批数据。哪天生产
// 代码调它，就等于又开了一个"调用方自己决定写哪批"的入口，那时的默认批次规则要重新审一遍。
// 落库保留的是首次那份请求证据（见 upsertRequestSQL），最新一次的响应则被记下。
func InsertOrMergeRequest(db *sql.DB, runID int64, source string, rec httpreq.Record, rawRef string) (id int64, merged bool, err error) {
	dedup, err := prepareRequest(rec)
	if err != nil {
		return 0, false, err
	}
	return insertOrMerge(db, runID, source, rec, dedup, rawRef, now())
}

// InsertOrMergeIntoDefaultRun 把一条请求写进"默认项目里最近的一批"，一批都没有时在**同一个
// 事务里**建一条，并把那一批的 id 一起交回来。
//
// 它现在只是 InsertOrMergeIntoProjectRun 的一层薄壳：项目由 DefaultProjectID 解析（名字是
// DefaultProjectName 的那一个）。**MCP 的 ingest.request 走的正是这条路径**——它没有
// project 参数，所以"不指定项目就落到默认项目"这条回退就是现有 MCP 客户端继续可用的原因，
// 也是这一版明写下来的债（见 DefaultProjectID 的注释）。
//
// # 为什么必须与插入在同一个事务里
//
// 实测过的形状：一个空库上，两个句柄各自读到 `MAX(id) = 0`，于是各建了一条 run，两条请求分别
// 落在两个批次里，而 store.LatestRunID 只看得见其中一个——报告与查询会说"只有一条"，另一条
// 是一个静默的谎。`vhk serve` + `vhk mcp` 同时开在一个新库上就是这种组合（文档支持的同时运行
// 方式），所以"先查后建"在这里不是理论上的窗口。
//
// 现在没有窗口：
//
//   - 事务的**第一条语句是一句写**（`INSERT … SELECT … WHERE NOT EXISTS (…)`），
//     不是读。deferred 事务的第一条读会建立快照，之后再升级成写者在 WAL 下会立刻得到
//     SQLITE_BUSY_SNAPSHOT（这个码不走 busy handler）；而第一条就写的事务先去拿写锁，DSN 里的
//     busy_timeout（5000 ms）因此生效——第二个写者等第一个提交，然后看见它建的那条 run，
//     条件插入落空。
//   - run 的 id 在同一事务里读回，紧跟着的 upsert 用的就是它；两者之间没有别的进程能插进来。
//   - 提交是唯一的分界线：中途任何失败都回滚，一条请求与一条 run 都不会留下。
//
// 事务的第一条语句是那句条件插入，所以"一批都没有"与"已经有一批"走的是同一个事务形状，没有
// 两个分支各自去查一次。
//
// 这件事只能由**跨句柄/跨进程**的并发证伪：一个 store 连接池只有一条连接（见 open），单进程
// 内同一时刻只有一个事务。用例见 TestTwoHandlesIngestingIntoAnEmptyDatabaseShareOneRun。
func InsertOrMergeIntoDefaultRun(db *sql.DB, seedValue, source string, rec httpreq.Record, rawRef string) (requestID, runID int64, merged bool, err error) {
	projectID, err := LocalDefaultProjectID(db)
	if err != nil {
		return 0, 0, false, err
	}
	if projectID == 0 {
		// 一个项目都没有：Migrate 保证这不该发生（首次启动建"默认项目"），走到这里说明库被
		// 外部改过。明说，而不是带着 0 继续写或者悄悄建一个项目。
		return 0, 0, false, errors.New("no project exists: refusing to guess which project a request belongs to")
	}
	return InsertOrMergeIntoProjectRun(db, projectID, seedValue, source, rec, rawRef)
}

// InsertOrMergeIntoProjectRun 把一条请求写进**指定项目**的最近一批，该项目一批都没有时在
// 同一个事务里建一条（批次归属是项目，不是一个全局的"最近"）。
//
// 与 InsertOrMergeIntoDefaultRun 的差别只有一处：批次的范围是 `run.project_id = ?` 而不是
// 整库。这条差别就是项目隔离的写侧：写进 A 的请求不可能落进 B 的批次，因为 A 的批次查询
// 看不见 B 的行，而两个项目各自的第一条请求各自建批。
//
// 事务形状、第一条语句必须是写、跨句柄并发的那段理由与上面完全一致——两个函数共用同一个
// 骨架，唯一的参数是项目 id。
func InsertOrMergeIntoProjectRun(db *sql.DB, projectID int64, seedValue, source string, rec httpreq.Record, rawRef string) (requestID, runID int64, merged bool, err error) {
	dedup, err := prepareRequest(rec)
	if err != nil {
		return 0, 0, false, err
	}
	ts := now()
	tx, err := db.Begin()
	if err != nil {
		return 0, 0, false, fmt.Errorf("begin the default-run transaction: %w", err)
	}
	// 提交成功后再 Rollback 是空操作；这里只兜失败的路径。
	defer func() { _ = tx.Rollback() }()

	// 第一条语句必须是写（理由见函数注释），并且按项目判"有没有批次"：A 项目有批次不影响
	// B 项目新建自己的第一批——两个项目的第一个请求各自开一批，这是隔离的写侧形状。
	if _, err := tx.Exec(`INSERT INTO run(project_id, seed_kind, seed_value, started_at)
		SELECT ?, 'session', ?, ?
		WHERE NOT EXISTS (SELECT 1 FROM run WHERE project_id = ?)`, projectID, seedValue, ts, projectID); err != nil {
		return 0, 0, false, fmt.Errorf("create the default run: %w", err)
	}
	if err := tx.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM run WHERE project_id=?`, projectID).Scan(&runID); err != nil {
		return 0, 0, false, fmt.Errorf("read the run to write into: %w", err)
	}
	if runID == 0 {
		// 上面那句插入保证至少有一行；走到这里说明"保证"不成立，那就明说，而不是带着 0 继续写。
		return 0, 0, false, errors.New("no default run exists right after creating one: refusing to " +
			"write a request with run id 0")
	}
	requestID, merged, err = insertOrMerge(tx, runID, source, rec, dedup, rawRef, ts)
	if err != nil {
		return 0, 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, false, fmt.Errorf("commit the ingested request (nothing was written): %w", err)
	}
	return requestID, runID, merged, nil
}

// prepareRequest 是两条写入路径共用的前半步：校验证据、算去重键。校验在任何写入之前，所以
// 一个被拒绝的记录连事务都不会开。
func prepareRequest(rec httpreq.Record) (string, error) {
	if err := validateEvidence(rec); err != nil {
		return "", err
	}
	return httpreq.DedupKey(rec.Method, rec.URLNormalized(), rec.ReqBody.Bytes()), nil
}

// insertOrMerge 执行那条 upsert 语句并回报 (id, 是否合并过)。
//
// 它收 queryRower（*sql.DB 与 *sql.Tx 都有 QueryRow），所以"写进指定批次"与"写进默认批次"
// 用的是同一条语句、同一组列序，而不是两份手抄的参数列表。
func insertOrMerge(q queryRower, runID int64, source string, rec httpreq.Record, dedup, rawRef, ts string) (int64, bool, error) {
	var (
		id       int64
		hitCount int
	)
	err := q.QueryRow(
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
