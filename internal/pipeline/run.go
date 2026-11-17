// Package pipeline 是那条唯一的管线：入口归一化（ingest.go：一段粘贴文本 → 一条请求记录），
// 以及能力执行（run.go：取一条已落库的请求，交给一个分析器，把结论写回 finding）。
//
// 两个 transport（HTTP 界面与 MCP）都必须经过这里：POST /api/import 与 ingest.request 调的是
// 同一个 Ingest，POST /api/analyze 与 analyze.run 调的是同一个 RunOne。谁都没有第二份实现，
// 所以"界面上能做的，AI 也能做"不靠两份代码保持一致，而是靠只有一份。
//
// 本包不提供任何 finding 的查询/列表/判定接口：读侧归 internal/store 的 loader（报告、MCP、
// 界面共用），这里加读接口只会多一个没人负责的一致性面。唯一用到的读操作是取那条请求本身
// （loadRecord），它是 RunOne 的输入，不是 CRUD。
package pipeline

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// verdictSuspected 是自动分析产出的结论的初始判定。
//
// 分析器只给"疑似"，判定权在人与后续 AI（finding_event 记的就是这条判定链）。
// 写入时显式给出而不是依赖表默认值：默认值改了不该让写入语义跟着漂。
const verdictSuspected = "suspected"

// upsertFindingSQL 把一条结论写成 finding，按 (request_id, analyzer, title) 幂等。
//
// 冲突时只更新 confidence/severity/detail/updated_at，这是承重的取舍：
//   - id 与 created_at 不动：这是"这条结论第一次出现"的时刻，重跑不该改写历史；
//   - verdict **不在 SET 列表里**：人工或后续 AI 把结论判成 confirmed/false_positive 之后，
//     再点一次"分析"必须保留那个判定；把 verdict 放进 SET 会让重跑把人的判断静默抹掉，
//     而 finding_event 里已有的那条判定链就与当前 verdict 自相矛盾；
//   - run_id 也不在 SET 列表里：finding 留在它首次出现的那次采集批次下，重跑不搬它。
//
// 冲突目标的**列集合**必须与 ux_finding_dedup 完全一致。列序无所谓（实测 pinned 驱动上
// ON CONFLICT(c,b,a) 同样匹配 (a,b,c) 上的索引），但少一列就退化成
// "ON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint"，
// 多一个不存在的列则报 "no such column"。两种都在第一次 Exec 就显式失败，不会静默不生效。
const upsertFindingSQL = `INSERT INTO finding(run_id, request_id, analyzer, title, verdict,
        confidence, severity, detail, created_at, updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(request_id, analyzer, title) DO UPDATE SET
        confidence = excluded.confidence,
        severity   = excluded.severity,
        detail     = excluded.detail,
        updated_at = excluded.updated_at`

// ErrInvalidArgument 标记"调用方要求的这件事不可能成立"：request_id 不是正数、分析器名字为空
// 或未注册。它必须是 400 级的（HTTP 用 errors.Is 判它，MCP 原样把错误文本交回去），与
// "请求不存在"（404）和"库出错"（500）分开。
//
// 判据是 errors.Is，不是字符串匹配：错误文本是给人读的，它会改。
var ErrInvalidArgument = errors.New("invalid argument")

// AnalyzeRequest 是一门分析请求的线上形状：POST /api/analyze 的 JSON 体与 analyze.run 的
// arguments 都解进这个结构（都走 DecodeStrict），所以两个门接受的字段集合不可能是两份。
//
// 两个门都不自己做参数校验：request_id 与 analyzer 的合法性由 RunOne 一处判定，错误文本因此
// 逐字相同——从错误里看不出这次调用走的是哪个门。以前 HTTP 说 "request_id must be a positive
// number"、MCP 说 "argument \"request_id\" is required and must be a positive integer (...)"，
// 而 MCP 还会把分析器名字去掉首尾空白、HTTP 不会（同一个 " secret " 在一个门上成功、在另一个
// 门上 400）。
type AnalyzeRequest struct {
	RequestID int64  `json:"request_id"`
	Analyzer  string `json:"analyzer"`
}

// NormalizeAnalyzerName 是分析器名字的**唯一**归一化：去掉首尾空白，别的都不动。
//
// 大小写与内部空格不改：分析器名是注册表里的键，不是给人猜的标签，"改一点让它匹配"会让
// 两个不同的名字指向同一个分析器，而那种归一是没有上界的。
func NormalizeAnalyzerName(name string) string { return strings.TrimSpace(name) }

// RunOne 对单条已落库的请求跑一个具名分析器，把结论写入 finding 并按分析器的返回顺序
// 原样返回它们（重复执行不新增行，见 upsertFindingSQL）。
//
// 四条契约：
//   - 参数校验只有这一处：request_id 必须为正、analyzer 归一化后不能为空且必须已注册。两类
//     失败都包着 ErrInvalidArgument，HTTP 因此回 400、MCP 把同一句话交回去。
//   - 分析器 panic 不拖垮进程，但**不许把故障伪装成结论**：safeAnalyze 把 panic 变成一个
//     显式错误，RunOne 原样上抛，一行 finding 都不写。把"分析器跑挂了"写成一条
//     title="分析器内部错误" 的 finding，等于往漏洞报告里塞基础设施故障——
//     报告会多出一条不是漏洞的"漏洞"，而真正的故障反而没人看见。
//   - 幂等：重复点"分析"按钮只更新同一行；重跑不动 verdict（见 upsertFindingSQL）。
//   - 确定性：结论按分析器返回顺序写入（id 单调），报告才能干净地 diff。
//
// 顺序是"先校验、后落库"：整份结果集先过 validateResults（归属、重复标题），通过了才 Begin。
// 于是坏结果连事务都不会开——不必靠回滚去抵消已经发出的写入，读者也不用从回滚推断"没有副作用"。
//
// 多条结论写在一个事务里：分析器返回 3 条时不会因为第 3 条失败而留下 2 条已提交的碎片。
func RunOne(db *sql.DB, reg *analyzer.Registry, requestID int64, analyzerName string) ([]analyzer.Result, error) {
	if requestID <= 0 {
		return nil, fmt.Errorf("%w: request_id must be a positive request id (the one ingest returned "+
			"for a stored request), got %d", ErrInvalidArgument, requestID)
	}
	name := NormalizeAnalyzerName(analyzerName)
	if name == "" {
		return nil, fmt.Errorf("%w: analyzer is required: name exactly one registered analyzer", ErrInvalidArgument)
	}
	a, ok := reg.Get(name)
	if !ok {
		return nil, fmt.Errorf("%w: unknown analyzer %q", ErrInvalidArgument, name)
	}
	rec, runID, err := loadRecord(db, requestID)
	if err != nil {
		return nil, err
	}
	results, err := safeAnalyze(a, rec)
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return results, nil
	}
	if err := validateResults(name, results); err != nil {
		return nil, err
	}

	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin finding transaction: %w", err)
	}
	// 提交成功后再 Rollback 是空操作，所以这里只用于失败路径；错误无处可报，显式丢弃。
	defer func() { _ = tx.Rollback() }()

	// 一轮分析一个时间戳是刻意的：同一轮的多条结论共享 created_at/updated_at，
	// 报告里"这一轮分析"才是一个可辨认的批次。格式与 store 的 now() 一致（UTC RFC3339 秒级）。
	ts := time.Now().UTC().Format(time.RFC3339)
	for _, r := range results {
		if _, err := tx.Exec(upsertFindingSQL,
			runID, requestID, r.Analyzer, r.Title, verdictSuspected,
			r.Confidence, r.Severity, r.Detail, ts, ts,
		); err != nil {
			return nil, fmt.Errorf("upsert finding %q of analyzer %q: %w", r.Title, name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit findings for request %d: %w", requestID, err)
	}
	return results, nil
}

// AnalyzeResult 是一条结论的对外形状（小写键）。直接序列化 analyzer.Result 会得到 PascalCase
// 键，于是要读它的人（页面脚本、AI 客户端）得为每个门写一套取值方式。
type AnalyzeResult struct {
	Analyzer   string `json:"analyzer"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Confidence int    `json:"confidence"`
	Detail     string `json:"detail"`
}

// AnalyzeResponse 是"跑一次分析"的对外形状：HTTP 的 POST /api/analyze 直接序列化它，MCP 的
// analyze.run 直接把它编成工具正文。形状只有一份，所以两个门返回的键不可能漂。
type AnalyzeResponse struct {
	Count   int             `json:"count"`
	Results []AnalyzeResult `json:"results"`
}

// NewAnalyzeResponse 把 RunOne 的结果包成对外形状。
//
// Results 预分配为长度 0 的切片：没有结论时要编成 []，不能是 null——"有，且为零"与"没有这个
// 字段"在读者眼里是两件事，而一次"零结论的分析"必须读得出是前者。
func NewAnalyzeResponse(results []analyzer.Result) AnalyzeResponse {
	out := make([]AnalyzeResult, 0, len(results))
	for _, r := range results {
		out = append(out, AnalyzeResult{
			Analyzer: r.Analyzer, Title: r.Title, Severity: r.Severity,
			Confidence: r.Confidence, Detail: r.Detail,
		})
	}
	return AnalyzeResponse{Count: len(out), Results: out}
}

// validateResults 在动一行数据之前检查分析器的整份结果集。
//
// 两条检查，都在这里而不是写在写入循环里——写入循环里的检查意味着"先开事务、先写一条、
// 再发现第 2 条是坏的"，正确性靠回滚兜住，但读者看到的是"校验发生在变更之后"。
//
//   - 归属：结果的 Analyzer 必须等于执行它的分析器名。写错成空串或别人的名字会让
//     finding.analyzer 与执行者不一致，而它是 (request_id, analyzer, title) 去重键的一半、
//     也是报告里的归属，于是去重键被悄悄劈成两半。显式失败，不静默纠正。
//   - 重复标题：同一个分析器的结果里 (analyzer, title) 必须唯一，因为它就是去重键。
//     两条同标题的结论写下去只会剩一行（upsert 把它们叠在一起），而 RunOne 却返回两条，
//     调用方看到的数和库里的数对不上。静默合并 = 悄悄丢数据，所以显式报错，
//     由分析器作者给出可区分的标题。
func validateResults(analyzerName string, results []analyzer.Result) error {
	seen := make(map[string]struct{}, len(results))
	for _, r := range results {
		if r.Analyzer != analyzerName {
			return fmt.Errorf("analyzer %q returned a result stamped with analyzer %q", analyzerName, r.Analyzer)
		}
		if _, dup := seen[r.Title]; dup {
			return fmt.Errorf("analyzer %q produced duplicate title %q", analyzerName, r.Title)
		}
		seen[r.Title] = struct{}{}
	}
	return nil
}

// safeAnalyze 隔离单个分析器的 panic：把它变成显式错误，而不是一条伪造的结论。
//
// 命名返回值 err 必须在这里被赋值——recover 只能在 defer 里调用，而 defer 无法改变
// 已经返回的值，只有具名返回值才能让调用方看见这次失败。panic 时 out 保持 nil：
// 不返回半截结论，调用方不会把"跑到一半的结果"当成完整结果写库。
func safeAnalyze(a analyzer.Analyzer, rec httpreq.Record) (out []analyzer.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = fmt.Errorf("analyzer %q panicked: %v", a.Name(), r)
		}
	}()
	return a.Analyze(rec), nil
}

// loadRecord 取一条请求的全部证据列，外加它所属的 run_id。
//
// **这个函数拿不到原始输入缓冲区**：库里只有几段各自独立的字节列，没有它们曾经指向的整包。
// 所以它用 httpreq.RawFromColumn 把每一列包成 Raw——那只是"把库里的值搬进 Record"，
// 不构成"这段证据来自输入"的证明。也正因如此，**把证据写进库的那一侧必须自己校验**
// （store.InsertOrMergeRequest 校验每个字段是不是合法区间、url_raw 是否落在 request_line
// 之内）；读路径不重复那套校验，它只是搬运工。
//
// resp_body/req_body 在库里是可空 BLOB，扫进 []byte 时 NULL 会得到 nil：pipeline 只需要
// "能交给分析器的字节"，nil 与 []byte{} 的区别（是否抓到过响应体）由 store 的合并语义负责，
// 这里不额外区分。
func loadRecord(db *sql.DB, id int64) (httpreq.Record, int64, error) {
	var (
		rec            httpreq.Record
		runID          int64
		schemeCaptured int
		urlRaw         []byte
		requestLine    []byte
		reqHeaders     []byte
		reqBody        []byte
		respHeaders    []byte
		respBody       []byte
	)
	err := db.QueryRow(
		`SELECT run_id, method, scheme, scheme_captured, host_key, path, query_keys,
		        url_raw, request_line, req_headers, req_body, resp_status, resp_headers, resp_body
		 FROM request WHERE id=?`, id,
	).Scan(&runID, &rec.Method, &rec.Scheme, &schemeCaptured, &rec.HostKey, &rec.Path, &rec.QueryKeys,
		&urlRaw, &requestLine, &reqHeaders, &reqBody, &rec.RespStatus, &respHeaders, &respBody)
	if err != nil {
		return httpreq.Record{}, 0, fmt.Errorf("load request %d: %w", id, err)
	}
	rec.SchemeCaptured = schemeCaptured != 0
	rec.URLRaw = httpreq.RawFromColumn(urlRaw)
	rec.RequestLine = httpreq.RawFromColumn(requestLine)
	rec.ReqHeaders = httpreq.RawFromColumn(reqHeaders)
	rec.ReqBody = httpreq.RawFromColumn(reqBody)
	rec.RespHeaders = httpreq.RawFromColumn(respHeaders)
	rec.RespBody = httpreq.RawFromColumn(respBody)
	return rec, runID, nil
}
