package store

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// unconditionalRefreshUpsert 是**旧缺陷的写法**，故意抄进了测试：不管这次观测有没有带响应，
// 四列一起换成 excluded 的值。它是触发器 request_evidence_never_cleared 存在的理由。
//
// 这段 SQL 不属于产品代码（产品代码用的是 upsertRequestSQL 的分列谓词），所以它留在这里
// 作为"缺陷若复发会被谁拦住"的证据。
const unconditionalRefreshUpsert = `INSERT INTO request(run_id, source, method, scheme, scheme_captured,
        host_key, path, query_keys, url_raw, request_line, req_headers, req_body,
        resp_status, resp_headers, resp_body, dedup_key, hit_count, first_seen, last_seen, raw_ref)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)
    ON CONFLICT(run_id, dedup_key) DO UPDATE SET
        hit_count    = hit_count + 1,
        last_seen    = excluded.last_seen,
        raw_ref      = excluded.raw_ref,
        resp_status  = excluded.resp_status,
        resp_headers = excluded.resp_headers,
        resp_body    = excluded.resp_body`

// TestTriggerRefusesBlankedResponseEvidence 是 Finding 4 的第三层守卫：
//
//  1. 先落一条带响应证据的记录；
//  2. 用**旧缺陷的写法**（无条件刷新）拿一条"什么都没抓到"的观测去覆盖：触发器必须 ABORT，
//     而且那一行必须原样不动（BEFORE UPDATE + RAISE，不是事后回滚）；
//  3. 用产品代码的正确写法拿同一条观测去合并：允许，证据一列都不许丢。
//
// 去掉 schema_v1.sql 里的触发器，第 2 步会成功，本测试立刻变红——这就是它存在的意义。
func TestTriggerRefusesBlankedResponseEvidence(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	withResp := responseFixture(t)
	id, _, err := InsertOrMergeRequest(db, runID, "import", withResp, "raw/1")
	if err != nil {
		t.Fatalf("insert with response: %v", err)
	}

	// 一条只抓到请求的观测：status 0、无响应头、无响应体。
	noResp := withResp
	noResp.RespStatus = 0
	noResp.RespHeaders = httpreq.Raw{}
	noResp.RespBody = httpreq.Raw{}
	dedup := httpreq.DedupKey(noResp.Method, noResp.URLNormalized(), noResp.ReqBody.Bytes())

	_, err = db.Exec(unconditionalRefreshUpsert,
		runID, "import", noResp.Method, noResp.Scheme, 0, noResp.HostKey, noResp.Path, noResp.QueryKeys,
		noResp.URLRaw.String(), noResp.RequestLine.String(), noResp.ReqHeaders.String(), noResp.ReqBody.Bytes(),
		noResp.RespStatus, noResp.RespHeaders.String(), noResp.RespBody.Bytes(),
		dedup, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "raw/2",
	)
	if err == nil {
		t.Fatal("the trigger let an unconditional refresh blank the captured response evidence")
	}
	if !strings.Contains(err.Error(), "refusing to blank captured response evidence") {
		t.Fatalf("the refusal must come from the trigger, got: %v", err)
	}

	// 被拒绝的那次 UPDATE 一个字节都不许留下。
	status, headers, body, rawRef := readResponseEvidence(t, db, id)
	if status != 200 || headers != "Content-Type: text/plain\n" || !body.Valid || body.String != "ok" || rawRef != "raw/1" {
		t.Fatalf("a rejected update changed the row: status=%d headers=%q body=%v raw_ref=%q",
			status, headers, body, rawRef)
	}

	// 正确的写法（分列谓词）用同一条观测合并：允许，且证据原样。
	if _, merged, err := InsertOrMergeRequest(db, runID, "import", noResp, "raw/3"); err != nil {
		t.Fatalf("the guarded merge must be permitted, got: %v", err)
	} else if !merged {
		t.Fatal("expected the observation to merge into the existing row")
	}
	status, headers, body, rawRef = readResponseEvidence(t, db, id)
	if status != 200 {
		t.Fatalf("resp_status = %d, want 200 (a response-less observation must not zero it)", status)
	}
	if headers != "Content-Type: text/plain\n" {
		t.Fatalf("resp_headers = %q, want the captured block", headers)
	}
	if !body.Valid || body.String != "ok" {
		t.Fatalf("resp_body = %v, want \"ok\"", body)
	}
	if rawRef != "raw/1" {
		t.Fatalf("raw_ref = %q, want \"raw/1\" (it must keep pointing at the packet with the response)", rawRef)
	}
}

// TestTriggerExists 在 schema 层面也钉一次：删掉触发器（无论是有意还是被一次糟糕的迁移丢掉），
// 上面那条行为测试会红，这一条会先给出"触发器不见了"这个更直接的原因。
func TestTriggerExists(t *testing.T) {
	db := openTestDB(t)
	var name string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='trigger' AND name='request_evidence_never_cleared'`).Scan(&name)
	if err != nil {
		if err == sql.ErrNoRows {
			t.Fatal("the schema has no request_evidence_never_cleared trigger; response evidence can be blanked by an unconditional refresh")
		}
		t.Fatalf("look up the trigger: %v", err)
	}
}
