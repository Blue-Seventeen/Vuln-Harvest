package store

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// unconditionalRefreshUpsert 是**旧缺陷的写法**，故意抄进了测试：不管这次观测有没有带响应，
// 四列一起换成 excluded 的值。它是触发器 response_evidence_never_cleared 存在的理由。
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

// TestTriggerRefusesAPartialBlankOfCapturedEvidence 钉住"触发器按列判定"这一半。
//
// 评审实测的漏洞：旧触发器只在**三列同时**归零时 abort，于是发现 3 的原始形状作为一条直接
// UPDATE（状态保留、头和体被清空）会被安静接受——证据没了，触发器一声不响。下面每一条都只让
// **一列**退化，其余列保持原值；任何一条被放行都说明判据又退回"三列同时"了。
func TestTriggerRefusesAPartialBlankOfCapturedEvidence(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		headers string
		body    any // nil 绑成 NULL
	}{
		{
			// 评审实测的那一条：status 保留 200，头与体被清空。
			name:   "status kept, headers and body blanked",
			status: 200, headers: "", body: nil,
		},
		{
			name:   "only the headers blanked",
			status: 200, headers: "", body: "ok",
		},
		{
			name:   "only the body blanked",
			status: 200, headers: "Content-Type: text/plain\n", body: nil,
		},
		{
			name:   "only the status zeroed",
			status: 0, headers: "Content-Type: text/plain\n", body: "ok",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := openTestDB(t)
			runID, err := EnsureRun(db, "url", "http://example.com")
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			id, _, err := InsertOrMergeRequest(db, runID, "import", responseFixture(t), "raw/1")
			if err != nil {
				t.Fatalf("insert with response: %v", err)
			}

			_, err = db.Exec(`UPDATE request SET resp_status=?, resp_headers=?, resp_body=? WHERE id=?`,
				c.status, c.headers, c.body, id)
			if err == nil {
				t.Fatal("the UPDATE blanked captured response evidence and was accepted")
			}
			if !strings.Contains(err.Error(), "refusing to blank captured response evidence") {
				t.Fatalf("the refusal must come from the trigger, got: %v", err)
			}

			// BEFORE UPDATE + RAISE：一个字节都不许留下。
			status, headers, body, rawRef := readResponseEvidence(t, db, id)
			if status != 200 || headers != "Content-Type: text/plain\n" || !body.Valid || body.String != "ok" || rawRef != "raw/1" {
				t.Fatalf("a rejected update changed the row: status=%d headers=%q body=%v raw_ref=%q",
					status, headers, body, rawRef)
			}
		})
	}
}

// TestMergeAllowsALegitimateNoBodyRefresh 钉住触发器的另一侧：一条**真的**没有响应体的新响应
// （204 / HEAD）必须能合并进来，不许被触发器拦下。
//
// 合并的语义是"证据的并集"，不是"整体替换"：新观测带来了状态与响应头，于是这两列刷新；
// 它没有体，于是旧的体原样留着（发现 3 的规则：不许销毁没被替换的证据）。触发器看到的
// new.resp_body 就是旧值，所以够不到 abort。这一条与上一条互为反面：把触发器的 WHEN 写成
// "任何 UPDATE 都不许碰 resp_*" 会让它变红。
func TestMergeAllowsALegitimateNoBodyRefresh(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	first := responseFixture(t)
	second := first
	second.RespStatus = 204
	second.RespHeaders = rawText("Content-Length: 0\n")
	second.RespBody = httpreq.Raw{} // 204 本来就没有体：这一列"没东西要说"

	id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
	if err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if _, merged, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2"); err != nil {
		t.Fatalf("a legitimate 204 refresh must be allowed, got: %v", err)
	} else if !merged {
		t.Fatal("expected the observation to merge")
	}

	status, headers, body, rawRef := readResponseEvidence(t, db, id)
	if status != 204 {
		t.Fatalf("resp_status = %d, want 204 (the new response's status)", status)
	}
	if headers != "Content-Length: 0\n" {
		t.Fatalf("resp_headers = %q, want the new block", headers)
	}
	if !body.Valid || body.String != "ok" {
		t.Fatalf("resp_body = %v, want the earlier captured body (a 204 observation has no body to say)", body)
	}
	if rawRef != "raw/2" {
		t.Fatalf("raw_ref = %q, want \"raw/2\" (the newest observation that contributed response evidence)", rawRef)
	}
}

// triggerNames 列出库里所有触发器名（排序），用于"只剩哪一个"这类断言。
func triggerNames(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name`)
	if err != nil {
		t.Fatalf("list triggers: %v", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan trigger name: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate triggers: %v", err)
	}
	return names
}

// TestMigrateRenamesTheOldTrigger 是"改名真的到达了已经建过的库"的判据。
//
// `CREATE TRIGGER IF NOT EXISTS` 只会**再加一个**：上一版库里那个名字（读起来比它守的范围
// 更宽的那个）会一直躺在 sqlite_master 里——而这个产品的库正是长期保存的证据库，它们会带着
// 老名字活很久。schema_v1.sql 里那句 `DROP TRIGGER IF EXISTS
// request_evidence_never_cleared;` 就是为它们写的。
//
// 变异（删掉那句 DROP）：本用例在 `Migrate` 之后仍然看到两个触发器，红。
func TestMigrateRenamesTheOldTrigger(t *testing.T) {
	db := openTestDB(t) // 已经迁移过：新名字的触发器在
	if _, err := db.Exec(`DROP TRIGGER response_evidence_never_cleared`); err != nil {
		t.Fatalf("build the previous-version shape (drop the new trigger): %v", err)
	}
	const oldTrigger = `CREATE TRIGGER request_evidence_never_cleared
BEFORE UPDATE ON request
WHEN (old.resp_status <> 0 AND new.resp_status = 0)
  OR (old.resp_headers <> '' AND new.resp_headers = '')
  OR (old.resp_body IS NOT NULL AND new.resp_body IS NULL)
BEGIN SELECT RAISE(ABORT, 'refusing to blank captured response evidence'); END;`
	if _, err := db.Exec(oldTrigger); err != nil {
		t.Fatalf("install the old trigger: %v", err)
	}
	if got := evidenceTriggers(t, db); len(got) != 1 || got[0] != "request_evidence_never_cleared" {
		t.Fatalf("fixture is not the old shape: evidence triggers = %v", got)
	}

	if err := Migrate(db); err != nil {
		t.Fatalf("re-run the migration on a database that carries the old trigger name: %v", err)
	}

	got := evidenceTriggers(t, db)
	if len(got) != 1 || got[0] != "response_evidence_never_cleared" {
		t.Fatalf("after re-running the migration the database carries %v; want only "+
			"response_evidence_never_cleared (the old name reads wider than what it guards)", got)
	}
}

// evidenceTriggers 只返回"守证据"的那一族触发器（名字里带 evidence_never_cleared）。
//
// 不能再用"库里只有一个触发器"当判据：v2 多了两条 run_project_must_exist_*（升级上来的库
// 没有 project_id 外键，靠它们守）。把这条断言收窄到本用例真正关心的那一族，比放宽成
// "至少有一个"强——后者会让"新旧两个证据触发器同时存在"这件事悄悄过关。
func evidenceTriggers(t *testing.T, db *sql.DB) []string {
	t.Helper()
	var out []string
	for _, name := range triggerNames(t, db) {
		if strings.Contains(name, "evidence_never_cleared") {
			out = append(out, name)
		}
	}
	return out
}

// TestTriggerExists 在 schema 层面也钉一次：删掉触发器（无论是有意还是被一次糟糕的迁移丢掉），
// 上面那些行为测试会红，这一条会先给出"触发器不见了"这个更直接的原因。
//
// 名字是 response_evidence_never_cleared：它守的只是**响应**证据的三列。请求侧的列不在任何
// SQL 守卫之内（schema_v1.sql 的注释里写着这条边界），老名字（request_evidence_never_cleared）
// 由 TestMigrateRenamesTheOldTrigger 钉住"迁移之后不再存在"。
func TestTriggerExists(t *testing.T) {
	db := openTestDB(t)
	var name string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='trigger' AND name='response_evidence_never_cleared'`).Scan(&name)
	if err != nil {
		if err == sql.ErrNoRows {
			t.Fatal("the schema has no response_evidence_never_cleared trigger; response evidence can be blanked by an unconditional refresh")
		}
		t.Fatalf("look up the trigger: %v", err)
	}
}
