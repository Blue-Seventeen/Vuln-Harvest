package store

import (
	"path/filepath"
	"strings"
	"testing"
)

// 本文件钉住 schema v2 的两件事：**升级路径真的能走**，以及升级不许丢掉已经入库的证据。

// writeV1Database 在 path 上落一个**真实的 v1 库**（shape 由内嵌的 schema_v1.sql 给出，不是
// 手抄的一份），并写进一条 run / 一条请求 / 一条发现与一条 finding_event。
//
// 用真的 schema 文件而不是内联字符串：升级路径要对齐的形状是"上一版 build 建出来的库"，
// 手抄的夹具会随抄写者的记忆漂移，而 schema_v1.sql 是那份记忆本身。
// 返回 (runID, requestID, findingID)。
func writeV1Database(t *testing.T, path string) (int64, int64, int64) {
	t.Helper()
	db, err := Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer db.Close()

	// schema_v1.sql 不含 meta（版本行一直由 Migrate 写），这里按 v1 的落点把它补上。
	if _, err := db.Exec(`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO meta(key, value) VALUES('schema_version', '1');`); err != nil {
		t.Fatalf("create meta: %v", err)
	}
	if _, err := db.Exec(schemaV1); err != nil {
		t.Fatalf("apply schema_v1.sql: %v", err)
	}

	res, err := db.Exec(`INSERT INTO run(seed_kind, seed_value, scope_json, started_at, status)
		VALUES('url', 'http://v1.example', '{"authorized_until":"2026-01-31"}', '2026-01-02T03:04:05Z', 'done')`)
	if err != nil {
		t.Fatalf("insert v1 run: %v", err)
	}
	runID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("run id: %v", err)
	}
	res, err = db.Exec(`INSERT INTO request(run_id, source, method, scheme, scheme_captured, host_key, path,
			query_keys, url_raw, request_line, req_headers, req_body, resp_status, resp_headers, resp_body,
			dedup_key, hit_count, first_seen, last_seen, raw_ref)
		VALUES(?, 'import', 'POST', 'https', 1, 'v1.example', '/login', 'user',
			'/login?user=admin', 'POST /login?user=admin HTTP/1.1', 'Host: v1.example' || char(13,10) || 'Content-Type: application/json' || char(13,10),
			'{"user":"admin","password":"hunter2"}', 200,
			'Content-Type: application/json' || char(13,10),
			'{"ok":true}', 'dedup-v1', 3, '2026-01-02T03:04:05Z', '2026-01-02T03:05:05Z', 'inline')`,
		runID)
	if err != nil {
		t.Fatalf("insert v1 request: %v", err)
	}
	requestID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	res, err = db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
		VALUES(?, ?, 'secret', '请求头中出现明文口令', 'suspected', 60, 'High', '命中规则：明文口令；位置：请求头',
			'2026-01-02T03:04:06Z', '2026-01-02T03:04:06Z')`, runID, requestID)
	if err != nil {
		t.Fatalf("insert v1 finding: %v", err)
	}
	findingID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("finding id: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO finding_event(finding_id, actor, from_verdict, to_verdict, note, at)
		VALUES(?, 'human', 'suspected', 'confirmed', 'v1 event', '2026-01-02T03:04:07Z')`, findingID); err != nil {
		t.Fatalf("insert v1 finding_event: %v", err)
	}
	return runID, requestID, findingID
}

// TestMigrateUpgradesAV1DatabaseInPlace 是"不许要求用户删库"这句话的证据。
//
// 三步：造一个真的 v1 库并写入证据 → 跑一次 Migrate → 逐项核对形状变对了、而证据一个字节
// 都没少。核对项刻意分开写（版本、项目、run 的列、scope_json 的去向、三张表的行与内容），
// 因为"迁移成功"这句话在没有逐项核对时完全可能只是一次漂亮的半成品。
func TestMigrateUpgradesAV1DatabaseInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	runID, requestID, findingID := writeV1Database(t, path)

	// v1 里 run 有 scope_json、没有 project_id。
	db := mustOpenForTest(t, path)
	cols, err := tableColumns(db, "run")
	if err != nil {
		t.Fatalf("read the v1 run columns: %v", err)
	}
	if !cols["scope_json"] || cols["project_id"] {
		t.Fatalf("fixture is not the v1 shape: run columns = %v", cols)
	}

	if err := Migrate(db); err != nil {
		t.Fatalf("Migrate must upgrade a v1 database in place, got: %v", err)
	}

	// 1) 版本是 2，不是"迁移成功但版本还停在 1"。
	var version string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		t.Fatalf("read version: %v", err)
	}
	if version != schemaVersion {
		t.Fatalf("schema_version = %q after the upgrade, want %q", version, schemaVersion)
	}

	// 2) 默认项目被建出来，id 是 1，授权范围是空的（v1 那份 scope_json 属于 run，不属于项目）。
	var (
		projectID int64
		name      string
		scope     string
	)
	if err := db.QueryRow(`SELECT id, name, scope_json FROM project`).Scan(&projectID, &name, &scope); err != nil {
		t.Fatalf("read the default project: %v", err)
	}
	if projectID != 1 || name != DefaultProjectName {
		t.Fatalf("default project = (%d, %q), want (1, %q)", projectID, name, DefaultProjectName)
	}
	if scope != "{}" {
		t.Fatalf("default project scope_json = %q, want {} (v1 never wrote the run column either)", scope)
	}

	// 3) run 的形状：有 project_id、没有 scope_json，旧的 run 挂到了默认项目上。
	cols, err = tableColumns(db, "run")
	if err != nil {
		t.Fatalf("read the v2 run columns: %v", err)
	}
	if !cols["project_id"] {
		t.Fatalf("run has no project_id after the upgrade: %v", cols)
	}
	if cols["scope_json"] {
		t.Fatalf("run still carries scope_json after the upgrade (it moved to project): %v", cols)
	}
	var (
		gotProject int64
		seedValue  string
		status     string
	)
	if err := db.QueryRow(`SELECT project_id, seed_value, status FROM run WHERE id=?`, runID).
		Scan(&gotProject, &seedValue, &status); err != nil {
		t.Fatalf("read the upgraded run: %v", err)
	}
	if gotProject != 1 {
		t.Fatalf("run %d was left on project %d; every v1 run must land on the default project (1)", runID, gotProject)
	}
	if seedValue != "http://v1.example" || status != "done" {
		t.Fatalf("the upgrade rewrote run metadata: seed_value=%q status=%q", seedValue, status)
	}

	// 4) 证据一个字节都没少：请求的体、头、状态，发现的标题，都在原地。
	var (
		reqHeaders string
		reqBody    string
		respBody   string
		respStatus int64
		hits       int64
	)
	if err := db.QueryRow(`SELECT req_headers, req_body, resp_body, resp_status, hit_count FROM request WHERE id=?`,
		requestID).Scan(&reqHeaders, &reqBody, &respBody, &respStatus, &hits); err != nil {
		t.Fatalf("read the upgraded request: %v", err)
	}
	if reqBody != `{"user":"admin","password":"hunter2"}` || respBody != `{"ok":true}` {
		t.Fatalf("the upgrade changed the captured bodies: req_body=%q resp_body=%q", reqBody, respBody)
	}
	if !strings.Contains(reqHeaders, "Content-Type: application/json") || respStatus != 200 || hits != 3 {
		t.Fatalf("the upgrade changed response evidence: headers=%q status=%d hits=%d", reqHeaders, respStatus, hits)
	}
	var title string
	if err := db.QueryRow(`SELECT title FROM finding WHERE id=?`, findingID).Scan(&title); err != nil {
		t.Fatalf("read the upgraded finding: %v", err)
	}
	if title != "请求头中出现明文口令" {
		t.Fatalf("finding title after the upgrade = %q", title)
	}
	var events int
	if err := db.QueryRow(`SELECT COUNT(*) FROM finding_event`).Scan(&events); err != nil {
		t.Fatalf("count finding_event: %v", err)
	}
	if events != 1 {
		t.Fatalf("finding_event rows after the upgrade = %d, want 1", events)
	}

	// 5) project_id 的存在性仍然被守：一个不存在的项目号写不进去。升级上来的库没有那个外键
	//    （见 schema_v2.sql 的说明），所以这条守着的必须是触发器。
	if _, err := db.Exec(`INSERT INTO run(project_id, seed_kind, seed_value, started_at) VALUES(999, 'x', 'y', 'z')`); err == nil {
		t.Fatal("a run was written with project_id=999; the upgraded database lost its project reference guard")
	}
	if _, err := db.Exec(`UPDATE run SET project_id=999 WHERE id=?`, runID); err == nil {
		t.Fatal("a run was moved to project_id=999; the UPDATE guard is missing")
	}

	// 6) 重放是幂等的，而且两道闸门都接受升级后的库。
	if err := Migrate(db); err != nil {
		t.Fatalf("re-running Migrate on an upgraded database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := RequireSchemaAt(path); err != nil {
		t.Fatalf("RequireSchemaAt rejected the upgraded database: %v", err)
	}

	// 7) 升级之后再导入一条请求仍然走同一个默认批次与默认项目（端到端的一小步）。
	again := mustOpenForTest(t, path)
	reqID, runID2, merged, err := InsertOrMergeIntoDefaultRun(again, "seed", "import", sampleRec("/after-upgrade"), RawRefInline)
	if err != nil {
		t.Fatalf("import after the upgrade: %v", err)
	}
	if runID2 != runID || merged {
		t.Fatalf("import after the upgrade went to run %d (merged=%v), want the existing run %d", runID2, merged, runID)
	}
	var onProject int64
	if err := again.QueryRow(`SELECT r.project_id FROM request q JOIN run r ON r.id = q.run_id WHERE q.id=?`, reqID).Scan(&onProject); err != nil {
		t.Fatalf("read the project of the new request: %v", err)
	}
	if onProject != 1 {
		t.Fatalf("a request imported after the upgrade landed on project %d, want 1", onProject)
	}
}

// TestMigrateUpgradeKeepsTheEvidenceTriggers 确认升级路径没有把 v1 的证据守卫换成"没有守卫"：
// 升级之后的库仍然拒绝清空已经抓到的响应证据。
//
// 它守的是 migrateSchema "先改表、再执行 schema" 这个顺序：如果只是把 v1 的 run 改一改就
// 认为迁移完了，触发器不会在升级后的库上存在（而 v1 的库里它本来就在，所以这种退化很容易被
// 读成"升级成功"）。
func TestMigrateUpgradeKeepsTheEvidenceTriggers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	_, requestID, _ := writeV1Database(t, path)

	db := mustOpenForTest(t, path)
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := db.Exec(`UPDATE request SET resp_status=0 WHERE id=?`, requestID); err == nil {
		t.Fatal("the upgraded database let a captured response status be blanked")
	} else if !strings.Contains(err.Error(), "refusing to blank captured response evidence") {
		t.Fatalf("the evidence trigger fired with the wrong reason: %v", err)
	}
	if _, err := db.Exec(`UPDATE request SET resp_body=NULL WHERE id=?`, requestID); err == nil {
		t.Fatal("the upgraded database let a captured response body be dropped")
	}
}
