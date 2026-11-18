package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// 本文件钉住项目维度的存储层：建项目、列卡片读数、默认项目那条回退、以及**项目隔离的写侧**
// （两个项目各自的第一条请求各自开一批，谁也不落进对方的批次）。

// projectFixture 是 newReadFixture 的别名——它已经提供了 Migrate 过的库与两个种子方法。
// 单独起一个名字是为了让这份文件的用例读起来与项目有关，而不是"读侧夹具"。
func projectFixture(t *testing.T) *readFixture {
	t.Helper()
	return newReadFixture(t)
}

func TestCreateProjectStoresNameScopeAndNotes(t *testing.T) {
	f := projectFixture(t)
	now := time.Date(2026, 11, 18, 10, 0, 0, 0, time.Local)

	p, err := CreateProject(f.db, "  客户 A  ", "2026-12-31", "合同附件 2")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if p.Name != "客户 A" {
		t.Fatalf("name = %q, want the trimmed %q", p.Name, "客户 A")
	}
	if p.Status != "active" {
		t.Fatalf("status = %q, want active", p.Status)
	}
	if p.Notes != "合同附件 2" {
		t.Fatalf("notes = %q", p.Notes)
	}
	if p.AuthorizedUntil == nil || *p.AuthorizedUntil != "2026-12-31" {
		t.Fatalf("authorized_until = %v, want 2026-12-31", p.AuthorizedUntil)
	}
	// 天数是拿"今天"算的，所以这里只断言它与 ReadAuthorization 的答案一致（同一份实现）。
	scope, err := LoadProjectScopeJSON(f.db, p.ID)
	if err != nil {
		t.Fatalf("LoadProjectScopeJSON: %v", err)
	}
	auth, err := ReadAuthorization(scope, now)
	if err != nil {
		t.Fatalf("ReadAuthorization: %v", err)
	}
	if auth == nil || auth.Until != "2026-12-31" {
		t.Fatalf("scope_json %q does not round-trip authorized_until: %+v", scope, auth)
	}

	// 没给授权日期时 scope_json 是 '{}'：这一格"没有授权信息"，不是 {"authorized_until":""}。
	q, err := CreateProject(f.db, "没有授权日", "", "")
	if err != nil {
		t.Fatalf("CreateProject(no date): %v", err)
	}
	empty, err := LoadProjectScopeJSON(f.db, q.ID)
	if err != nil {
		t.Fatalf("LoadProjectScopeJSON: %v", err)
	}
	if strings.TrimSpace(empty) != "{}" {
		t.Fatalf("scope_json = %q, want {}", empty)
	}
	if q.AuthorizedUntil != nil || q.DaysLeft != nil {
		t.Fatalf("a project without authorized_until must have nil date fields, got %v / %v",
			q.AuthorizedUntil, q.DaysLeft)
	}
	if q.LastActivity != nil || q.LastActivityText != "—" {
		t.Fatalf("a project with no activity must render —, got %v / %q", q.LastActivity, q.LastActivityText)
	}
}

func TestCreateProjectRejectsEmptyNameBadDateAndDuplicates(t *testing.T) {
	f := projectFixture(t)

	if _, err := CreateProject(f.db, "   ", "", ""); !errors.Is(err, ErrProjectNameRequired) {
		t.Fatalf("empty name error = %v, want ErrProjectNameRequired", err)
	}
	if _, err := CreateProject(f.db, "坏日期", "2026-02-30", ""); !errors.Is(err, ErrProjectDateInvalid) {
		t.Fatalf("bad date error = %v, want ErrProjectDateInvalid", err)
	}
	if _, err := CreateProject(f.db, "重名", "", ""); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if _, err := CreateProject(f.db, "重名", "", ""); !errors.Is(err, ErrProjectNameTaken) {
		t.Fatalf("duplicate error = %v, want ErrProjectNameTaken", err)
	}
	// 拒绝而不是自动改名：库里必须仍然只有一行"重名"。
	var n int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM project WHERE name='重名'`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("%d rows named 重名, want 1 (a duplicate must be refused, not renamed)", n)
	}

	// 第二道：绕过 CreateProject 直接 INSERT 也要被 schema 的触发器挡住。
	_, err := f.db.Exec(`INSERT INTO project(name, status, scope_json, created_at) VALUES('重名','active','{}','2026-11-18T00:00:00Z')`)
	if err == nil {
		t.Fatal("a raw duplicate INSERT was accepted: the project_name_must_be_unique trigger is not in place")
	}
	if !strings.Contains(err.Error(), "unique") {
		t.Fatalf("raw duplicate INSERT refused with %q, want the trigger's message", err)
	}
}

func TestLoadProjectSummariesCountsPerProject(t *testing.T) {
	f := projectFixture(t)
	a, err := CreateProject(f.db, "A", "", "")
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	b, err := CreateProject(f.db, "B", "", "")
	if err != nil {
		t.Fatalf("create B: %v", err)
	}

	// A：两条请求、一条发现；B：一条请求、零发现。批次也是各自开的（见写侧的用例）。
	var runA int64
	rec := func(host, path string) int64 {
		f.t.Helper()
		id, runID, _, err := InsertOrMergeIntoProjectRun(f.db, a.ID, "", "import", recordFor(host, path), RawRefInline)
		if err != nil {
			f.t.Fatalf("insert into A: %v", err)
		}
		runA = runID
		return id
	}
	reqA1 := rec("a.example", "/1")
	rec("a.example", "/2")
	f.finding(runA, reqA1, "High", "私钥")
	if _, _, _, err := InsertOrMergeIntoProjectRun(f.db, b.ID, "", "import", recordFor("b.example", "/1"), RawRefInline); err != nil {
		f.t.Fatalf("insert into B: %v", err)
	}

	list, err := LoadProjectSummaries(f.db, time.Now())
	if err != nil {
		t.Fatalf("LoadProjectSummaries: %v", err)
	}
	if len(list) != 3 { // 默认项目 + A + B
		t.Fatalf("%d projects, want 3 (the default one plus A and B)", len(list))
	}
	byName := map[string]ProjectSummary{}
	for _, p := range list {
		byName[p.Name] = p
	}
	aSum, bSum := byName["A"], byName["B"]
	if aSum.RequestCount != 2 || aSum.FindingCount != 1 || aSum.RunCount != 1 {
		t.Fatalf("A = {runs:%d requests:%d findings:%d}, want {1,2,1}", aSum.RunCount, aSum.RequestCount, aSum.FindingCount)
	}
	if bSum.RequestCount != 1 || bSum.FindingCount != 0 || bSum.RunCount != 1 {
		t.Fatalf("B = {runs:%d requests:%d findings:%d}, want {1,1,0}", bSum.RunCount, bSum.RequestCount, bSum.FindingCount)
	}
	if aSum.LastActivity == nil || aSum.LastActivityText == "—" {
		t.Fatalf("A has activity but last_activity = %v / %q", aSum.LastActivity, aSum.LastActivityText)
	}

	// 隔离：B 的计数里不许出现 A 的任何一行（这正是这一版最重要的不变式在存储层的形状）。
	if bSum.RequestCount != 1 {
		t.Fatalf("B sees %d requests; A's two requests must not leak into B", bSum.RequestCount)
	}

	// 单项目读：不存在的项目是 ErrProjectNotFound，不是"零个项目"。
	if _, err := LoadProjectSummary(f.db, 999, time.Now()); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("LoadProjectSummary(999) = %v, want ErrProjectNotFound", err)
	}
}

func TestDefaultProjectAndResolve(t *testing.T) {
	f := projectFixture(t)
	def, err := DefaultProjectID(f.db)
	if err != nil {
		t.Fatalf("DefaultProjectID: %v", err)
	}
	if def == 0 {
		t.Fatal("DefaultProjectID = 0 on a migrated database; Migrate must create the default project")
	}
	var name string
	if err := f.db.QueryRow(`SELECT name FROM project WHERE id=?`, def).Scan(&name); err != nil {
		t.Fatalf("read default project: %v", err)
	}
	if name != DefaultProjectName {
		t.Fatalf("default project name = %q, want %q", name, DefaultProjectName)
	}

	// 0 是"没点名" → 默认项目；这是 MCP 现有工具继续可用的那条回退。
	got, err := ResolveProjectID(f.db, 0)
	if err != nil || got != def {
		t.Fatalf("ResolveProjectID(0) = %d, %v; want the default project %d", got, err, def)
	}
	// 点名的必须存在：一个手误的 id 不许被折成默认项目。
	if _, err := ResolveProjectID(f.db, 999); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("ResolveProjectID(999) = %v, want ErrProjectNotFound", err)
	}
	if _, err := ResolveProjectID(f.db, -1); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("ResolveProjectID(-1) = %v, want ErrProjectNotFound", err)
	}
}

func TestInsertOrMergeIntoProjectRunKeepsBatchesPerProject(t *testing.T) {
	f := projectFixture(t)
	a, err := CreateProject(f.db, "A", "", "")
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	b, err := CreateProject(f.db, "B", "", "")
	if err != nil {
		t.Fatalf("create B: %v", err)
	}

	_, runA, _, err := InsertOrMergeIntoProjectRun(f.db, a.ID, "", "import", recordFor("a.example", "/1"), RawRefInline)
	if err != nil {
		t.Fatalf("A: %v", err)
	}
	// A 里已经有批次了，B 的第一条请求必须**另开一批**，而不是写进 A 的那一批。
	idB, runB, _, err := InsertOrMergeIntoProjectRun(f.db, b.ID, "", "import", recordFor("b.example", "/1"), RawRefInline)
	if err != nil {
		t.Fatalf("B: %v", err)
	}
	if runB == 0 {
		t.Fatal("B's first request did not get a batch")
	}
	if runB == runA {
		t.Fatalf("B's first request landed in A's batch %d: batches must be per project", runB)
	}
	var projectOfB int64
	if err := f.db.QueryRow(`SELECT project_id FROM run WHERE id=?`, runB).Scan(&projectOfB); err != nil {
		t.Fatalf("read run: %v", err)
	}
	if projectOfB != b.ID {
		t.Fatalf("B's batch belongs to project %d, want %d", projectOfB, b.ID)
	}

	// 第二批写进 B 时仍然落在 B 自己的那一批（不是整库最新一批的规则被项目化之后的效果）。
	if _, runB2, _, err := InsertOrMergeIntoProjectRun(f.db, b.ID, "", "import", recordFor("b.example", "/2"), RawRefInline); err != nil {
		t.Fatalf("B second: %v", err)
	} else if runB2 != runB {
		t.Fatalf("B's second request went into batch %d, want the project's batch %d", runB2, runB)
	}

	// B 的请求不可能出现在 A 的批次里：它必须落在 B 自己那一批。
	var batchOfB int64
	if err := f.db.QueryRow(`SELECT run_id FROM request WHERE id=?`, idB).Scan(&batchOfB); err != nil {
		t.Fatalf("read request run: %v", err)
	}
	if batchOfB != runB {
		t.Fatalf("B's request is in batch %d, want %d", batchOfB, runB)
	}
}

func TestInsertOrMergeIntoDefaultRunGoesToTheDefaultProject(t *testing.T) {
	f := projectFixture(t)
	def, err := DefaultProjectID(f.db)
	if err != nil {
		t.Fatalf("DefaultProjectID: %v", err)
	}
	// 先建另一个项目并让它有一批数据：默认项目的规则不许被"整库最新一批"带走。
	other, err := CreateProject(f.db, "另一个项目", "", "")
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	if _, _, _, err := InsertOrMergeIntoProjectRun(f.db, other.ID, "", "import", recordFor("other.example", "/x"), RawRefInline); err != nil {
		t.Fatalf("insert into other: %v", err)
	}
	if _, runID, _, err := InsertOrMergeIntoDefaultRun(f.db, "", "import", recordFor("def.example", "/y"), RawRefInline); err != nil {
		t.Fatalf("InsertOrMergeIntoDefaultRun: %v", err)
	} else {
		var projectID int64
		if err := f.db.QueryRow(`SELECT project_id FROM run WHERE id=?`, runID).Scan(&projectID); err != nil {
			t.Fatalf("read run: %v", err)
		}
		if projectID != def {
			t.Fatalf("the default path wrote into project %d, want the default project %d", projectID, def)
		}
	}
}

// recordFor 造一条最小的可落库请求记录（与 readFixture.request 用的是同一个形状）。
func recordFor(host, path string) httpreq.Record {
	raw := httpreq.Slice([]byte("http://"+host+path), 0, len("http://"+host+path))
	return httpreq.Record{Method: "GET", Scheme: "http", HostKey: host, Path: path, URLRaw: raw}
}
