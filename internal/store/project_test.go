package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// 本文件钉住项目维度的存储层（多库布局）：建项目、列卡片读数、默认项目那条回退、以及
// **项目隔离的写侧**（两个项目各自的第一条请求各自开一批，谁也不落进对方的批次）。
//
// 与单库时代的差别只在"传进来哪个 *sql.DB"：LoadX / InsertOrMergeIntoProjectRun 的签名与
// 行为逐字未变，变化发生在**夹具**里——一个项目现在是一个注册表行 + 一个数据库文件。

// registryFixture 是一个已建好默认项目的临时数据目录：注册表 + 默认项目库。
type registryFixture struct {
	t   *testing.T
	reg *Registry
	db  *sql.DB // 默认项目的库
	dir string
}

func newRegistryFixture(t *testing.T) *registryFixture {
	t.Helper()
	dir := t.TempDir()
	reg, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	t.Cleanup(func() { reg.Close() })
	id, err := reg.DefaultProjectID()
	if err != nil {
		t.Fatalf("DefaultProjectID: %v", err)
	}
	if id == 0 {
		t.Fatal("DefaultProjectID = 0 on a fresh data directory; OpenRegistry must create the default project")
	}
	db, err := reg.OpenProjectDB(id)
	if err != nil {
		t.Fatalf("OpenProjectDB(%d): %v", id, err)
	}
	return &registryFixture{t: t, reg: reg, db: db, dir: dir}
}

// projectFixture 这个名字保留下来，让本文件的用例读起来与项目有关。
func projectFixture(t *testing.T) *registryFixture {
	t.Helper()
	return newRegistryFixture(t)
}

func TestCreateProjectStoresNameScopeAndNotes(t *testing.T) {
	f := projectFixture(t)
	now := time.Date(2026, 11, 18, 10, 0, 0, 0, time.Local)

	p, err := f.reg.CreateProject("  客户 A  ", "2026-12-31", "合同附件 2")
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
	// db_path 是项目库的绝对路径，且真的在磁盘上；size_bytes 是 os.Stat 量出来的。
	if !filepath.IsAbs(p.DBPath) {
		t.Fatalf("db_path = %q, want an absolute path", p.DBPath)
	}
	if _, err := filepath.Abs(p.DBPath); err != nil {
		t.Fatalf("db_path %q does not resolve: %v", p.DBPath, err)
	}
	if p.SizeBytes <= 0 {
		t.Fatalf("size_bytes = %d, want the real file size of %s", p.SizeBytes, p.DBPath)
	}
	if got, want := filepath.Dir(p.DBPath), filepath.Join(f.dir, projectDBDirName); got != want {
		t.Fatalf("db_path directory = %q, want %q", got, want)
	}

	// 授权范围在注册表里是一列，在界面看到的 scope_json 里是同一个事实的等价写法。
	scope, err := f.reg.ProjectScopeJSON(p.ID)
	if err != nil {
		t.Fatalf("ProjectScopeJSON: %v", err)
	}
	if strings.TrimSpace(scope) != `{"authorized_until":"2026-12-31"}` {
		t.Fatalf("scope JSON = %q, want authorized_until", scope)
	}
	auth, err := f.reg.Authorization(p.ID, now)
	if err != nil {
		t.Fatalf("Authorization: %v", err)
	}
	if auth == nil || auth.Until != "2026-12-31" {
		t.Fatalf("authorization = %+v, want until 2026-12-31", auth)
	}
	// 项目库里的影子行必须跟着注册表：run.project_id 的外键/触发器指着它。
	local, err := f.reg.OpenProjectDB(p.ID)
	if err != nil {
		t.Fatalf("OpenProjectDB: %v", err)
	}
	var localScope string
	if err := local.QueryRow(`SELECT scope_json FROM project WHERE id=?`, p.ID).Scan(&localScope); err != nil {
		t.Fatalf("read the project row of the new database: %v", err)
	}
	if localScope != scope {
		t.Fatalf("the project database carries scope_json %q, the registry says %q", localScope, scope)
	}

	// 没给授权日期时注册表记 NULL：这一格"没有授权信息"，不是 {"authorized_until":""}。
	q, err := f.reg.CreateProject("没有授权日", "", "")
	if err != nil {
		t.Fatalf("CreateProject(no date): %v", err)
	}
	empty, err := f.reg.ProjectScopeJSON(q.ID)
	if err != nil {
		t.Fatalf("ProjectScopeJSON: %v", err)
	}
	if strings.TrimSpace(empty) != "{}" {
		t.Fatalf("scope JSON = %q, want {}", empty)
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

	if _, err := f.reg.CreateProject("   ", "", ""); !errors.Is(err, ErrProjectNameRequired) {
		t.Fatalf("empty name error = %v, want ErrProjectNameRequired", err)
	}
	if _, err := f.reg.CreateProject("坏日期", "2026-02-30", ""); !errors.Is(err, ErrProjectDateInvalid) {
		t.Fatalf("bad date error = %v, want ErrProjectDateInvalid", err)
	}
	if _, err := f.reg.CreateProject("重名", "", ""); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if _, err := f.reg.CreateProject("重名", "", ""); !errors.Is(err, ErrProjectNameTaken) {
		t.Fatalf("duplicate error = %v, want ErrProjectNameTaken", err)
	}
	// 拒绝而不是自动改名：注册表里必须仍然只有一行"重名"。
	var n int
	if err := f.reg.RegistryDB().QueryRow(`SELECT COUNT(*) FROM project WHERE name='重名'`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("%d rows named 重名, want 1 (a duplicate must be refused, not renamed)", n)
	}

	// 第二道：绕过 CreateProject 直接 INSERT 也要被注册表 schema 的触发器挡住。
	_, err := f.reg.RegistryDB().Exec(`INSERT INTO project(name, db_path, created_at)
		VALUES('重名','C:/x.db','2026-11-18T00:00:00Z')`)
	if err == nil {
		t.Fatal("a raw duplicate INSERT was accepted: the project_name_must_be_unique trigger is not in place")
	}
	if !strings.Contains(err.Error(), "unique") {
		t.Fatalf("raw duplicate INSERT refused with %q, want the trigger's message", err)
	}
}

func TestLoadProjectSummariesCountsPerProject(t *testing.T) {
	f := projectFixture(t)
	a, err := f.reg.CreateProject("A", "", "")
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	b, err := f.reg.CreateProject("B", "", "")
	if err != nil {
		t.Fatalf("create B: %v", err)
	}

	dbA, err := f.reg.OpenProjectDB(a.ID)
	if err != nil {
		t.Fatalf("open A: %v", err)
	}
	dbB, err := f.reg.OpenProjectDB(b.ID)
	if err != nil {
		t.Fatalf("open B: %v", err)
	}

	// A：两条请求、一条发现；B：一条请求、零发现。批次也是各自开的（见写侧的用例）。
	var runA int64
	rec := func(host, path string) int64 {
		f.t.Helper()
		id, runID, _, err := InsertOrMergeIntoProjectRun(dbA, a.ID, "", "import", recordFor(host, path), RawRefInline)
		if err != nil {
			f.t.Fatalf("insert into A: %v", err)
		}
		runA = runID
		return id
	}
	reqA1 := rec("a.example", "/1")
	rec("a.example", "/2")
	insertFindingRow(t, dbA, runA, reqA1, "High", "私钥")
	if _, _, _, err := InsertOrMergeIntoProjectRun(dbB, b.ID, "", "import", recordFor("b.example", "/1"), RawRefInline); err != nil {
		f.t.Fatalf("insert into B: %v", err)
	}

	list, err := f.reg.LoadProjectSummaries(time.Now())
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
	// 每个卡片带的是它自己的库路径与尺寸。
	if aSum.DBPath == bSum.DBPath {
		t.Fatalf("A and B report the same db_path %q: each project must point at its own file", aSum.DBPath)
	}
	if aSum.SizeBytes <= 0 || bSum.SizeBytes <= 0 {
		t.Fatalf("sizes = %d / %d, want positive real file sizes", aSum.SizeBytes, bSum.SizeBytes)
	}

	// 隔离：B 的计数里不许出现 A 的任何一行（这正是这一版最重要的不变式在存储层的形状）。
	if bSum.RequestCount != 1 {
		t.Fatalf("B sees %d requests; A's two requests must not leak into B", bSum.RequestCount)
	}

	// 单项目读：不存在的项目是 ErrProjectNotFound，不是"零个项目"。
	if _, err := f.reg.LoadProjectSummary(999, time.Now()); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("LoadProjectSummary(999) = %v, want ErrProjectNotFound", err)
	}
}

func TestDefaultProjectAndResolve(t *testing.T) {
	f := projectFixture(t)
	def, err := f.reg.DefaultProjectID()
	if err != nil {
		t.Fatalf("DefaultProjectID: %v", err)
	}
	if def == 0 {
		t.Fatal("DefaultProjectID = 0 on a fresh data directory; OpenRegistry must create the default project")
	}
	rec, err := f.reg.lookupProject(def)
	if err != nil {
		t.Fatalf("read default project: %v", err)
	}
	if rec.Name != DefaultProjectName {
		t.Fatalf("default project name = %q, want %q", rec.Name, DefaultProjectName)
	}
	if def != 1 {
		t.Fatalf("the fresh default project id = %d, want 1 (its database is projects/1.db)", def)
	}

	// 0 是"没点名" → 默认项目；这是 MCP 现有工具继续可用的那条回退。
	got, err := f.reg.ResolveProjectID(0)
	if err != nil || got != def {
		t.Fatalf("ResolveProjectID(0) = %d, %v; want the default project %d", got, err, def)
	}
	// 点名的必须存在：一个手误的 id 不许被折成默认项目。
	if _, err := f.reg.ResolveProjectID(999); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("ResolveProjectID(999) = %v, want ErrProjectNotFound", err)
	}
	if _, err := f.reg.ResolveProjectID(-1); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("ResolveProjectID(-1) = %v, want ErrProjectNotFound", err)
	}

	// 项目库内部的本地解析（pipeline.Ingest 用的那一条）与注册表层给出同一个默认项目。
	localDef, err := LocalDefaultProjectID(f.db)
	if err != nil || localDef != def {
		t.Fatalf("LocalDefaultProjectID = %d, %v; want the registry default %d", localDef, err, def)
	}
	if got, err := ResolveLocalProjectID(f.db, 0); err != nil || got != def {
		t.Fatalf("ResolveLocalProjectID(0) = %d, %v; want %d", got, err, def)
	}
	if _, err := ResolveLocalProjectID(f.db, 999); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("ResolveLocalProjectID(999) = %v, want ErrProjectNotFound", err)
	}
}

func TestInsertOrMergeIntoProjectRunKeepsBatchesPerProject(t *testing.T) {
	f := projectFixture(t)
	a, err := f.reg.CreateProject("A", "", "")
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	b, err := f.reg.CreateProject("B", "", "")
	if err != nil {
		t.Fatalf("create B: %v", err)
	}
	dbA, err := f.reg.OpenProjectDB(a.ID)
	if err != nil {
		t.Fatalf("open A: %v", err)
	}
	dbB, err := f.reg.OpenProjectDB(b.ID)
	if err != nil {
		t.Fatalf("open B: %v", err)
	}

	_, runA, _, err := InsertOrMergeIntoProjectRun(dbA, a.ID, "", "import", recordFor("a.example", "/1"), RawRefInline)
	if err != nil {
		f.t.Fatalf("A: %v", err)
	}
	// A 里已经有批次了，B 的第一条请求写进**它自己的文件**，不是 A 的那一批。
	idB, runB, _, err := InsertOrMergeIntoProjectRun(dbB, b.ID, "", "import", recordFor("b.example", "/1"), RawRefInline)
	if err != nil {
		f.t.Fatalf("B: %v", err)
	}
	if runB == 0 {
		t.Fatal("B's first request did not get a batch")
	}
	// 两个项目的 run.id 各自从 1 开始（两个独立文件的 AUTOINCREMENT 序列）：id 相同不等于同一批。
	// 隔离的判据因此不是 id 不同，而是"A 的文件里没有 B 的请求、B 的请求挂在 B 的项目上"。
	var projectOfB int64
	if err := dbB.QueryRow(`SELECT project_id FROM run WHERE id=?`, runB).Scan(&projectOfB); err != nil {
		t.Fatalf("read run: %v", err)
	}
	if projectOfB != b.ID {
		t.Fatalf("B's batch belongs to project %d, want %d", projectOfB, b.ID)
	}
	var projectOfA int64
	if err := dbA.QueryRow(`SELECT project_id FROM run WHERE id=?`, runA).Scan(&projectOfA); err != nil {
		t.Fatalf("read A's run: %v", err)
	}
	if projectOfA != a.ID {
		t.Fatalf("A's batch belongs to project %d, want %d", projectOfA, a.ID)
	}
	var bRowsInA, bRowsInB int
	if err := dbA.QueryRow(`SELECT COUNT(*) FROM request WHERE host_key='b.example'`).Scan(&bRowsInA); err != nil {
		t.Fatalf("count B hosts in A: %v", err)
	}
	if err := dbB.QueryRow(`SELECT COUNT(*) FROM request WHERE host_key='b.example'`).Scan(&bRowsInB); err != nil {
		t.Fatalf("count B hosts in B: %v", err)
	}
	if bRowsInA != 0 || bRowsInB != 1 {
		t.Fatalf("B's request rows: A=%d B=%d, want 0 and 1 (each project has its own file)", bRowsInA, bRowsInB)
	}

	// 第二批写进 B 时仍然落在 B 自己的那一批（同一文件里"最近一批"的规则）。
	if _, runB2, _, err := InsertOrMergeIntoProjectRun(dbB, b.ID, "", "import", recordFor("b.example", "/2"), RawRefInline); err != nil {
		t.Fatalf("B second: %v", err)
	} else if runB2 != runB {
		t.Fatalf("B's second request went into batch %d, want the project's batch %d", runB2, runB)
	}

	// B 的请求不可能出现在 A 的批次里：它必须落在 B 自己那一批。
	var batchOfB int64
	if err := dbB.QueryRow(`SELECT run_id FROM request WHERE id=?`, idB).Scan(&batchOfB); err != nil {
		t.Fatalf("read request run: %v", err)
	}
	if batchOfB != runB {
		t.Fatalf("B's request is in batch %d, want %d", batchOfB, runB)
	}
}

func TestInsertOrMergeIntoDefaultRunGoesToTheDefaultProject(t *testing.T) {
	f := projectFixture(t)
	def, err := f.reg.DefaultProjectID()
	if err != nil {
		t.Fatalf("DefaultProjectID: %v", err)
	}
	// 先建另一个项目并让它有一批数据：默认项目的规则不许被"整库最新一批"带走。
	other, err := f.reg.CreateProject("另一个项目", "", "")
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	dbOther, err := f.reg.OpenProjectDB(other.ID)
	if err != nil {
		t.Fatalf("open other: %v", err)
	}
	if _, _, _, err := InsertOrMergeIntoProjectRun(dbOther, other.ID, "", "import", recordFor("other.example", "/x"), RawRefInline); err != nil {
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

// insertFindingRow 直写一条 finding（与 read_test.go 的夹具同一个形状，但按库传句柄）。
func insertFindingRow(t *testing.T, db *sql.DB, runID, requestID int64, severity, title string) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		runID, requestID, "secret", title, "suspected", 60, severity, "d",
		"2026-11-16T00:00:00Z", "2026-11-16T00:00:00Z")
	if err != nil {
		t.Fatalf("insert finding %q: %v", title, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("finding id: %v", err)
	}
	return id
}

// recordFor 造一条最小的可落库请求记录（与 readFixture.request 用的是同一个形状）。
func recordFor(host, path string) httpreq.Record {
	raw := httpreq.Slice([]byte("http://"+host+path), 0, len("http://"+host+path))
	return httpreq.Record{Method: "GET", Scheme: "http", HostKey: host, Path: path, URLRaw: raw}
}
