package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 本文件钉住多库布局本身：单库 → 注册表的**就地收养**（无损、幂等）、两个项目库彼此隔离、
// 以及删除接口的三条边界（确认名、文件消失、路径越界）。
//
// 项目 CRUD 的其余语义（重名、摘要、默认项目回退）在 project_test.go；这里只放"布局"这件事。

// openLegacyV2 在 dir 里造一个 v2 单库（vh.db），塞两条请求，返回库路径。
//
// 它用的正是生产路径：store.Open + Migrate（schema_v2.sql），所以夹具不是手抄的 schema。
func openLegacyV2(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, LegacyDBFileName)
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open the legacy database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate the legacy database: %v", err)
	}
	// 授权放在 scope_json 里：收养时它要挪到注册表的 authorized_until 列。
	if _, err := db.Exec(`UPDATE project SET scope_json='{"authorized_until":"2026-12-31"}' WHERE id=1`); err != nil {
		t.Fatalf("write the legacy scope_json: %v", err)
	}
	runID, err := EnsureRun(db, "session", "seed")
	if err != nil {
		t.Fatalf("seed run: %v", err)
	}
	for i, path := range []string{"/one", "/two"} {
		rec := recordFor("legacy.example", path)
		if _, _, err := InsertOrMergeRequest(db, runID, "import", rec, RawRefInline); err != nil {
			t.Fatalf("seed request %d: %v", i, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close the legacy database: %v", err)
	}
	return dbPath
}

func TestOpenRegistryAdoptsALegacySingleDatabaseWithoutMovingIt(t *testing.T) {
	dir := t.TempDir()
	vhPath := openLegacyV2(t, dir)

	reg, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry (adoption): %v", err)
	}
	defer reg.Close()

	if _, err := os.Stat(reg.RegistryPath()); err != nil {
		t.Fatalf("the registry was not created at %s: %v", reg.RegistryPath(), err)
	}
	// vh.db 没有被复制成 projects/1.db、也没有被移动：它就留在原地，是项目 #1 的数据文件。
	if _, err := os.Stat(vhPath); err != nil {
		t.Fatalf("vh.db disappeared during adoption: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, projectDBDirName, "1.db")); !os.IsNotExist(err) {
		t.Fatalf("adoption created projects/1.db (stat err %v); vh.db itself is project #1's file", err)
	}

	records, err := reg.listProjects()
	if err != nil {
		t.Fatalf("listProjects: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("%d registry rows after adoption, want 1", len(records))
	}
	rec := records[0]
	if rec.ID != 1 {
		t.Fatalf("adopted project id = %d, want the legacy project row's id 1", rec.ID)
	}
	if !sameFilePath(rec.DBPath, vhPath) {
		t.Fatalf("db_path = %q, want the absolute path of vh.db %q", rec.DBPath, vhPath)
	}
	if !filepath.IsAbs(rec.DBPath) {
		t.Fatalf("db_path = %q, want an absolute path (deletion uses it as one)", rec.DBPath)
	}
	if rec.Name != DefaultProjectName {
		t.Fatalf("adopted name = %q, want %q", rec.Name, DefaultProjectName)
	}
	if rec.AuthorizedUntil == nil || *rec.AuthorizedUntil != "2026-12-31" {
		t.Fatalf("authorized_until = %v, want it decoded out of the legacy scope_json", rec.AuthorizedUntil)
	}

	// 旧数据仍然查得到：收养不搬迁、不改写请求行。
	db, err := reg.OpenProjectDB(rec.ID)
	if err != nil {
		t.Fatalf("OpenProjectDB: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&n); err != nil {
		t.Fatalf("count requests: %v", err)
	}
	if n != 2 {
		t.Fatalf("request rows = %d, want the 2 captured before the migration", n)
	}
	runID, err := LatestRunOfProject(db, rec.ID)
	if err != nil || runID == 0 {
		t.Fatalf("LatestRunOfProject = %d, %v; the adopted database must still hold its run", runID, err)
	}
	rows, err := LoadRequests(db, runID)
	if err != nil {
		t.Fatalf("LoadRequests: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("LoadRequests = %d rows, want 2", len(rows))
	}

	// 幂等：再打开一次（等价于再跑一次迁移），注册表里仍然只有那一行、同一个 db_path。
	if err := reg.Close(); err != nil {
		t.Fatalf("close the first registry: %v", err)
	}
	again, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry (second run): %v", err)
	}
	defer again.Close()
	records, err = again.listProjects()
	if err != nil {
		t.Fatalf("listProjects (second run): %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("%d registry rows after the second OpenRegistry, want 1 (adoption must be idempotent)", len(records))
	}
	if records[0].ID != rec.ID || !sameFilePath(records[0].DBPath, rec.DBPath) {
		t.Fatalf("the second run changed the project: %+v vs %+v", records[0], rec)
	}
}

func TestOpenRegistryCreatesTheDefaultProjectDatabase(t *testing.T) {
	dir := t.TempDir()
	reg, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	defer reg.Close()

	id, err := reg.DefaultProjectID()
	if err != nil || id == 0 {
		t.Fatalf("DefaultProjectID = %d, %v; a fresh data directory must get a default project", id, err)
	}
	path, err := reg.ProjectDBPath(id)
	if err != nil {
		t.Fatalf("ProjectDBPath: %v", err)
	}
	want := filepath.Join(dir, projectDBDirName, "1.db")
	if !sameFilePath(path, want) {
		t.Fatalf("the default project's db_path = %q, want %q", path, want)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the default project's database was not created at %s: %v", path, err)
	}
	if _, err := os.Stat(filepath.Join(dir, LegacyDBFileName)); !os.IsNotExist(err) {
		t.Fatalf("a fresh data directory must not get a vh.db (stat err %v)", err)
	}
}

func TestTwoProjectDatabasesAreIsolated(t *testing.T) {
	f := newRegistryFixture(t)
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
	reqID, runA, _, err := InsertOrMergeIntoProjectRun(dbA, a.ID, "", "import",
		recordFor("only-a.example", "/secret"), RawRefInline)
	if err != nil {
		t.Fatalf("insert into A: %v", err)
	}

	// A 的库里有那一行；B 的库里一个字节都没有（不是"WHERE 过滤掉了"，而是物理上不在）。
	var nA, nB int
	if err := dbA.QueryRow(`SELECT COUNT(*) FROM request WHERE id=?`, reqID).Scan(&nA); err != nil {
		t.Fatalf("count A: %v", err)
	}
	if err := dbB.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&nB); err != nil {
		t.Fatalf("count B: %v", err)
	}
	if nA != 1 || nB != 0 {
		t.Fatalf("request rows: A=%d B=%d, want 1 and 0 (each project has its own file)", nA, nB)
	}
	if latest, err := LatestRunOfProject(dbB, b.ID); err != nil || latest != 0 {
		t.Fatalf("B's latest run = %d, %v; A's run %d must not exist in B's file", latest, err, runA)
	}
	if belongs, err := RequestBelongsToProject(dbB, reqID, b.ID); err != nil || belongs {
		t.Fatalf("A's request %d appears to belong to B (belongs=%v, err=%v)", reqID, belongs, err)
	}

	// 两个卡片各自从自己的库读数，谁也不把对方的行算进来。
	list, err := f.reg.LoadProjectSummaries(time.Now())
	if err != nil {
		t.Fatalf("LoadProjectSummaries: %v", err)
	}
	for _, sum := range list {
		switch sum.ID {
		case a.ID:
			if sum.RequestCount != 1 || sum.RunCount != 1 {
				t.Fatalf("A = {runs:%d requests:%d}, want {1,1}", sum.RunCount, sum.RequestCount)
			}
		case b.ID:
			if sum.RequestCount != 0 || sum.RunCount != 0 {
				t.Fatalf("B = {runs:%d requests:%d}, want {0,0}", sum.RunCount, sum.RequestCount)
			}
		}
	}
}

func TestUpdateProjectChangesOnlyTheProvidedFields(t *testing.T) {
	f := newRegistryFixture(t)
	p, err := f.reg.CreateProject("原名", "2026-12-31", "旧备注")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	name := "新名"
	got, err := f.reg.UpdateProject(p.ID, ProjectPatch{Name: &name})
	if err != nil {
		t.Fatalf("rename: %v", err)
	}
	if got.Name != "新名" || got.Notes != "旧备注" || got.AuthorizedUntil == nil || *got.AuthorizedUntil != "2026-12-31" {
		t.Fatalf("rename changed more than the name: %+v", got)
	}

	notes := "新备注"
	got, err = f.reg.UpdateProject(p.ID, ProjectPatch{Notes: &notes})
	if err != nil {
		t.Fatalf("set notes: %v", err)
	}
	if got.Notes != "新备注" || got.Name != "新名" || got.AuthorizedUntil == nil {
		t.Fatalf("set notes changed other fields: %+v", got)
	}

	// 显式 null 清空授权：authorized_until / days_left 回到 nil，scope 回到 '{}'。
	got, err = f.reg.UpdateProject(p.ID, ProjectPatch{AuthorizedUntilSet: true})
	if err != nil {
		t.Fatalf("clear the authorization: %v", err)
	}
	if got.AuthorizedUntil != nil || got.DaysLeft != nil {
		t.Fatalf("cleared authorization still reports %v / %v", got.AuthorizedUntil, got.DaysLeft)
	}
	scope, err := f.reg.ProjectScopeJSON(p.ID)
	if err != nil || scope != "{}" {
		t.Fatalf("scope JSON after clearing = %q, %v; want {}", scope, err)
	}

	// 换成另一个真实存在日期。
	until := "2027-01-01"
	got, err = f.reg.UpdateProject(p.ID, ProjectPatch{AuthorizedUntilSet: true, AuthorizedUntil: &until})
	if err != nil {
		t.Fatalf("set the authorization: %v", err)
	}
	if got.AuthorizedUntil == nil || *got.AuthorizedUntil != "2027-01-01" {
		t.Fatalf("authorized_until = %v, want 2027-01-01", got.AuthorizedUntil)
	}

	// 项目库里的影子行必须跟着改名（否则 run 的外键/触发器与界面会各看一份）。
	local, err := f.reg.OpenProjectDB(p.ID)
	if err != nil {
		t.Fatalf("open the project database: %v", err)
	}
	var localName, localScope string
	if err := local.QueryRow(`SELECT name, scope_json FROM project WHERE id=?`, p.ID).Scan(&localName, &localScope); err != nil {
		t.Fatalf("read the local project row: %v", err)
	}
	if localName != "新名" || localScope != `{"authorized_until":"2027-01-01"}` {
		t.Fatalf("the project database still carries %q / %q", localName, localScope)
	}

	// 三条拒绝：重名、空名、坏日期。拒绝之后注册表保持原样。
	other, err := f.reg.CreateProject("另一个", "", "")
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	taken := other.Name
	if _, err := f.reg.UpdateProject(p.ID, ProjectPatch{Name: &taken}); !errors.Is(err, ErrProjectNameTaken) {
		t.Fatalf("renaming to an existing name = %v, want ErrProjectNameTaken", err)
	}
	empty := "   "
	if _, err := f.reg.UpdateProject(p.ID, ProjectPatch{Name: &empty}); !errors.Is(err, ErrProjectNameRequired) {
		t.Fatalf("renaming to an empty name = %v, want ErrProjectNameRequired", err)
	}
	bad := "2026-02-30"
	if _, err := f.reg.UpdateProject(p.ID, ProjectPatch{AuthorizedUntilSet: true, AuthorizedUntil: &bad}); !errors.Is(err, ErrProjectDateInvalid) {
		t.Fatalf("setting an impossible date = %v, want ErrProjectDateInvalid", err)
	}
	if _, err := f.reg.UpdateProject(999, ProjectPatch{Notes: &notes}); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("updating a missing project = %v, want ErrProjectNotFound", err)
	}
	rec, err := f.reg.lookupProject(p.ID)
	if err != nil || rec.Name != "新名" {
		t.Fatalf("a refused update changed the project: %+v, %v", rec, err)
	}
}

func TestDeleteProjectNeedsTheNameAndRemovesTheFile(t *testing.T) {
	f := newRegistryFixture(t)
	p, err := f.reg.CreateProject("要删的", "", "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	path := p.DBPath
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("fixture: %s does not exist: %v", path, err)
	}

	// 名字不匹配 → 拒绝，而且**一个字节都不删**。
	if err := f.reg.DeleteProject(p.ID, "别的名字"); !errors.Is(err, ErrProjectConfirmMismatch) {
		t.Fatalf("wrong confirm = %v, want ErrProjectConfirmMismatch", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a refused delete removed %s: %v", path, err)
	}
	if ok, err := f.reg.ProjectExists(p.ID); err != nil || !ok {
		t.Fatalf("a refused delete removed the registry row (exists=%v, err=%v)", ok, err)
	}

	// 正确确认 → 文件（含伴生文件）与注册表行都不在了。
	if err := f.reg.DeleteProject(p.ID, "要删的"); err != nil {
		t.Fatalf("DeleteProject: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after the delete (stat err %v)", path+suffix, err)
		}
	}
	if ok, err := f.reg.ProjectExists(p.ID); err != nil || ok {
		t.Fatalf("the registry row survives the delete (exists=%v, err=%v)", ok, err)
	}
	if _, err := f.reg.LoadProjectSummary(p.ID, time.Now()); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("LoadProjectSummary after delete = %v, want ErrProjectNotFound", err)
	}
	if err := f.reg.DeleteProject(p.ID, "要删的"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("deleting a missing id = %v, want ErrProjectNotFound", err)
	}
}

func TestDeleteProjectRefusesAPathItDoesNotOwn(t *testing.T) {
	f := newRegistryFixture(t)
	p, err := f.reg.CreateProject("自己的", "", "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	q, err := f.reg.CreateProject("另一个项目", "", "")
	if err != nil {
		t.Fatalf("create other: %v", err)
	}

	// 1) 数据目录之外的文件：写进 db_path 之后必须被拒绝，文件与注册表行都不许动。
	outsideDir := t.TempDir()
	precious := filepath.Join(outsideDir, "precious.db")
	if err := os.WriteFile(precious, []byte("not yours"), 0o600); err != nil {
		t.Fatalf("write the outside file: %v", err)
	}
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, precious, p.ID); err != nil {
		t.Fatalf("tamper db_path: %v", err)
	}
	err = f.reg.DeleteProject(p.ID, "自己的")
	if !errors.Is(err, ErrProjectPathRefused) {
		t.Fatalf("deleting a path outside the data dir = %v, want ErrProjectPathRefused", err)
	}
	if _, err := os.Stat(precious); err != nil {
		t.Fatalf("the refused delete removed a file outside the data dir: %v", err)
	}
	if _, err := f.reg.ProjectDBPath(p.ID); err != nil {
		t.Fatalf("the refused delete removed the registry row: %v", err)
	}

	// 2) 注册表自己也在数据目录内：它同样不是"这个项目的文件"。
	regPath := f.reg.RegistryPath()
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, regPath, p.ID); err != nil {
		t.Fatalf("tamper db_path to the registry: %v", err)
	}
	if err := f.reg.DeleteProject(p.ID, "自己的"); !errors.Is(err, ErrProjectPathRefused) {
		t.Fatalf("deleting the registry through a project row = %v, want ErrProjectPathRefused", err)
	}
	if _, err := os.Stat(regPath); err != nil {
		t.Fatalf("the refused delete removed the registry: %v", err)
	}

	// 3) 另一个项目的数据目录内文件：db_path 在 <data>/ 之内，但形状不是 <id>.db。
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, q.DBPath, p.ID); err != nil {
		t.Fatalf("tamper db_path to another project: %v", err)
	}
	if err := f.reg.DeleteProject(p.ID, "自己的"); !errors.Is(err, ErrProjectPathRefused) {
		t.Fatalf("deleting another project's file = %v, want ErrProjectPathRefused", err)
	}
	if _, err := os.Stat(q.DBPath); err != nil {
		t.Fatalf("the refused delete removed another project's database: %v", err)
	}

	// 恢复一个合法的路径之后仍然删得掉（拒绝的是越界，不是这个项目本身）。
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, p.DBPath, p.ID); err != nil {
		t.Fatalf("restore db_path: %v", err)
	}
	if err := f.reg.DeleteProject(p.ID, "自己的"); err != nil {
		t.Fatalf("a legitimate delete after the refusals: %v", err)
	}
}

func TestDeletingTheLastProjectLeavesAnEmptyRegistry(t *testing.T) {
	f := newRegistryFixture(t)
	def, err := f.reg.DefaultProjectID()
	if err != nil || def == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", def, err)
	}
	if err := f.reg.DeleteProject(def, DefaultProjectName); err != nil {
		t.Fatalf("delete the last project: %v", err)
	}
	list, err := f.reg.LoadProjectSummaries(time.Now())
	if err != nil {
		t.Fatalf("LoadProjectSummaries: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("%d projects after deleting the only one, want 0", len(list))
	}
	// 重新打开也仍然是空的：删光项目是操作者的状态，不是一次"这次启动补一个默认项目"的理由。
	if err := f.reg.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	again, err := OpenRegistry(f.dir)
	if err != nil {
		t.Fatalf("OpenRegistry after deleting everything: %v", err)
	}
	defer again.Close()
	if list, err := again.LoadProjectSummaries(time.Now()); err != nil || len(list) != 0 {
		t.Fatalf("reopened registry holds %d projects (%v), want 0", len(list), err)
	}
	if id, err := again.DefaultProjectID(); err != nil || id != 0 {
		t.Fatalf("DefaultProjectID on an empty registry = %d, %v; want 0", id, err)
	}
}
