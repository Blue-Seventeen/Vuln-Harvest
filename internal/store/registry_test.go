package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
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
	// scope_json 是 v2 的历史列；收养不再从它解出授权信息。
	if _, err := db.Exec(`UPDATE project SET scope_json='{}' WHERE id=1`); err != nil {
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

func TestOpenRegistryDropsTheLegacyAuthorizationColumnAfterBackingUp(t *testing.T) {
	dir := t.TempDir()
	openLegacyV2(t, dir)

	// 手工造一个 v1 注册表：project 表还有 authorized_until，meta 记 registry_version=1。
	registryPath := filepath.Join(dir, RegistryFileName)
	old, err := Open(registryPath)
	if err != nil {
		t.Fatalf("open the v1 registry: %v", err)
	}
	if _, err := old.Exec(`
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		CREATE TABLE project (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			notes TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'active',
			authorized_until TEXT,
			db_path TEXT NOT NULL,
			created_at TEXT NOT NULL
		);
		INSERT INTO meta(key, value) VALUES('registry_version', '1');
		INSERT INTO project(id, name, notes, status, authorized_until, db_path, created_at)
			VALUES(1, '默认项目', '', 'active', '2026-12-31', 'vh.db', '2026-01-01T00:00:00Z');`); err != nil {
		t.Fatalf("write the v1 registry: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatalf("close the v1 registry: %v", err)
	}

	reg, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry must upgrade a v1 registry: %v", err)
	}
	projects, err := reg.LoadProjects()
	if err != nil {
		t.Fatalf("LoadProjects after migration: %v", err)
	}
	if len(projects) != 1 || projects[0].Name != DefaultProjectName || projects[0].Batches != 1 {
		t.Fatalf("projects after migration = %+v, want the default project with its run", projects)
	}
	if projects[0].ID != 1 {
		t.Fatalf("project id = %d, want 1 (the row must survive)", projects[0].ID)
	}
	summary, err := reg.LoadProjectSummary(1)
	if err != nil {
		t.Fatalf("LoadProjectSummary after migration: %v", err)
	}
	if summary.RunCount != 1 || summary.RequestCount != 2 {
		t.Fatalf("migrated counts = runs %d / requests %d, want 1 / 2 (project data must survive)",
			summary.RunCount, summary.RequestCount)
	}
	var dbPath string
	if err := reg.RegistryDB().QueryRow(`SELECT db_path FROM project WHERE id=1`).Scan(&dbPath); err != nil {
		t.Fatalf("read the migrated row: %v", err)
	}
	if dbPath != LegacyDBFileName {
		t.Fatalf("db_path after migration = %q, want %q", dbPath, LegacyDBFileName)
	}
	if has, err := registryColumnExists(reg.RegistryDB(), "project", "authorized_until"); err != nil || has {
		t.Fatalf("authorized_until column still present (has=%v, err=%v)", has, err)
	}

	backups, err := filepath.Glob(filepath.Join(dir, "projects.db.bak-*"))
	if err != nil {
		t.Fatalf("glob backups: %v", err)
	}
	if len(backups) != 1 {
		t.Fatalf("%d registry backups, want exactly 1 before dropping the column", len(backups))
	}
	backup, err := OpenBare(backups[0])
	if err != nil {
		t.Fatalf("open the backup: %v", err)
	}
	var backupUntil string
	if err := backup.QueryRow(`SELECT authorized_until FROM project WHERE id=1`).Scan(&backupUntil); err != nil {
		backup.Close()
		t.Fatalf("the backup must still contain the old column and value: %v", err)
	}
	if backupUntil != "2026-12-31" {
		backup.Close()
		t.Fatalf("backup authorized_until = %q, want 2026-12-31", backupUntil)
	}
	backup.Close()
	if err := reg.Close(); err != nil {
		t.Fatalf("close the migrated registry: %v", err)
	}

	// 第二次启动：版本已经是 2，不再备份、不再删列，也不报错。
	again, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry must be idempotent: %v", err)
	}
	defer again.Close()
	backupsAgain, err := filepath.Glob(filepath.Join(dir, "projects.db.bak-*"))
	if err != nil {
		t.Fatalf("glob backups again: %v", err)
	}
	if len(backupsAgain) != 1 {
		t.Fatalf("%d backups after the second start, want no new backup", len(backupsAgain))
	}
	if has, err := registryColumnExists(again.RegistryDB(), "project", "authorized_until"); err != nil || has {
		t.Fatalf("authorized_until came back after the second start (has=%v, err=%v)", has, err)
	}
	if _, err := again.LoadProjects(); err != nil {
		t.Fatalf("LoadProjects after the second start: %v", err)
	}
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
	if rec.DBPath != LegacyDBFileName {
		t.Fatalf("stored db_path = %q, want the data-dir-relative %q", rec.DBPath, LegacyDBFileName)
	}
	if filepath.IsAbs(rec.DBPath) {
		t.Fatalf("stored db_path = %q, must be relative so the data directory can be moved", rec.DBPath)
	}
	resolved, err := reg.ProjectDBPath(rec.ID)
	if err != nil {
		t.Fatalf("ProjectDBPath: %v", err)
	}
	if !sameFilePath(resolved, vhPath) {
		t.Fatalf("resolved db_path = %q, want the absolute path of vh.db %q", resolved, vhPath)
	}
	if rec.Name != DefaultProjectName {
		t.Fatalf("adopted name = %q, want %q", rec.Name, DefaultProjectName)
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
	if has, err := registryColumnExists(reg.RegistryDB(), "project", "authorized_until"); err != nil || has {
		t.Fatalf("a fresh registry still has authorized_until (has=%v, err=%v)", has, err)
	}
	var version string
	if err := reg.RegistryDB().QueryRow(`SELECT value FROM meta WHERE key=?`, registryVersionKey).Scan(&version); err != nil {
		t.Fatalf("read registry_version: %v", err)
	}
	if version != registryVersion {
		t.Fatalf("registry_version = %q, want %q", version, registryVersion)
	}
}

func TestTwoProjectDatabasesAreIsolated(t *testing.T) {
	f := newRegistryFixture(t)
	a, err := f.reg.CreateProject("A", "")
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	b, err := f.reg.CreateProject("B", "")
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
	list, err := f.reg.LoadProjectSummaries()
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
	p, err := f.reg.CreateProject("原名", "旧备注")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	name := "新名"
	got, err := f.reg.UpdateProject(p.ID, ProjectPatch{Name: &name})
	if err != nil {
		t.Fatalf("rename: %v", err)
	}
	if got.Name != "新名" || got.Notes != "旧备注" {
		t.Fatalf("rename changed more than the name: %+v", got)
	}

	notes := "新备注"
	got, err = f.reg.UpdateProject(p.ID, ProjectPatch{Notes: &notes})
	if err != nil {
		t.Fatalf("set notes: %v", err)
	}
	if got.Notes != "新备注" || got.Name != "新名" {
		t.Fatalf("set notes changed other fields: %+v", got)
	}

	// 项目库里的影子行必须跟着改名（否则 run 的外键/触发器与界面会各看一份）。scope_json
	// 是历史列，恒为 '{}'。
	local, err := f.reg.OpenProjectDB(p.ID)
	if err != nil {
		t.Fatalf("open the project database: %v", err)
	}
	var localName, localScope string
	if err := local.QueryRow(`SELECT name, scope_json FROM project WHERE id=?`, p.ID).Scan(&localName, &localScope); err != nil {
		t.Fatalf("read the local project row: %v", err)
	}
	if localName != "新名" || localScope != `{}` {
		t.Fatalf("the project database still carries %q / %q", localName, localScope)
	}

	// 两条拒绝：重名、空名。拒绝之后注册表保持原样。
	other, err := f.reg.CreateProject("另一个", "")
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
	p, err := f.reg.CreateProject("要删的", "")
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
	if _, err := f.reg.LoadProjectSummary(p.ID); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("LoadProjectSummary after delete = %v, want ErrProjectNotFound", err)
	}
	if err := f.reg.DeleteProject(p.ID, "要删的"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("deleting a missing id = %v, want ErrProjectNotFound", err)
	}
}

func TestDeleteProjectRefusesAPathItDoesNotOwn(t *testing.T) {
	f := newRegistryFixture(t)
	p, err := f.reg.CreateProject("自己的", "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	q, err := f.reg.CreateProject("另一个项目", "")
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
	var stillThere int
	if err := f.reg.RegistryDB().QueryRow(`SELECT COUNT(*) FROM project WHERE id=?`, p.ID).Scan(&stillThere); err != nil || stillThere != 1 {
		t.Fatalf("the refused delete removed the registry row (rows=%d, err=%v)", stillThere, err)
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
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, projectDBRelPath(q.ID), p.ID); err != nil {
		t.Fatalf("tamper db_path to another project: %v", err)
	}
	if err := f.reg.DeleteProject(p.ID, "自己的"); !errors.Is(err, ErrProjectPathRefused) {
		t.Fatalf("deleting another project's file = %v, want ErrProjectPathRefused", err)
	}
	if _, err := os.Stat(q.DBPath); err != nil {
		t.Fatalf("the refused delete removed another project's database: %v", err)
	}

	// 4) 相对路径也不许逃出数据目录：解析之后必须仍在 <data>/ 之内。
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, "../escape.db", p.ID); err != nil {
		t.Fatalf("tamper db_path to a relative escape: %v", err)
	}
	if err := f.reg.DeleteProject(p.ID, "自己的"); !errors.Is(err, ErrProjectPathRefused) {
		t.Fatalf("deleting a relative escaping path = %v, want ErrProjectPathRefused", err)
	}

	// 恢复一个合法的路径之后仍然删得掉（拒绝的是越界，不是这个项目本身）。
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, projectDBRelPath(p.ID), p.ID); err != nil {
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
	list, err := f.reg.LoadProjectSummaries()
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
	if list, err := again.LoadProjectSummaries(); err != nil || len(list) != 0 {
		t.Fatalf("reopened registry holds %d projects (%v), want 0", len(list), err)
	}
	if id, err := again.DefaultProjectID(); err != nil || id != 0 {
		t.Fatalf("DefaultProjectID on an empty registry = %d, %v; want 0", id, err)
	}
}

// ---------------------------------------------------------------------------
// 一库多项目：全部收养
// ---------------------------------------------------------------------------

// threeProjectCounts 是夹具里每个项目期望的 {runs, requests, findings, events}。
type threeProjectCounts struct{ runs, requests, findings, events int }

// openThreeProjectLegacyDB 在 dir 里造一个 v2 单库，三个 project 行各一批数据：
//
//	#1 默认项目    1 run / 2 requests / 0 findings        （第一行 → vh.db 本身）
//	#2 客户B       1 run / 1 request  / 1 finding / 1 event（第二行 → projects/2.db）
//	#3 客户A-2026  1 run / 2 requests / 0 findings        （第三行 → projects/3.db）
//
// 三条不同的请求数量可以证明"项目 #1 的计数没有被另外两个项目污染"：迁移前全库 5 条，项目 #1
// 只有 2 条。finding_event 用来证明非第一行的附属表也搬了。
func openThreeProjectLegacyDB(t *testing.T, dir string) (vhPath string, want map[int64]threeProjectCounts) {
	t.Helper()
	vhPath = filepath.Join(dir, LegacyDBFileName)
	db, err := Open(vhPath)
	if err != nil {
		t.Fatalf("open the legacy database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate the legacy database: %v", err)
	}
	ts := "2026-11-17T09:00:00Z"

	// 追加两个项目行（#1 是 Migrate 建的默认项目）。
	for _, p := range []struct {
		id   int64
		name string
		note string
	}{{2, "客户B", "第二轮复测"}, {3, "客户A-2026渗透", ""}} {
		if _, err := db.Exec(`INSERT INTO project(id, name, status, scope_json, created_at, notes)
			VALUES(?, ?, 'active', '{}', ?, ?)`, p.id, p.name, ts, p.note); err != nil {
			t.Fatalf("insert project %d: %v", p.id, err)
		}
	}

	insertRun := func(projectID int64, seed string) int64 {
		t.Helper()
		res, err := db.Exec(`INSERT INTO run(project_id, seed_kind, seed_value, started_at)
			VALUES(?, 'session', ?, ?)`, projectID, seed, ts)
		if err != nil {
			t.Fatalf("insert run for project %d: %v", projectID, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatalf("run id: %v", err)
		}
		return id
	}
	insertRequest := func(runID int64, host, path string) int64 {
		t.Helper()
		rec := httpreq.Record{
			Method: "GET", Scheme: "http", HostKey: host, Path: path,
			URLRaw: httpreq.Slice([]byte("http://"+host+path), 0, len("http://"+host+path)),
		}
		id, _, err := InsertOrMergeRequest(db, runID, "import", rec, RawRefInline)
		if err != nil {
			t.Fatalf("insert request %s%s: %v", host, path, err)
		}
		return id
	}

	// #1：两条请求。
	run1 := insertRun(1, "seed-1")
	insertRequest(run1, "p1.example", "/one")
	insertRequest(run1, "p1.example", "/two")

	// #2：一条请求 + 一条 finding + 一条 finding_event。
	run2 := insertRun(2, "seed-2")
	req2 := insertRequest(run2, "p2.example", "/one")
	find2 := insertFindingRow(t, db, run2, req2, "High", "私钥")
	if _, err := db.Exec(`INSERT INTO finding_event(finding_id, actor, from_verdict, to_verdict, note, at)
		VALUES(?, 'analyst', 'suspected', 'confirmed', '人工确认', ?)`, find2, ts); err != nil {
		t.Fatalf("insert finding_event: %v", err)
	}

	// #3：两条请求。
	run3 := insertRun(3, "seed-3")
	insertRequest(run3, "p3.example", "/one")
	insertRequest(run3, "p3.example", "/two")

	if err := db.Close(); err != nil {
		t.Fatalf("close the legacy database: %v", err)
	}
	return vhPath, map[int64]threeProjectCounts{
		1: {runs: 1, requests: 2, findings: 0, events: 0},
		2: {runs: 1, requests: 1, findings: 1, events: 1},
		3: {runs: 1, requests: 2, findings: 0, events: 0},
	}
}

// countProjectRows 在**一个项目库**里按 project_id 数四张表的行。
func countProjectRows(t *testing.T, dbPath string, projectID int64) threeProjectCounts {
	t.Helper()
	db, err := OpenExisting(dbPath)
	if err != nil {
		t.Fatalf("open %s: %v", dbPath, err)
	}
	defer db.Close()
	var c threeProjectCounts
	if err := db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM run WHERE project_id = ?),
		(SELECT COUNT(*) FROM request WHERE run_id IN (SELECT id FROM run WHERE project_id = ?)),
		(SELECT COUNT(*) FROM finding WHERE run_id IN (SELECT id FROM run WHERE project_id = ?)),
		(SELECT COUNT(*) FROM finding_event WHERE finding_id IN (SELECT id FROM finding
			WHERE run_id IN (SELECT id FROM run WHERE project_id = ?)))`,
		projectID, projectID, projectID, projectID,
	).Scan(&c.runs, &c.requests, &c.findings, &c.events); err != nil {
		t.Fatalf("count project %d in %s: %v", projectID, dbPath, err)
	}
	return c
}

// TestOpenRegistryAdoptsEveryProjectFromALegacySingleDatabase 是这一轮补洞的主用例：
// 一库多行时**每一行**都要被收养；第一行留在 vh.db，其余行各自复制到一个新文件；
// 旧行一个都不删；项目 #1 的计数只是它自己的。
func TestOpenRegistryAdoptsEveryProjectFromALegacySingleDatabase(t *testing.T) {
	dir := t.TempDir()
	vhPath, want := openThreeProjectLegacyDB(t, dir)

	reg, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	records, err := reg.listProjects()
	if err != nil {
		reg.Close()
		t.Fatalf("listProjects: %v", err)
	}
	if len(records) != 3 {
		reg.Close()
		t.Fatalf("%d registry rows after adoption, want 3 (every project row must be adopted)", len(records))
	}

	// 第一行的 db_path 仍是 vh.db（就地收养）；其余行各自新建一个文件。注册表存相对路径，
	// ProjectDBPath 负责按当前数据目录解析成绝对路径。
	paths := map[int64]string{}
	for _, rec := range records {
		if filepath.IsAbs(rec.DBPath) {
			reg.Close()
			t.Fatalf("project %d stored an absolute db_path %q; the registry must stay relocatable", rec.ID, rec.DBPath)
		}
		resolved, err := reg.ProjectDBPath(rec.ID)
		if err != nil {
			reg.Close()
			t.Fatalf("project %d ProjectDBPath: %v", rec.ID, err)
		}
		paths[rec.ID] = resolved
		if _, err := os.Stat(resolved); err != nil {
			reg.Close()
			t.Fatalf("project %d: resolved db_path %q does not exist: %v", rec.ID, resolved, err)
		}
	}
	if !sameFilePath(paths[1], vhPath) {
		reg.Close()
		t.Fatalf("project 1 db_path = %q, want the legacy vh.db %q", paths[1], vhPath)
	}
	for id := int64(2); id <= 3; id++ {
		wantPath := filepath.Join(dir, projectDBDirName, fmt.Sprintf("%d.db", id))
		if !sameFilePath(paths[id], wantPath) {
			reg.Close()
			t.Fatalf("project %d db_path = %q, want %q", id, paths[id], wantPath)
		}
	}

	// 每个项目库里的四张表行数与迁移前各自的数字一致。
	for id, counts := range want {
		if got := countProjectRows(t, paths[id], id); got != counts {
			reg.Close()
			t.Fatalf("project %d holds %+v after adoption, want %+v", id, got, counts)
		}
	}

	// 项目 #1 的卡片读数只数它自己（2 条），不能因为 vh.db 里还躺着另外两个项目的请求
	// 就变成全库的 5 条——这是"旧行不删"与"按 project_id 过滤"两条同时成立的地方。
	list, err := reg.LoadProjectSummaries()
	if err != nil {
		reg.Close()
		t.Fatalf("LoadProjectSummaries: %v", err)
	}
	byID := map[int64]ProjectSummary{}
	for _, sum := range list {
		byID[sum.ID] = sum
	}
	for id, counts := range want {
		sum, ok := byID[id]
		if !ok {
			reg.Close()
			t.Fatalf("project %d is missing from the summaries", id)
		}
		if sum.RunCount != int64(counts.runs) || sum.RequestCount != int64(counts.requests) || sum.FindingCount != int64(counts.findings) {
			reg.Close()
			t.Fatalf("project %d summary = {runs:%d requests:%d findings:%d}, want {runs:%d requests:%d findings:%d}",
				id, sum.RunCount, sum.RequestCount, sum.FindingCount,
				counts.runs, counts.requests, counts.findings)
		}
	}
	if got := byID[1].RequestCount; got != 2 {
		reg.Close()
		t.Fatalf("project 1 request_count = %d, want 2 (its own rows only, not the legacy total of 5)", got)
	}

	// vh.db 里旧行一个都没删：3 个 project、5 条 request 仍在（回退路径）。
	source, err := OpenExisting(vhPath)
	if err != nil {
		reg.Close()
		t.Fatalf("reopen the legacy database: %v", err)
	}
	var projectRows, requestRows int
	if err := source.QueryRow(`SELECT (SELECT COUNT(*) FROM project), (SELECT COUNT(*) FROM request)`).
		Scan(&projectRows, &requestRows); err != nil {
		source.Close()
		reg.Close()
		t.Fatalf("count the legacy rows: %v", err)
	}
	source.Close()
	if projectRows != 3 || requestRows != 5 {
		reg.Close()
		t.Fatalf("the legacy database now holds %d projects / %d requests, want 3 / 5 (adoption must not delete)",
			projectRows, requestRows)
	}

	// 幂等：第二次 OpenRegistry 不重复登记、不重建文件——用主库文件的字节做判据。
	if err := reg.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	before := snapshotDatabaseBytes(t, dir, 2, 3)
	again, err := OpenRegistry(dir)
	if err != nil {
		t.Fatalf("second OpenRegistry: %v", err)
	}
	defer again.Close()
	if records, err := again.listProjects(); err != nil || len(records) != 3 {
		t.Fatalf("second OpenRegistry has %d projects (%v), want the same 3", len(records), err)
	}
	after := snapshotDatabaseBytes(t, dir, 2, 3)
	for path, wantBytes := range before {
		gotBytes, ok := after[path]
		if !ok {
			t.Fatalf("%s disappeared between the two OpenRegistry runs", path)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("%s was rewritten by the second OpenRegistry (migration is not idempotent)", path)
		}
	}
}

// snapshotDatabaseBytes 读 vh.db、projects.db 与指定 id 的项目库主文件（不读 -wal/-shm：
// 它们是连接状态，不是数据）。用来比较"第二次迁移有没有改写文件"。
func snapshotDatabaseBytes(t *testing.T, dir string, projectIDs ...int64) map[string][]byte {
	t.Helper()
	paths := []string{
		filepath.Join(dir, LegacyDBFileName),
		filepath.Join(dir, RegistryFileName),
	}
	for _, id := range projectIDs {
		paths = append(paths, filepath.Join(dir, projectDBDirName, fmt.Sprintf("%d.db", id)))
	}
	out := make(map[string][]byte, len(paths))
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		out[path] = b
	}
	return out
}

// ---------------------------------------------------------------------------
// 可搬移性：注册表存相对路径
// ---------------------------------------------------------------------------

// seedProjectRequest 在一个项目库里建一个批次并塞一条请求（app 层路径，不是手写 SQL）。
func seedProjectRequest(t *testing.T, db *sql.DB, host string) {
	t.Helper()
	runID, err := EnsureRun(db, "session", host+"-seed")
	if err != nil {
		t.Fatalf("EnsureRun: %v", err)
	}
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: host, Path: "/one",
		URLRaw: httpreq.Slice([]byte("http://"+host+"/one"), 0, len("http://"+host+"/one")),
	}
	if _, _, err := InsertOrMergeRequest(db, runID, "import", rec, RawRefInline); err != nil {
		t.Fatalf("InsertOrMergeRequest(%s): %v", host, err)
	}
}

func copyDataDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatalf("copy the data directory %s -> %s: %v", src, dst, err)
	}
}

// TestDeleteProjectWaitsForAnActiveDatabaseUse 复现 Windows 上"用户刚看过这个项目 →
// 点删除"的时序：DELETE 必须等持有 RLock 的读操作结束，然后关闭句柄、删掉文件。
// 这不是"重试碰运气"：删除在拿到项目写锁之前不会去碰文件。
func TestDeleteProjectWaitsForAnActiveDatabaseUse(t *testing.T) {
	f := newRegistryFixture(t)
	p, err := f.reg.CreateProject("删除时仍被打开", "")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	db, release, err := f.reg.AcquireProjectDB(p.ID)
	if err != nil {
		t.Fatalf("AcquireProjectDB: %v", err)
	}
	// 保持在途查询：rows 不 Close，连接就还开着（maxOpenConns=1）。
	rows, err := db.Query(`SELECT id FROM run`)
	if err != nil {
		release()
		t.Fatalf("open a query on the project database: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- f.reg.DeleteProject(p.ID, p.Name) }()
	select {
	case err := <-done:
		rows.Close()
		release()
		t.Fatalf("DELETE finished while a project database query was still open (err=%v); "+
			"it must wait for active use before closing the handle", err)
	case <-time.After(250 * time.Millisecond):
		// 正确：删除在项目锁的写端等待。
	}

	rows.Close()
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("DELETE after the active use finished: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("DELETE did not finish after the active use released the project lock")
	}
	if _, err := os.Stat(p.DBPath); !os.IsNotExist(err) {
		t.Fatalf("database file %q still exists after DELETE (stat err %v)", p.DBPath, err)
	}
	if _, err := f.reg.ProjectDBPath(p.ID); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("ProjectDBPath after DELETE = %v, want ErrProjectNotFound (no stale cache)", err)
	}
}

// TestDeletingOneProjectDoesNotCloseAnother 是"只关目标项目"的边界：B 的句柄还在用时，
// 删除 A 不该等 B、也不该让 B 失联。
func TestDeletingOneProjectDoesNotCloseAnother(t *testing.T) {
	f := newRegistryFixture(t)
	a, err := f.reg.CreateProject("要删的", "")
	if err != nil {
		t.Fatalf("CreateProject(A): %v", err)
	}
	b, err := f.reg.CreateProject("要留的", "")
	if err != nil {
		t.Fatalf("CreateProject(B): %v", err)
	}
	dbB, releaseB, err := f.reg.AcquireProjectDB(b.ID)
	if err != nil {
		t.Fatalf("AcquireProjectDB(B): %v", err)
	}
	defer releaseB()

	done := make(chan error, 1)
	go func() { done <- f.reg.DeleteProject(a.ID, a.Name) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("DELETE(A) while B is in use: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("DELETE(A) waited for B's lock: project locks must be per project")
	}
	var one int
	if err := dbB.QueryRow(`SELECT COUNT(*) FROM project`).Scan(&one); err != nil || one != 1 {
		t.Fatalf("B's database became unusable after deleting A: %v (project rows=%d)", err, one)
	}
	if _, err := f.reg.ProjectDBPath(b.ID); err != nil {
		t.Fatalf("ProjectDBPath(B) after deleting A: %v", err)
	}
}

// TestDeleteProjectReportsABusyFileAsATypedError 只在 Windows 有意义：用一个**不带**
// FILE_SHARE_DELETE 的句柄占住文件，DELETE 的有限重试必然失败，store 必须返回
// ErrProjectDBBusy（而不是让原始 Go 错误链直接冒到 HTTP 层），且文件仍在。
func TestDeleteProjectReportsABusyFileAsATypedError(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only: an open file cannot be removed while another handle lacks FILE_SHARE_DELETE")
	}
	f := newRegistryFixture(t)
	p, err := f.reg.CreateProject("被独占的项目", "")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	held, err := os.OpenFile(p.DBPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open the database file with a non-sharing handle: %v", err)
	}
	defer held.Close()

	err = f.reg.DeleteProject(p.ID, p.Name)
	if !errors.Is(err, ErrProjectDBBusy) {
		t.Fatalf("DELETE with a busy file = %v, want ErrProjectDBBusy", err)
	}
	if _, statErr := os.Stat(p.DBPath); statErr != nil {
		t.Fatalf("the busy database file disappeared despite the failure: %v", statErr)
	}
}

// TestRegistryFollowsTheDataDirectoryWhenItIsCopied 是"整个目录搬到新盘"的存储层判据：
// 注册表里是相对路径，打开副本之后每个项目的绝对路径都落在副本里，数据照常读得到。
func TestRegistryFollowsTheDataDirectoryWhenItIsCopied(t *testing.T) {
	f := newRegistryFixture(t)
	a, err := f.reg.CreateProject("搬移测试", "副本")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	dbA, err := f.reg.OpenProjectDB(a.ID)
	if err != nil {
		t.Fatalf("OpenProjectDB(A): %v", err)
	}
	seedProjectRequest(t, dbA, "moved.example")
	if err := f.reg.Close(); err != nil {
		t.Fatalf("close the source registry: %v", err)
	}

	movedDir := filepath.Join(t.TempDir(), "moved")
	copyDataDir(t, f.dir, movedDir)
	moved, err := OpenRegistry(movedDir)
	if err != nil {
		t.Fatalf("OpenRegistry(copy): %v", err)
	}
	defer moved.Close()

	list, err := moved.LoadProjectSummaries()
	if err != nil {
		t.Fatalf("LoadProjectSummaries(copy): %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("copy holds %d projects, want 2", len(list))
	}
	root := filepath.Clean(movedDir)
	for _, sum := range list {
		if !filepath.IsAbs(sum.DBPath) {
			t.Fatalf("project %d db_path = %q, want an absolute path in the API shape", sum.ID, sum.DBPath)
		}
		if rel, err := filepath.Rel(root, sum.DBPath); err != nil || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			t.Fatalf("project %d db_path = %q, want it under the copied data dir %s", sum.ID, sum.DBPath, root)
		}
	}
	// 搬移后的项目仍然查得到它自己的请求。
	aMoved, err := moved.LoadProjectSummary(a.ID)
	if err != nil {
		t.Fatalf("LoadProjectSummary(A in copy): %v", err)
	}
	if aMoved.RequestCount != 1 {
		t.Fatalf("project A request_count after the move = %d, want 1", aMoved.RequestCount)
	}
	dbAMoved, err := moved.OpenProjectDB(a.ID)
	if err != nil {
		t.Fatalf("OpenProjectDB(A in copy): %v", err)
	}
	var requests int
	if err := dbAMoved.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&requests); err != nil || requests != 1 {
		t.Fatalf("project A database in the copy holds %d requests (err %v), want 1", requests, err)
	}
}

// TestOpenRegistryUpgradesAbsolutePathsAndKeepsOutsideOnes 钉住旧注册表的升级：
// 落在当前目录内的绝对路径改成相对路径；落在目录外的保留原值、给出警告、列表逐项报错，
// 第二次打开不再改写注册表。绝对路径的两种情形用同一个数据目录一次覆盖。
func TestOpenRegistryUpgradesAbsolutePathsAndKeepsOutsideOnes(t *testing.T) {
	f := newRegistryFixture(t)
	defID, err := f.reg.DefaultProjectID()
	if err != nil || defID == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", defID, err)
	}
	insideAbs, err := f.reg.ProjectDBPath(defID)
	if err != nil {
		t.Fatalf("ProjectDBPath(default): %v", err)
	}
	outside, err := f.reg.CreateProject("目录外项目", "")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	outsideDir := t.TempDir()
	outsidePath := filepath.Join(outsideDir, "outside.db")
	b, err := os.ReadFile(outside.DBPath)
	if err != nil {
		t.Fatalf("read the outside project database: %v", err)
	}
	if err := os.WriteFile(outsidePath, b, 0o600); err != nil {
		t.Fatalf("write the outside project database: %v", err)
	}
	// 旧格式：两行都存绝对路径；一行在当前目录内，一行在目录外。
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, insideAbs, defID); err != nil {
		t.Fatalf("make the default db_path absolute: %v", err)
	}
	if _, err := f.reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, outsidePath, outside.ID); err != nil {
		t.Fatalf("make the outside db_path absolute: %v", err)
	}
	if err := f.reg.Close(); err != nil {
		t.Fatalf("close the source registry: %v", err)
	}

	reg, err := OpenRegistry(f.dir)
	if err != nil {
		t.Fatalf("OpenRegistry(upgrade): %v", err)
	}
	defer reg.Close()
	records, err := reg.listProjects()
	if err != nil {
		t.Fatalf("listProjects: %v", err)
	}
	byID := map[int64]ProjectRecord{}
	for _, rec := range records {
		byID[rec.ID] = rec
	}
	if got := byID[defID].DBPath; got != projectDBRelPath(defID) {
		t.Fatalf("inside absolute path stored as %q, want the relative %q", got, projectDBRelPath(defID))
	}
	if got := byID[outside.ID].DBPath; got != outsidePath {
		t.Fatalf("outside absolute path stored as %q, want it left unchanged as %q", got, outsidePath)
	}
	warnings := reg.Warnings()
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "outside the current data directory") {
		t.Fatalf("no warning for the outside db_path; warnings=%q", warnings)
	}
	list, err := reg.LoadProjectSummaries()
	if err != nil {
		t.Fatalf("LoadProjectSummaries: %v", err)
	}
	var outsideSummary ProjectSummary
	for _, sum := range list {
		if sum.ID == outside.ID {
			outsideSummary = sum
		}
	}
	if outsideSummary.Error == "" {
		t.Fatalf("outside project summary has no error: %+v", outsideSummary)
	}
	if outsideSummary.DBPath != outsidePath {
		t.Fatalf("outside project summary db_path = %q, want the original %q", outsideSummary.DBPath, outsidePath)
	}
	if _, err := reg.ProjectDBPath(outside.ID); !errors.Is(err, ErrProjectDBOutsideDataDir) {
		t.Fatalf("ProjectDBPath(outside) = %v, want ErrProjectDBOutsideDataDir", err)
	}
	if got, err := reg.LoadProjectSummary(defID); err != nil || got.Error != "" {
		t.Fatalf("inside project summary after upgrade = %+v, %v; want a normal summary", got, err)
	}

	// 幂等：第二次打开不改写注册表内容（第一行已相对、第二行保留原值）。
	if err := reg.Close(); err != nil {
		t.Fatalf("close after upgrade: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(f.dir, RegistryFileName))
	if err != nil {
		t.Fatalf("read the upgraded registry: %v", err)
	}
	again, err := OpenRegistry(f.dir)
	if err != nil {
		t.Fatalf("second OpenRegistry after upgrade: %v", err)
	}
	defer again.Close()
	after, err := os.ReadFile(filepath.Join(f.dir, RegistryFileName))
	if err != nil {
		t.Fatalf("read the registry after the second open: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the second OpenRegistry rewrote projects.db: the db_path upgrade is not idempotent")
	}
}
