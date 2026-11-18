// 本文件是**多库布局**的解析层（打开 / 迁移 / 项目库句柄）。项目元数据的读写与卡片读数在
// registry_project.go。
//
// # 布局
//
//	<data>/projects.db           ← 注册表：项目元数据（没有请求数据）
//	<data>/projects/<id>.db      ← 项目 #id 的数据（run/request/finding/finding_event/meta）
//	<data>/vh.db                 ← 从单库布局收养来的项目 #1 的数据文件（原地保留）
//
// 单库布局里 project 是表里的一行，项目之间只靠一个 project_id 隔开；那意味着"删掉一个项目"
// 要写一条跨五张表的 DELETE，而"备份一个项目"只能整库备份。用户明确选定的方向是**一个项目
// 一个 SQLite 文件**：删项目 = 关句柄 + 删文件 + 删注册表里的一行；备份/搬运一个项目 = 拷一个
// 文件。注册表只回答"有哪些项目、各自的数据文件在哪"，一行证据数据都不存。
//
// # 项目库仍然使用 schema_v2.sql
//
// 每个项目库由 store.Migrate 建出与单库布局**逐字相同**的 schema（run / project / request /
// finding / finding_event / meta）。run.project_id 保留，恒等于注册表里的 id：这样
// LoadX(db, runID) 这些存储层函数一行都不用改，只是"传进来哪个 *sql.DB"由本层决定。
//
// 项目库里也保留一行 project（**影子行**）：schema_v2.sql 的 run_project_must_exist_insert
// 触发器与 run.project_id 的外键都要求 project(id) 存在，而那一行同时是 pipeline.Ingest 的
// 本地项目解析（LocalDefaultProjectID）读的东西。注册表是元数据的**权威**；影子行在每次
// 打开项目库时按注册表同步（ensureLocalProjectRow）。
//
// # 迁移（就地收养）
//
// 若 `<data>/projects.db` 不存在而 `<data>/vh.db` 存在，本层把它**就地收养**为项目 #1：
// 建注册表、把 vh.db 的 project 表第一行的元数据写进去、db_path 指向 vh.db 的绝对路径。
// **不复制、不移动、不删除 vh.db**——它继续是项目 #1 的数据文件。收养只做一次：注册表里
// 已有行时不会再插入（幂等由"先数行数、再在同一个写事务里插入"保证）。
package store

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// registrySchema 是 `<data>/projects.db` 的 schema（见 registry_schema.sql）。
//
//go:embed registry_schema.sql
var registrySchema string

const (
	// RegistryFileName 是注册表的文件名。它放在数据目录根部，与项目库分开放：一个
	// 项目库文件的名字由项目 id 决定，而注册表的名字是固定的。
	RegistryFileName = "projects.db"

	// projectDBDirName 是项目库所在的子目录名。
	projectDBDirName = "projects"

	// LegacyDBFileName 是单库布局的数据库文件名。迁移之后它是项目 #1 的数据文件；这个名字
	// 同时出现在 purge / mcp 的旧路径判断里。
	LegacyDBFileName = "vh.db"

	// registryVersion 是注册表 schema 的版本。与项目库的 schemaVersion 是两件事：
	// 注册表只回答"有哪些项目"，项目库才存证据。
	registryVersion = "1"
)

// registryVersionKey 是注册表 meta 里记录版本的键。
const registryVersionKey = "registry_version"

// 项目维度的失败哨兵。前四个沿用单库时代的名字与语义（HTTP 层按 errors.Is 分派状态码）。
var (
	// ErrProjectNameRequired 是"名称为空"。
	ErrProjectNameRequired = errors.New("project name is required")

	// ErrProjectNameTaken 是"重名"。**拒绝而不是自动改名**：静默改名会让操作者以为
	// 自己建的是同一个项目，而之后所有链接与报告都指着另一个 id。
	ErrProjectNameTaken = errors.New("a project with this name already exists")

	// ErrProjectNotFound 是"点名了一个不存在的项目"。它**不许**退化成默认项目。
	ErrProjectNotFound = errors.New("project not found")

	// ErrProjectDateInvalid 是 authorized_until 不是 YYYY-MM-DD。
	ErrProjectDateInvalid = errors.New("authorized_until must be a YYYY-MM-DD date")

	// ErrProjectConfirmMismatch 是 DELETE 的二次确认名字对不上。它是 400（调用方没确认对），
	// 与"项目不存在"（404）分开：后者不是一次确认失败，而是点错了项目。
	ErrProjectConfirmMismatch = errors.New("the confirm value does not match the project name")

	// ErrProjectPathRefused 是"这个项目的 db_path 越界了，拒绝按它删文件"。
	//
	// 唯一可能产生它的入口是删除（一个被外部改过的注册表把 db_path 指向数据目录之外，
	// 或者指向另一个项目的文件）。它是 500 而不是 400：这不是调用方传错了什么，而是服务端
	// 发现自己的数据不可信，因此**一个文件都不删、一行都不删**。
	ErrProjectPathRefused = errors.New("refusing to delete: the project's db_path is outside what this project owns")
)

// ProjectRecord 是注册表里的一行（项目元数据的权威副本）。
type ProjectRecord struct {
	ID              int64
	Name            string
	Notes           string
	Status          string
	AuthorizedUntil *string
	DBPath          string
	CreatedAt       string
}

// ProjectPatch 是 PATCH 的已经校验过形状的字段集合。
//
// Name / Notes 用指针：nil = "这次没有改它"。AuthorizedUntilSet 与 AuthorizedUntil 是一对：
// Set=true、Until=nil 表示显式传了 null（清空）；Set=true、Until 非 nil 表示改成一个日期。
// 用两个字段而不是 **string：nil 指针分不开"没给"与"显式 null"。
type ProjectPatch struct {
	Name               *string
	Notes              *string
	AuthorizedUntilSet bool
	AuthorizedUntil    *string
}

// Registry 是 `<data>/projects.db` 的句柄，外加它缓存的项目库句柄。
//
// 项目库句柄**缓存**是有意的：DELETE 的契约是"关闭该项目库句柄 → 删文件"，而一个每次请求
// 都新开的句柄会让那句话无法成立（另一个请求还持着它，Windows 上文件就删不掉）。缓存在
// DeleteProject / Close 里统一关闭。
//
// 并发：mu 保护 projectDBs、与"打开/关闭一个项目库"这两个动作。SQL 层自身是单连接的
// （见 store.open），所以注册表查询不需要额外的锁。
type Registry struct {
	dataDir      string
	registryPath string
	db           *sql.DB

	mu         sync.Mutex
	projectDBs map[int64]*sql.DB
	closed     bool
}

// OpenRegistry 打开（必要时创建）数据目录的注册表，并完成迁移/收养。
//
// 这是 `vhk serve` 的入口。三条路径与需求逐条对应：
//  1. `<data>/projects.db` 存在 → 正常打开；
//  2. 不存在、但 `<data>/vh.db` 存在 → 就地收养为项目 #1（不复制/不移动/不删除 vh.db）；
//  3. 两个都不存在 → 建注册表 + 建默认项目，其数据库为 `<data>/projects/1.db`。
//
// 打开之后会同步每个项目的库：Migrate（保证 schema 是本 build 的形状）并按注册表校准
// 项目库里的影子 project 行。**它不创建缺失的项目库文件**——一个注册表里记着、磁盘上却
// 不存在的项目库是一次数据丢失，必须显式报错，不能悄悄建一个空库顶上。
func OpenRegistry(dataDir string) (*Registry, error) {
	root, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("open the project registry in %q: resolve the path: %w", dataDir, err)
	}
	if err := os.MkdirAll(filepath.Join(root, projectDBDirName), 0o755); err != nil {
		return nil, fmt.Errorf("open the project registry in %s: create %s: %w", root, projectDBDirName, err)
	}
	regPath := filepath.Join(root, RegistryFileName)
	fresh, err := fileMissing(regPath)
	if err != nil {
		return nil, err
	}

	var db *sql.DB
	if fresh {
		db, err = Open(regPath)
	} else {
		// 一个不叫我们认识的东西的 projects.db 不该被**打开并迁移**：migrateRegistrySchema 是
		// 写。先在一个副本上确认它是我们的注册表（见 probeRegistryDatabase），失败时原件一个
		// 字节都不变。与 vh.db 的收养探针是同一条纪律。
		if err := probeRegistryDatabase(regPath); err != nil {
			return nil, fmt.Errorf("open the project registry %s: %w", regPath, err)
		}
		db, err = OpenExisting(regPath)
	}
	if err != nil {
		return nil, fmt.Errorf("open the project registry %s: %w", regPath, err)
	}
	if err := migrateRegistrySchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate the project registry %s: %w", regPath, err)
	}
	r := &Registry{dataDir: root, registryPath: regPath, db: db, projectDBs: map[int64]*sql.DB{}}

	legacyExists, err := fileExists(filepath.Join(root, LegacyDBFileName))
	if err != nil {
		r.Close()
		return nil, err
	}
	if fresh {
		if legacyExists {
			if err := r.adoptLegacyDatabase(); err != nil {
				r.Close()
				return nil, err
			}
		} else if err := r.createDefaultProject(); err != nil {
			r.Close()
			return nil, err
		}
	} else {
		// 一个"存在但空"的注册表有两种来历：上一次收养在建表之后、插行之前崩了；或者
		// 操作者删光了所有项目。前者要补收养，后者要保持空。判据是"vh.db 还在不在"：
		// 删光项目同时会删掉它们的 db_path，被收养的 vh.db 也在其中。
		n, err := r.projectCount()
		if err != nil {
			r.Close()
			return nil, err
		}
		if n == 0 && legacyExists {
			if err := r.adoptLegacyDatabase(); err != nil {
				r.Close()
				return nil, err
			}
		}
	}
	if err := r.syncProjectDatabases(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// OpenRegistryExisting 打开一个**已经存在**的注册表，不创建、不收养、不同步项目库。
//
// `vhk mcp` 与 `vhk purge` 用它：两者都不该在启动时替用户建出任何东西（一个被拒绝的库
// 一个字节都不许变——这条在单库时代由 probe 守着，在这里由 OpenExisting 的 mode=rw DSN
// 与"不调 OpenRegistry"一起守着）。注册表 schema 的幂等迁移仍然会跑：那是注册表自己的
// 形状，不是用户的证据数据。
func OpenRegistryExisting(dataDir string) (*Registry, error) {
	root, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("open the project registry in %q: resolve the path: %w", dataDir, err)
	}
	regPath := filepath.Join(root, RegistryFileName)
	if _, err := os.Stat(regPath); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no project registry at %s (run `vhk serve` once to create the layout)", regPath)
		}
		return nil, fmt.Errorf("open the project registry %s: %w", regPath, err)
	}
	// 只读预检：不是我们的 projects.db 不许被后面的 schema 迁移写到（mcp/purge 的拒绝路径
	// 一个字节都不许改——这条纪律在单库时代由 ProbeSchemaWithoutWriting 守着）。
	if err := probeRegistryDatabase(regPath); err != nil {
		return nil, fmt.Errorf("open the project registry %s: %w", regPath, err)
	}
	db, err := OpenExisting(regPath)
	if err != nil {
		return nil, fmt.Errorf("open the project registry %s: %w", regPath, err)
	}
	if err := migrateRegistrySchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate the project registry %s: %w", regPath, err)
	}
	return &Registry{dataDir: root, registryPath: regPath, db: db, projectDBs: map[int64]*sql.DB{}}, nil
}

// migrateRegistrySchema 应用注册表 schema 并写版本。DDL 全是 IF NOT EXISTS，可重复调用。
func migrateRegistrySchema(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin the registry migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(registrySchema); err != nil {
		return fmt.Errorf("apply the registry schema: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, registryVersionKey, registryVersion); err != nil {
		return fmt.Errorf("record %s: %w", registryVersionKey, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit the registry migration: %w", err)
	}
	return nil
}

// probeRegistryDatabase 在**副本**上回答"这个 projects.db 是不是本程序的注册表"。
//
// 为什么不能直接 Open + migrate：注册表 schema 的迁移是写。一个不叫我们的 projects.db
// （被另一个工具占了这个名字）不该因为 `vhk mcp` 或 `vhk purge` 启动而多出一张 project 表。
// 判据与项目库的探针同一个：meta 里必须有本程序写的 registry_version 行。
//
// 副本策略与 ProbeSchemaOnCopy 相同：主库与存在的伴生文件一起复制，原件只被 stat 与读取。
// 注册表很小（一行 project 几 KB），这次复制不构成启动负担。
func probeRegistryDatabase(regPath string) error {
	info, err := os.Stat(regPath)
	if err != nil {
		return fmt.Errorf("stat it: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("it is a directory, not a database file")
	}
	if info.Size() == 0 {
		return fmt.Errorf("it is empty (0 bytes): refusing to open it")
	}
	dir, err := os.MkdirTemp("", "vhk-registry-probe-")
	if err != nil {
		return fmt.Errorf("cannot create a temporary directory for the probe (refusing to open the original): %w", err)
	}
	defer os.RemoveAll(dir)
	probePath := filepath.Join(dir, filepath.Base(regPath))
	if err := copyFile(regPath, probePath); err != nil {
		return fmt.Errorf("copy it for a read-only probe failed (refusing to open the original): %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := copyFile(regPath+suffix, probePath+suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("copy %s for the probe failed (refusing to open the original): %w", regPath+suffix, err)
		}
	}
	db, err := OpenBare(probePath)
	if err != nil {
		return fmt.Errorf("the probe copy cannot be opened: %w", err)
	}
	defer db.Close()
	var version string
	err = db.QueryRow(`SELECT value FROM meta WHERE key=?`, registryVersionKey).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("it is not a project registry created by this program (meta.registry_version is missing)")
	}
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return errors.New("it is not a project registry created by this program (there is no meta table)")
		}
		return fmt.Errorf("read registry_version on the probe copy: %w", err)
	}
	if version != registryVersion {
		return fmt.Errorf("this project registry records layout version %q and this build writes %q: "+
			"there is no migration path between them", version, registryVersion)
	}
	return nil
}

// RegistryPath 是 `<data>/projects.db` 的绝对路径（诊断输出用）。
func (r *Registry) RegistryPath() string { return r.registryPath }

// DataDir 是注册表所在的数据目录（绝对路径）。
func (r *Registry) DataDir() string { return r.dataDir }

// RegistryDB 暴露注册表句柄。**HTTP handler 不许用它**：项目数据的读路径必须经
// OpenProjectDB 走到各自的项目库。它存在的用途是迁移、诊断与测试里的直接篡改
// （例如"一个被外部改坏的注册表"用例）。
func (r *Registry) RegistryDB() *sql.DB { return r.db }

// Close 关闭注册表与所有缓存的项目库句柄。可重复调用。
func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	var firstErr error
	for id, db := range r.projectDBs {
		if err := db.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("close the database of project %d: %w", id, err)
		}
		delete(r.projectDBs, id)
	}
	if r.db != nil {
		if err := r.db.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("close the project registry: %w", err)
		}
		r.db = nil
	}
	return firstErr
}

// ---------------------------------------------------------------------------
// 项目库的解析：OpenProjectDB / ProjectDBPath 是"传进来哪个 *sql.DB"的唯一入口。
// ---------------------------------------------------------------------------

// ProjectDBPath 返回一个项目的数据库绝对路径（注册表里存的那一个）。
//
// 不存在的项目返回 ErrProjectNotFound。路径本身不做任何拼接：它必须就是注册表里的值，
// 否则"删掉的"与"注册表说的"会是两个文件。
func (r *Registry) ProjectDBPath(projectID int64) (string, error) {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return "", err
	}
	return rec.DBPath, nil
}

// OpenProjectDB 打开（并缓存）一个项目的数据库。**所有项目内查询都必须经过它。**
//
// 用 OpenExisting（mode=rw）而不是 Open：一个注册表里记着、磁盘上却没有的项目库不该被
// 悄悄建出一个空库顶上——读端点会答"没有数据"，而真相是文件没了。
func (r *Registry) OpenProjectDB(projectID int64) (*sql.DB, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("the project registry is closed")
	}
	if db, ok := r.projectDBs[projectID]; ok {
		return db, nil
	}
	path, err := r.ProjectDBPath(projectID)
	if err != nil {
		return nil, err
	}
	db, err := OpenExisting(path)
	if err != nil {
		return nil, fmt.Errorf("open the database of project %d at %s: %w", projectID, path, err)
	}
	r.projectDBs[projectID] = db
	return db, nil
}

// syncProjectDatabases 把注册表里的每个项目库打开、迁移到本 build 的 schema，并按注册表
// 校准项目库里的影子 project 行。只在 OpenRegistry（serve 路径）里调用。
func (r *Registry) syncProjectDatabases() error {
	records, err := r.listProjects()
	if err != nil {
		return err
	}
	for _, rec := range records {
		db, err := OpenExisting(rec.DBPath)
		if err != nil {
			return fmt.Errorf("project %d (%q): open its database %s: %w", rec.ID, rec.Name, rec.DBPath, err)
		}
		if err := Migrate(db); err != nil {
			db.Close()
			return fmt.Errorf("project %d (%q): migrate %s: %w", rec.ID, rec.Name, rec.DBPath, err)
		}
		if err := ensureLocalProjectRow(db, rec); err != nil {
			db.Close()
			return fmt.Errorf("project %d (%q): sync the project row in %s: %w", rec.ID, rec.Name, rec.DBPath, err)
		}
		r.mu.Lock()
		r.projectDBs[rec.ID] = db
		r.mu.Unlock()
	}
	return nil
}

// ---------------------------------------------------------------------------
// 迁移：把单库布局就地收养为项目 #1
// ---------------------------------------------------------------------------

// adoptLegacyDatabase 把 `<data>/vh.db` 收养成项目 #1。
//
// 三步：先在一个**副本**上确认它是我们的库（probeAdoptableDatabase：拒绝外来库时一个字节
// 都不碰原件）；再在原件上 Open + Migrate（v1 → v2 在这条路径上升级，与单库时代 serve
// 做的事一致）；最后读 project 表第一行写进注册表。vh.db 本身不复制、不移动、不删除。
func (r *Registry) adoptLegacyDatabase() error {
	vhPath := filepath.Join(r.dataDir, LegacyDBFileName)
	if err := probeAdoptableDatabase(vhPath); err != nil {
		return fmt.Errorf("adopt %s as project 1: %w", vhPath, err)
	}
	db, err := Open(vhPath)
	if err != nil {
		return fmt.Errorf("adopt %s: %w", vhPath, err)
	}
	defer db.Close()
	if err := Migrate(db); err != nil {
		return fmt.Errorf("adopt %s: migrate it in place: %w", vhPath, err)
	}

	var (
		id                                      int64
		name, status, scopeAt, createdAt, notes string
	)
	err = db.QueryRow(`SELECT id, name, status, scope_json, created_at, notes
		FROM project ORDER BY id LIMIT 1`).Scan(&id, &name, &status, &scopeAt, &createdAt, &notes)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("adopt %s: it has no project row, so there is no project to adopt", vhPath)
	}
	if err != nil {
		return fmt.Errorf("adopt %s: read the first project row: %w", vhPath, err)
	}
	until := authorizedUntilFromScopeJSON(scopeAt)

	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("adopt %s: begin the registry transaction: %w", vhPath, err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM project`).Scan(&n); err != nil {
		return fmt.Errorf("adopt %s: count the registered projects: %w", vhPath, err)
	}
	if n == 0 {
		if _, err := tx.Exec(`INSERT INTO project(id, name, notes, status, authorized_until, db_path, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)`,
			id, name, notes, status, nullableString(until), vhPath, createdAt); err != nil {
			return fmt.Errorf("adopt %s: write project %d into the registry: %w", vhPath, id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("adopt %s: commit the registry transaction: %w", vhPath, err)
	}
	return nil
}

// probeAdoptableDatabase 回答"这个 vh.db 能不能被收养"，而且**不碰原件**。
//
// 为什么不能直接 Open + Migrate：一个外来库会在 Open 的连接级 PRAGMA（journal_mode=WAL）或
// Migrate 的第一次写入上被改动；"拒绝一个库"与"没有动过它"必须同时为真。所以在副本上读
// meta.schema_version（以及套用 store 自己的版本门），原件只被 stat 与逐字节复制。
//
// 接受的版本是 2（当前形状）与 1（会被 serve 就地升级，与单库时代的 serve 行为一致）。
// 返回 v1 时不做任何升级——升级在 adoptLegacyDatabase 打开原件之后由 Migrate 做。
func probeAdoptableDatabase(dbPath string) error {
	info, err := os.Stat(dbPath)
	if err != nil {
		return fmt.Errorf("stat it: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("it is a directory, not a database file")
	}
	if info.Size() == 0 {
		return fmt.Errorf("it is empty (0 bytes): refusing to turn an empty file into a database")
	}
	dir, err := os.MkdirTemp("", "vhk-adopt-probe-")
	if err != nil {
		return fmt.Errorf("cannot create a temporary directory for the probe (refusing to open the original): %w", err)
	}
	defer os.RemoveAll(dir)
	probePath := filepath.Join(dir, filepath.Base(dbPath))
	if err := copyFile(dbPath, probePath); err != nil {
		return fmt.Errorf("copy it for a read-only probe failed (refusing to open the original): %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := copyFile(dbPath+suffix, probePath+suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("copy %s for the probe failed (refusing to open the original): %w", dbPath+suffix, err)
		}
	}
	db, err := OpenBare(probePath)
	if err != nil {
		return fmt.Errorf("the probe copy cannot be opened: %w", err)
	}
	defer db.Close()
	var version string
	err = db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("it has no schema of ours (meta.schema_version is missing): it was not created by this program")
	}
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return errors.New("it has no schema of ours (there is no meta table): it was not created by this program")
		}
		return fmt.Errorf("read schema_version on the probe copy: %w", err)
	}
	if version != schemaVersion && version != schemaPreviousVersion {
		return versionMismatch(version)
	}
	return nil
}

// authorizedUntilFromScopeJSON 从项目库的 scope_json 里解出 authorized_until。
//
// 只认**恰好一个键**的形状：{"authorized_until":"YYYY-MM-DD"}。注册表里没有地方放第二种
// scope 键，把一段带额外键的 JSON 截成一半再声称"迁过来了"是一种编造；这种形状下
// authorized_until 记 NULL（"没有授权信息"），原始 JSON 仍然原样留在项目库里。
// 日期格式不合法时同样记 NULL：迁移不为了让一列好看而拒绝打开一个装着证据的库。
func authorizedUntilFromScopeJSON(scopeJSON string) *string {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(scopeJSON)), &fields); err != nil {
		return nil
	}
	if len(fields) != 1 {
		return nil
	}
	raw, ok := fields[scopeAuthorizedUntil]
	if !ok {
		return nil
	}
	var until string
	if err := json.Unmarshal(raw, &until); err != nil {
		return nil
	}
	until = strings.TrimSpace(until)
	if until == "" {
		return nil
	}
	if _, err := time.ParseInLocation("2006-01-02", until, time.Local); err != nil {
		return nil
	}
	return &until
}

// createDefaultProject 在空注册表里建出默认项目，其数据库是 `<data>/projects/1.db`。
func (r *Registry) createDefaultProject() error {
	ts := now()
	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("begin the create-default-project transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`INSERT INTO project(name, notes, status, authorized_until, db_path, created_at)
		SELECT ?, '', 'active', NULL, '', ?
		WHERE NOT EXISTS (SELECT 1 FROM project WHERE name = ?)`,
		DefaultProjectName, ts, DefaultProjectName)
	if err != nil {
		return fmt.Errorf("create the default project: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected by creating the default project: %w", err)
	}
	if affected == 0 {
		return nil // 另一个进程先建了：注册表不是空的，默认项目已经存在。
	}
	id, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("last insert id for the default project: %w", err)
	}
	dbPath := r.projectDBPathFor(id)
	db, err := createProjectDatabase(dbPath, id, DefaultProjectName, "", "active", nil, ts)
	if err != nil {
		return err
	}
	closeErr := db.Close()
	if _, err := tx.Exec(`UPDATE project SET db_path=? WHERE id=?`, dbPath, id); err != nil {
		if closeErr == nil {
			removeProjectFiles(dbPath)
		}
		return fmt.Errorf("record the database path of the default project: %w", err)
	}
	if err := tx.Commit(); err != nil {
		removeProjectFiles(dbPath)
		return fmt.Errorf("commit the default project: %w", err)
	}
	return closeErr
}
