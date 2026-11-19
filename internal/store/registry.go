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
// 若 `<data>/projects.db` 不存在而 `<data>/vh.db` 存在，本层把它**就地收养**：第一行留在
// vh.db（db_path 记相对路径 `vh.db`），其余每一行复制到 `<data>/projects/<id>.db`，旧的
// run/request/finding/finding_event 行**一个都不删**。**不复制、不移动、不删除 vh.db**——
// 它继续是项目 #1 的数据文件，也是回退路径。收养只做一次：注册表 meta 的
// legacy_adoption=done 是提交点；中途崩溃可以按项目 id 续跑（已有 id 跳过）。
//
// 注册表存相对路径，运行时经 Registry.ProjectDBPath 按当前 dataDir 解析；整个数据目录因此
// 可以被复制/搬移到另一个盘。旧版注册表里的绝对路径在打开时升级：落在当前目录内的改写成
// 相对路径，落在目录外的保留原值并逐项报错（绝不悄悄改指）。
package store

import (
	"database/sql"
	_ "embed"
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
	//
	// 版本 2：删除 v1 的 project.authorized_until 列（项目授权到期整体移除）。
	registryVersion = "2"
)

// registryPreviousVersion 是上一版注册表的版本；只有它允许被就地升级。
const registryPreviousVersion = "1"

// registryVersionKey 是注册表 meta 里记录版本的键。
const registryVersionKey = "registry_version"

// 单库收养的完成标记。vh.db 在迁移之后被**刻意保留**（回退用），所以"vh.db 还在"不能用来
// 判断迁移有没有做完；这个 meta 键才是判断依据。值取 "done"。
const (
	legacyAdoptionKey  = "legacy_adoption"
	legacyAdoptionDone = "done"
)

// 项目维度的失败哨兵。前四个沿用单库时代的名字与语义（HTTP 层按 errors.Is 分派状态码）。
var (
	// ErrProjectNameRequired 是"名称为空"。
	ErrProjectNameRequired = errors.New("project name is required")

	// ErrProjectNameTaken 是"重名"。**拒绝而不是自动改名**：静默改名会让操作者以为
	// 自己建的是同一个项目，而之后所有链接与报告都指着另一个 id。
	ErrProjectNameTaken = errors.New("a project with this name already exists")

	// ErrProjectNotFound 是"点名了一个不存在的项目"。它**不许**退化成默认项目。
	ErrProjectNotFound = errors.New("project not found")

	// ErrProjectConfirmMismatch 是 DELETE 的二次确认名字对不上。它是 400（调用方没确认对），
	// 与"项目不存在"（404）分开：后者不是一次确认失败，而是点错了项目。
	ErrProjectConfirmMismatch = errors.New("the confirm value does not match the project name")

	// ErrProjectPathRefused 是"这个项目的 db_path 越界了，拒绝按它删文件"。
	//
	// 唯一可能产生它的入口是删除（一个被外部改过的注册表把 db_path 指向数据目录之外，
	// 或者指向另一个项目的文件）。它是 500 而不是 400：这不是调用方传错了什么，而是服务端
	// 发现自己的数据不可信，因此**一个文件都不删、一行都不删**。
	ErrProjectPathRefused = errors.New("refusing to delete: the project's db_path is outside what this project owns")

	// ErrProjectDBOutsideDataDir 是"注册表里的 db_path 解析不到当前数据目录以内"。
	//
	// 典型来历：整个数据目录被复制到新位置，而旧版注册表存的是**旧目录**的绝对路径。运行时
	// 绝不能把这种路径悄悄改指到新目录里的同名文件（那可能打开另一个项目的库），也不能编一个
	// 0 字节/0 条目的假读数；它必须作为一项显式错误交给上层（项目管理页逐项显示，DELETE 拒绝）。
	ErrProjectDBOutsideDataDir = errors.New("the project database is outside the current data directory")

	// ErrProjectDBBusy 是"文件在有限次删除重试后仍被占用"。
	//
	// Windows 上 SQLite 的连接关闭与文件句柄释放不是同一瞬间（WAL 的 -wal/-shm 也各占句柄），
	// 所以删除会重试。重试仍失败时，store 返回这个哨兵；HTTP 层据此给出可读中文（并保留原始
	// 错误链到服务端日志），而不是把 Go 的 "The process cannot access the file..." 塞进 JSON。
	ErrProjectDBBusy = errors.New("the project database file is still in use")
)

// ProjectRecord 是注册表里的一行（项目元数据的权威副本）。
type ProjectRecord struct {
	ID     int64
	Name   string
	Notes  string
	Status string

	// DBPath 是注册表里**原样存着**的 db_path：正常布局是相对数据目录的路径
	// （`vh.db` / `projects/3.db`），旧注册表可能仍是绝对路径。要打开/删除/量大小请用
	// Registry.ProjectDBPath(rec.ID)——它负责解析并拒绝目录外的值。
	DBPath string

	CreatedAt string
}

// ProjectPatch 是 PATCH 的已经校验过形状的字段集合：nil = 这次没有改它。
type ProjectPatch struct {
	Name  *string
	Notes *string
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
	// projectLocks 是每个项目库的一把读写锁：HTTP 的一次读/写操作在拿到 *sql.DB 后持 RLock，
	// DELETE 持 Lock 关闭句柄并删文件。没有这层，Windows 上 d.Close() 可能在一个仍在执行的
	// 查询返回之前就返回，文件句柄还在，删除就报"被另一个进程占用"。
	projectLocks map[int64]*sync.RWMutex
	closed       bool

	// warnings 是启动时发现、但不足以阻止服务运行的布局问题（目前只有"旧注册表里的
	// db_path 落在当前数据目录之外"）。serve 打印到 stderr；GET /api/projects 对受影响的
	// 项目逐项带 error 说明。只由打开路径写，打开完成后只读，不需要额外锁。
	warnings []string
}

// Warnings 返回启动时收集的布局警告（副本）。调用方负责打印；store 不写日志。
func (r *Registry) Warnings() []string {
	out := make([]string, len(r.warnings))
	copy(out, r.warnings)
	return out
}

// OpenRegistry 打开（必要时创建）数据目录的注册表，并完成迁移/收养。
//
// 这是 `vhk serve` 的入口。三条路径与需求逐条对应：
//  1. `<data>/projects.db` 存在 → 正常打开；
//  2. 不存在、但 `<data>/vh.db` 存在 → **就地收养**它：第一行留在 vh.db 里，其余行各自
//     复制到 `<data>/projects/<id>.db`（vh.db 原样保留，见 adoptLegacyDatabase）；
//  3. 两个都不存在 → 建注册表 + 建默认项目，其数据库为 `<data>/projects/1.db`。
//
// 打开之后会同步每个项目的库：schema 不是本 build 的版本才 Migrate，影子 project 行与
// 注册表不一致才校准。**它不创建缺失的项目库文件**——一个注册表里记着、磁盘上却不存在的
// 项目库是一次数据丢失，必须显式报错，不能悄悄建一个空库顶上。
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
	if err := migrateRegistrySchema(db, regPath); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate the project registry %s: %w", regPath, err)
	}
	r := &Registry{dataDir: root, registryPath: regPath, db: db,
		projectDBs: map[int64]*sql.DB{}, projectLocks: map[int64]*sync.RWMutex{}}

	legacyPath := filepath.Join(root, LegacyDBFileName)
	legacyExists, err := fileExists(legacyPath)
	if err != nil {
		r.Close()
		return nil, err
	}
	if legacyExists {
		adopt, err := r.shouldAdoptLegacy(legacyPath)
		if err != nil {
			r.Close()
			return nil, err
		}
		if adopt {
			if err := r.adoptLegacyDatabase(); err != nil {
				r.Close()
				return nil, err
			}
		}
	}
	if fresh && !legacyExists {
		if err := r.createDefaultProject(); err != nil {
			r.Close()
			return nil, err
		}
	}
	// 旧版注册表存的是绝对路径。搬到新目录后必须重新解析；落在当前目录内的改写成相对路径
	// （幂等：已经是相对路径的行不碰），落在目录外的保留原值并记一条警告——绝不悄悄改指。
	if err := r.normalizeProjectDBPaths(); err != nil {
		r.Close()
		return nil, err
	}
	if err := r.syncProjectDatabases(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// shouldAdoptLegacy 回答"这次启动要不要跑（或续跑）单库收养"。
//
// 三个条件按顺序：
//  1. 注册表 meta 里的 legacy_adoption 必须是"没做完"。做完之后 vh.db 故意留在原地供回退，
//     没有这个标记的话**每一次启动都会再收养一遍**，而且删掉的项目会被重新登记回来。
//  2. 注册表一个项目都没有 → 是一次全新的收养（或上一次在第一行插入之前就崩了）。
//  3. 注册表有项目、但其中一行的 db_path 指向 vh.db → 上一次收养已经开始（旧版本只收养了
//     第一行，或者这一版在复制中途崩了），要按 id 续跑剩下的行。
//
// 第 3 条同时挡住一个更坏的场景：一个已经用新布局跑起来的注册表，数据目录里被人放进来了
// 一个**别的程序**的 vh.db。没有"已经收养过"的证据就不碰它，而不是在启动时拒绝服务。
func (r *Registry) shouldAdoptLegacy(legacyPath string) (bool, error) {
	done, err := r.legacyAdoptionFinished()
	if err != nil {
		return false, err
	}
	if done {
		return false, nil
	}
	n, err := r.projectCount()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return true, nil
	}
	var adopted int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM project WHERE db_path = ? OR db_path = ?`,
		legacyPath, LegacyDBFileName).Scan(&adopted); err != nil {
		return false, fmt.Errorf("check whether the legacy database was already adopted: %w", err)
	}
	return adopted > 0, nil
}

// legacyAdoptionFinished 读注册表 meta 里的收养完成标记。
//
// 用 meta 而不是"vh.db 还在不在"来判定：vh.db 是刻意保留的（回退用），它存在不代表迁移没做完。
func (r *Registry) legacyAdoptionFinished() (bool, error) {
	var value string
	err := r.db.QueryRow(`SELECT value FROM meta WHERE key=?`, legacyAdoptionKey).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", legacyAdoptionKey, err)
	}
	return value == legacyAdoptionDone, nil
}

// markLegacyAdoptionFinished 记下"这个数据目录的单库收养已经完成"。
//
// 幂等：重复写同一个值没有副作用；它是收养的提交点——标记之前的一切都可以安全重跑
// （按 id 跳过已完成的行），标记之后 vh.db 只是一个不再被读取的备份。
func (r *Registry) markLegacyAdoptionFinished() error {
	if _, err := r.db.Exec(`INSERT INTO meta(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, legacyAdoptionKey, legacyAdoptionDone); err != nil {
		return fmt.Errorf("record the completed legacy adoption: %w", err)
	}
	return nil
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
	if err := migrateRegistrySchema(db, regPath); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate the project registry %s: %w", regPath, err)
	}
	r := &Registry{dataDir: root, registryPath: regPath, db: db,
		projectDBs: map[int64]*sql.DB{}, projectLocks: map[int64]*sync.RWMutex{}}
	// mcp/purge 也读同一个布局：旧版绝对路径在这里升级成相对路径，否则它们在数据目录被
	// 复制之后会打开旧位置。这一步与 serve 共用同一个幂等函数。
	if err := r.normalizeProjectDBPaths(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// migrateRegistrySchema 应用注册表 schema 并写版本。
//
// 版本已经是本 build 的版本时**一个字节都不写**：`serve` 每次启动都会走到这里，而一个纯粹的
// 读不该让注册表文件的 mtime/内容变化（幂等验收拿文件指纹比）。版本不对或 meta 还不存在时
// 才跑 DDL（全部 IF NOT EXISTS）并 upsert 版本行。
func migrateRegistrySchema(db *sql.DB, regPath string) error {
	var current string
	err := db.QueryRow(`SELECT value FROM meta WHERE key=?`, registryVersionKey).Scan(&current)
	if err == nil && current == registryVersion {
		return nil
	}
	hasUntil, err := registryColumnExists(db, "project", "authorized_until")
	if err != nil {
		return fmt.Errorf("inspect the registry schema: %w", err)
	}
	if hasUntil {
		// 删列前先备份整份注册表。VACUUM INTO 在同一个连接上生成一致快照（包含已提交的
		// WAL），比复制主库文件更可靠；备份失败就不删列，宁可让 serve 报错也不做不可逆动作。
		backup := regPath + ".bak-" + time.Now().UTC().Format("20060102-150405.000000000")
		if _, err := db.Exec(`VACUUM INTO ?`, backup); err != nil {
			return fmt.Errorf("back up the registry to %s before dropping authorized_until: %w", backup, err)
		}
		if _, err := db.Exec(`ALTER TABLE project DROP COLUMN authorized_until`); err != nil {
			if !isDropColumnUnsupported(err) && !strings.Contains(strings.ToLower(err.Error()), "no such column") {
				return fmt.Errorf("drop project.authorized_until after backing it up: %w", err)
			}
			// 旧 SQLite 不支持 DROP COLUMN：保留这一列，但本 build 不读也不写它。
			// 版本仍然升到 2，避免每次启动都重试（迁移完成标记见 meta）。
		}
	}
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
	if version != registryVersion && version != registryPreviousVersion {
		return fmt.Errorf("this project registry records layout version %q and this build writes %q: "+
			"there is no migration path between them", version, registryVersion)
	}
	return nil
}

// registryColumnExists 报告 table 是否有 column。table 不存在时返回 false（不是错误）：
// 全新注册表的迁移路径要先建表，再讨论列。
func registryColumnExists(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultV   sql.NullString
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultV, &primaryKey); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return false, nil
}

// isDropColumnUnsupported 只把"这个 SQLite 不认识 DROP COLUMN"当成可接受的回退；
// 锁冲突、磁盘错误等必须让启动失败，而不是悄悄把版本标成 2、留下一列半迁移状态。
func isDropColumnUnsupported(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "syntax error") || strings.Contains(msg, "near \"drop\"")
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

// ProjectDBPath 返回一个项目的数据库**绝对路径**：注册表里存的是相对路径（`vh.db` /
// `projects/3.db`），这里统一按当前数据目录解析。
//
// 不存在的项目返回 ErrProjectNotFound。注册表里遗留的、当前目录之外的绝对路径返回
// ErrProjectDBOutsideDataDir——**不把它悄悄拼到当前目录**，那会打开另一个文件。
func (r *Registry) ProjectDBPath(projectID int64) (string, error) {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return "", err
	}
	return r.resolveProjectDBPath(rec.DBPath)
}

// resolveProjectDBPath 把注册表里的 db_path 变成绝对路径，并保证它落在当前数据目录内。
//
// 相对路径是这一版及以后的正常形态。绝对路径只可能来自旧版注册表里那些"落在旧数据目录"
// 的行：normalizeProjectDBPaths 会改写成相对路径；改写不了的（目录搬走了）到这里就是显式
// 错误，而不是"猜一个新位置"。
func (r *Registry) resolveProjectDBPath(stored string) (string, error) {
	stored = strings.TrimSpace(stored)
	if stored == "" {
		return "", fmt.Errorf("%w: the registry row has an empty db_path", ErrProjectDBOutsideDataDir)
	}
	if filepath.IsAbs(stored) {
		return "", fmt.Errorf("%w: db_path %q is an absolute path outside the current data directory %s "+
			"(was the data directory moved?); move it back or re-point the project", ErrProjectDBOutsideDataDir, stored, r.dataDir)
	}
	clean := filepath.Clean(filepath.FromSlash(stored))
	if clean == "." || clean == ".." ||
		strings.HasPrefix(clean, ".."+string(os.PathSeparator)) || filepath.IsAbs(clean) {
		return "", fmt.Errorf("%w: db_path %q escapes the data directory %s", ErrProjectDBOutsideDataDir, stored, r.dataDir)
	}
	root := filepath.Clean(r.dataDir)
	abs := filepath.Join(root, clean)
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: db_path %q resolves to %q, outside %s", ErrProjectDBOutsideDataDir, stored, abs, root)
	}
	if sameFilePath(abs, r.registryPath) {
		return "", fmt.Errorf("%w: db_path %q points at the project registry itself", ErrProjectDBOutsideDataDir, stored)
	}
	return abs, nil
}

// normalizeProjectDBPaths 把旧版注册表里的绝对路径升级成相对路径，并收集不能升级的警告。
//
// 规则只有一条：绝对路径落在**当前** data dir 内 → 改写成 `filepath.Rel` 的结果（斜杠分隔，
// 写入后跨平台可读）；落在当前目录之外 → **一个字节都不改**（保留原值），说清"这个数据目录
// 被移动过、需要重新指向"。已经是相对路径的行完全不动，所以连续两次启动不会写注册表。
//
// 为什么必须留在打开阶段做：相对路径的语义只有在知道"当前数据目录"时才成立。读取路径的每一
// 处都经过 resolveProjectDBPath，迁移函数只负责把旧形态折叠掉。
func (r *Registry) normalizeProjectDBPaths() error {
	rows, err := r.db.Query(`SELECT id, name, db_path FROM project ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read the project db_path values: %w", err)
	}
	type storedPath struct {
		id     int64
		name   string
		dbPath string
	}
	var rowsOut []storedPath
	for rows.Next() {
		var p storedPath
		if err := rows.Scan(&p.id, &p.name, &p.dbPath); err != nil {
			rows.Close()
			return fmt.Errorf("scan a project db_path: %w", err)
		}
		rowsOut = append(rowsOut, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate the project db_path values: %w", err)
	}
	rows.Close()

	root := filepath.Clean(r.dataDir)
	type pathUpdate struct {
		id     int64
		old    string
		newRel string
	}
	var updates []pathUpdate
	for _, p := range rowsOut {
		if !filepath.IsAbs(p.dbPath) {
			// 已经是相对路径：只做一次解析预检，坏值不在这里改，运行时给显式错误。
			if _, err := r.resolveProjectDBPath(p.dbPath); err != nil {
				r.warnings = append(r.warnings, fmt.Sprintf("project %d (%q): %v", p.id, p.name, err))
			}
			continue
		}
		abs := filepath.Clean(p.dbPath)
		rel, ok := relativeWithin(root, abs)
		if !ok {
			r.warnings = append(r.warnings, fmt.Sprintf(
				"project %d (%q): db_path %q is outside the current data directory %s; it was left unchanged. "+
					"The data directory appears to have been moved; move it back or re-point this project.",
				p.id, p.name, p.dbPath, root))
			continue
		}
		updates = append(updates, pathUpdate{id: p.id, old: p.dbPath, newRel: filepath.ToSlash(rel)})
	}
	if len(updates) == 0 {
		return nil
	}
	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("begin the db_path upgrade: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, p := range updates {
		if _, err := tx.Exec(`UPDATE project SET db_path=? WHERE id=? AND db_path=?`, p.newRel, p.id, p.old); err != nil {
			return fmt.Errorf("upgrade project %d db_path to %q: %w", p.id, p.newRel, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit the db_path upgrade: %w", err)
	}
	return nil
}

// relativeWithin 回答 abs 是否在 root 之内，并返回相对路径。root/abs 都必须是绝对路径。
func relativeWithin(root, abs string) (string, bool) {
	root = filepath.Clean(root)
	abs = filepath.Clean(abs)
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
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

// projectLock 返回一个项目的并发闸门（不存在就建）。所有持有项目库句柄的**请求级**操作
// 应经 AcquireProjectDB 拿 RLock；DELETE 拿 Lock，等到所有在途操作结束再关句柄/删文件。
//
// 它是按项目分开的：删项目 1 不必等读项目 2 的请求，也不会把别的项目的句柄一起关掉。
func (r *Registry) projectLock(projectID int64) *sync.RWMutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	lock := r.projectLocks[projectID]
	if lock == nil {
		lock = &sync.RWMutex{}
		r.projectLocks[projectID] = lock
	}
	return lock
}

// AcquireProjectDB 是 HTTP 层拿项目库句柄的唯一入口：返回 *sql.DB 与一个 release 函数，
// 调用方在整段数据库操作结束后必须 release（通常是 defer）。
//
// 为什么不能继续直接用 OpenProjectDB：Windows 上一个仍在执行的查询会让 db.Close() 之后
// 文件句柄仍然开着，"关句柄 → 删文件"于是变成碰运气。RLock 让 DELETE 真正等到这段操作结束；
// 删除开始之后新的 Acquire 会在 Lock 上等待，等删除完成再查注册表，得到 404——不会拿着一个
// 已被删掉的文件句柄返回 500。
func (r *Registry) AcquireProjectDB(projectID int64) (*sql.DB, func(), error) {
	lock := r.projectLock(projectID)
	lock.RLock()
	db, err := r.OpenProjectDB(projectID)
	if err != nil {
		lock.RUnlock()
		return nil, nil, err
	}
	return db, lock.RUnlock, nil
}

// ProjectName 只读注册表元数据的名字，用于把删除错误写成"项目「xxx」…"。它不打开项目库，
// 因此即使库文件正被占用，也能拿到名字。
func (r *Registry) ProjectName(projectID int64) (string, error) {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return "", err
	}
	return rec.Name, nil
}

// syncProjectDatabases 把注册表里的每个项目库打开，并按需把它修到本 build 的形状。
//
// "按需"很重要：serve 每次启动都会走到这里，而一个 schema 已经是当前版本、影子行也与注册表
// 一致的项目库**不该被写**（迁移幂等验收拿文件指纹比；无谓的 DDL/UPDATE 会让每个长期库
// 每次启动都变一次 mtime）。只有版本不对（v1 升级/新库）或影子行不一致（改名/外部改动）时
// 才 Migrate / 校准。只在 OpenRegistry（serve 路径）里调用。
func (r *Registry) syncProjectDatabases() error {
	records, err := r.listProjects()
	if err != nil {
		return err
	}
	for _, rec := range records {
		path, err := r.resolveProjectDBPath(rec.DBPath)
		if err != nil {
			// 目录搬走后的旧绝对路径：normalize 已经留了警告。启动不该因为一个"需要用户重新
			// 指向"的项目而整个失败——列表会逐项显示这个错误，其余项目照常服务。
			if errors.Is(err, ErrProjectDBOutsideDataDir) {
				continue
			}
			return fmt.Errorf("project %d (%q): resolve db_path %q: %w", rec.ID, rec.Name, rec.DBPath, err)
		}
		db, err := OpenExisting(path)
		if err != nil {
			return fmt.Errorf("project %d (%q): open its database %s: %w", rec.ID, rec.Name, path, err)
		}
		if !projectDatabaseIsCurrent(db, rec) {
			if err := Migrate(db); err != nil {
				db.Close()
				return fmt.Errorf("project %d (%q): migrate %s: %w", rec.ID, rec.Name, path, err)
			}
			if err := ensureLocalProjectRow(db, rec); err != nil {
				db.Close()
				return fmt.Errorf("project %d (%q): sync the project row in %s: %w", rec.ID, rec.Name, path, err)
			}
		}
		r.mu.Lock()
		r.projectDBs[rec.ID] = db
		r.mu.Unlock()
	}
	return nil
}

// projectDatabaseIsCurrent 报告一个项目库是否已经是"本 build 的 schema + 注册表的影子行"。
//
// 任何读不动的迹象都返回 false，让调用方走 Migrate/ensureLocalProjectRow 的修复路径
// （真坏了的库会在那一步显式失败，而不是在这里被折成一句 false）。判据只读，不写。
func projectDatabaseIsCurrent(db *sql.DB, rec ProjectRecord) bool {
	var version string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		return false
	}
	if version != schemaVersion {
		return false
	}
	var name, notes, status, scope, createdAt string
	err := db.QueryRow(`SELECT name, notes, status, scope_json, created_at FROM project WHERE id=?`, rec.ID).
		Scan(&name, &notes, &status, &scope, &createdAt)
	if err != nil {
		return false
	}
	return name == rec.Name &&
		notes == rec.Notes &&
		status == rec.Status &&
		scope == "{}" &&
		createdAt == rec.CreatedAt
}

// ---------------------------------------------------------------------------
// 迁移：把单库布局就地收养（第一行留在 vh.db，其余行复制到各自的项目库）
// ---------------------------------------------------------------------------

// adoptLegacyDatabase 收养 `<data>/vh.db` 里**全部** project 行。
//
// 顺序与理由：
//  1. 先在一个**副本**上确认它是我们的库（probeAdoptableDatabase：拒绝外来库时一个字节都
//     不碰原件）；
//  2. 在原件上 Open + Migrate（v1 → v2 在这里升级，与单库时代 serve 一致），读出所有
//     project 行（按 id 升序）后关闭；
//  3. 按 id 逐行登记：
//     - 第一行：db_path 指向 vh.db 本身（就地收养，不复制）；
//     - 其余每一行：新建 `<data>/projects/<id>.db`，用 ATTACH + `INSERT … SELECT` 把它名下
//     的 run / request / finding / finding_event / meta 全搬过去（不把行读进 Go 内存）；
//  4. **vh.db 里的任何行都不删**：它是回退路径，也是旧版本的原始证据。
//
// 幂等：注册表里已有该 id 就跳过该行（部分完成的重跑不会重复搬）；全部完成后写
// legacy_adoption 标记，之后的启动不再打开 vh.db。复制失败时先删掉半成品文件、不登记该行，
// 下一次启动会重试这一行——绝不会出现"注册表指向一个半截的项目库"。
func (r *Registry) adoptLegacyDatabase() error {
	vhPath := filepath.Join(r.dataDir, LegacyDBFileName)
	if err := probeAdoptableDatabase(vhPath); err != nil {
		return fmt.Errorf("adopt %s: %w", vhPath, err)
	}
	db, err := Open(vhPath)
	if err != nil {
		return fmt.Errorf("adopt %s: %w", vhPath, err)
	}
	if err := Migrate(db); err != nil {
		db.Close()
		return fmt.Errorf("adopt %s: migrate it in place: %w", vhPath, err)
	}
	legacyProjects, err := readLegacyProjects(db)
	closeErr := db.Close()
	if err != nil {
		return fmt.Errorf("adopt %s: %w", vhPath, err)
	}
	if closeErr != nil {
		return fmt.Errorf("adopt %s: close it after reading its project rows: %w", vhPath, closeErr)
	}
	if len(legacyProjects) == 0 {
		return fmt.Errorf("adopt %s: it has no project row, so there is no project to adopt", vhPath)
	}

	for i, rec := range legacyProjects {
		exists, err := r.ProjectExists(rec.ID)
		if err != nil {
			return err
		}
		if exists {
			continue // 这一行在之前的启动里已经登记过（幂等的判据就是"注册表里已有该 id"）。
		}
		// 第一行沿用 `vh.db` 本身；其余行各自复制到一个新文件。注册表里存相对路径，运行时
		// 才按当前数据目录解析（整个目录可以被复制/搬移）。
		dbPath := LegacyDBFileName
		if i > 0 {
			dbPath = projectDBRelPath(rec.ID)
			if err := exportLegacyProject(vhPath, filepath.Join(r.dataDir, filepath.FromSlash(dbPath)), rec); err != nil {
				return err
			}
		}
		if err := r.insertAdoptedProject(rec, dbPath); err != nil {
			if i > 0 {
				// 复制成功但登记失败：不能留下一个没有注册表行的孤儿文件（它会挡住下一次
				// 重试：重试会先删掉这个"没有登记"的文件再重建）。
				removeProjectFiles(filepath.Join(r.dataDir, filepath.FromSlash(dbPath)))
			}
			return err
		}
	}
	if err := r.markLegacyAdoptionFinished(); err != nil {
		return err
	}
	return nil
}

// readLegacyProjects 按 id 升序读出单库里的全部 project 行。
func readLegacyProjects(db *sql.DB) ([]ProjectRecord, error) {
	rows, err := db.Query(`SELECT id, name, status, created_at, notes
		FROM project ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read the project rows: %w", err)
	}
	defer rows.Close()
	out := make([]ProjectRecord, 0, 4)
	for rows.Next() {
		var (
			rec       ProjectRecord
			name      string
			status    string
			createdAt string
			notes     string
			id        int64
		)
		if err := rows.Scan(&id, &name, &status, &createdAt, &notes); err != nil {
			return nil, fmt.Errorf("scan a project row: %w", err)
		}
		rec = ProjectRecord{
			ID:        id,
			Name:      name,
			Status:    status,
			CreatedAt: createdAt,
			Notes:     notes,
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate the project rows: %w", err)
	}
	return out, nil
}

// insertAdoptedProject 把一行 legacy project 登记进注册表。db_path 由调用方决定：
// 第一行是 vh.db，其余行是复制出来的新文件。
func (r *Registry) insertAdoptedProject(rec ProjectRecord, dbPath string) error {
	_, err := r.db.Exec(`INSERT INTO project(id, name, notes, status, db_path, created_at)
		VALUES(?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Name, rec.Notes, rec.Status, dbPath, rec.CreatedAt)
	if err != nil {
		return fmt.Errorf("adopt project %d (%q) into the registry: %w", rec.ID, rec.Name, err)
	}
	return nil
}

// exportLegacyProject 把一个 legacy 项目名下的数据复制到它自己的新数据库。
//
// 用 ATTACH + `INSERT INTO … SELECT`，不是"SELECT 到 Go 里再 INSERT"：万级 request 的库
// 不该被读进内存，也不该在 Go 与 SQLite 之间来回搬两遍。复制在**目标库**的一个事务里完成
// （ATTACH 必须在事务之外），失败回滚并删掉半成品文件。
//
// 复制的是：
//   - run where project_id = <id>
//   - request where run_id in (上面那些 run)
//   - finding where run_id in (上面那些 run)
//   - finding_event where finding_id in (上面那些 finding)
//   - meta 全表（meta 是全局的：schema_version 与将来的全局键都复制一份）
//
// 显式列清单而不是 `SELECT *`：schema 升版时列顺序会漂，而一个"复制错列"的迁移不会报错。
func exportLegacyProject(legacyPath, destPath string, rec ProjectRecord) error {
	// 一个注册表里没有该 id 的目标文件可能是上一次复制中途崩掉留下的半成品；它不属于任何
	// 已登记项目，删掉重建是安全的，也能让"重跑 = 从同一个源得到同一个结果"成立。
	if err := removeProjectFiles(destPath); err != nil {
		return fmt.Errorf("adopt project %d: clear a leftover file at %s: %w", rec.ID, destPath, err)
	}
	dest, err := createProjectDatabase(destPath, rec.ID, rec.Name, rec.Notes, rec.Status, rec.CreatedAt)
	if err != nil {
		return err
	}
	// 失败路径的清理顺序是"先 detach、再 close、最后删文件"（defer LIFO）：Windows 上一个
	// 还打开着的文件删不掉，而一个默默留下的半成品文件会让下一次重试看到"目标已存在"。
	ok := false
	defer func() {
		if !ok {
			removeProjectFiles(destPath)
		}
	}()
	defer dest.Close()
	attached := false
	defer func() {
		if attached {
			_, _ = dest.Exec(`DETACH DATABASE legacy`)
		}
	}()

	if _, err := dest.Exec(`ATTACH DATABASE ? AS legacy`, legacyPath); err != nil {
		return fmt.Errorf("adopt project %d: attach the legacy database %s: %w", rec.ID, legacyPath, err)
	}
	attached = true

	tx, err := dest.Begin()
	if err != nil {
		return fmt.Errorf("adopt project %d: begin the copy transaction: %w", rec.ID, err)
	}
	defer func() { _ = tx.Rollback() }()

	copies := []struct {
		what string
		sql  string
	}{
		{"runs", `INSERT INTO run(id, project_id, seed_kind, seed_value, started_at, status)
			SELECT id, project_id, seed_kind, seed_value, started_at, status
			FROM legacy.run WHERE project_id = ?`},
		{"requests", `INSERT INTO request(id, run_id, source, method, scheme, scheme_captured,
				host_key, path, query_keys, url_raw, request_line, req_headers, req_body,
				resp_status, resp_headers, resp_body, dedup_key, hit_count, first_seen, last_seen, raw_ref)
			SELECT id, run_id, source, method, scheme, scheme_captured,
				host_key, path, query_keys, url_raw, request_line, req_headers, req_body,
				resp_status, resp_headers, resp_body, dedup_key, hit_count, first_seen, last_seen, raw_ref
			FROM legacy.request
			WHERE run_id IN (SELECT id FROM legacy.run WHERE project_id = ?)`},
		{"findings", `INSERT INTO finding(id, run_id, request_id, analyzer, title, verdict,
				confidence, severity, detail, created_at, updated_at)
			SELECT id, run_id, request_id, analyzer, title, verdict,
				confidence, severity, detail, created_at, updated_at
			FROM legacy.finding
			WHERE run_id IN (SELECT id FROM legacy.run WHERE project_id = ?)`},
		{"finding events", `INSERT INTO finding_event(id, finding_id, actor, from_verdict, to_verdict, note, at)
			SELECT id, finding_id, actor, from_verdict, to_verdict, note, at
			FROM legacy.finding_event
			WHERE finding_id IN (SELECT id FROM legacy.finding
				WHERE run_id IN (SELECT id FROM legacy.run WHERE project_id = ?))`},
		{"meta rows", `INSERT OR REPLACE INTO meta(key, value)
			SELECT key, value FROM legacy.meta`},
	}
	for _, copy := range copies {
		var err error
		if copy.what == "meta rows" {
			_, err = tx.Exec(copy.sql)
		} else {
			_, err = tx.Exec(copy.sql, rec.ID)
		}
		if err != nil {
			return fmt.Errorf("adopt project %d: copy its %s from %s: %w", rec.ID, copy.what, legacyPath, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("adopt project %d: commit the copy transaction: %w", rec.ID, err)
	}
	ok = true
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

// createDefaultProject 在空注册表里建出默认项目，其数据库是 `<data>/projects/1.db`。
func (r *Registry) createDefaultProject() error {
	ts := now()
	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("begin the create-default-project transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`INSERT INTO project(name, notes, status, db_path, created_at)
		SELECT ?, '', 'active', '', ?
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
	db, err := createProjectDatabase(dbPath, id, DefaultProjectName, "", "active", ts)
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
