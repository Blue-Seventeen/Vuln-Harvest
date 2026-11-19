// 本文件是**多库布局**的项目读写：注册表中的项目行、卡片读数、以及删除时的路径边界。
//
// 打开 / 迁移 / 项目库句柄在 registry.go；两个文件的分界是"布局怎么立起来"与"项目怎么
// 增删改查"。这里唯一的文件系统动作是删除（关句柄 → 删 db_path 及其伴生文件 → 删注册表行），
// 其余一切写入都发生在注册表事务或各自的项目库事务里。
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// 注册表读写
// ---------------------------------------------------------------------------

// listProjects 按 id 升序读全部项目。空集合返回长度 0 的切片（不是 nil）。
func (r *Registry) listProjects() ([]ProjectRecord, error) {
	rows, err := r.db.Query(`SELECT id, name, notes, status, authorized_until, db_path, created_at
		FROM project ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()
	out := make([]ProjectRecord, 0, 4)
	for rows.Next() {
		rec, err := scanProjectRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate projects: %w", err)
	}
	return out, nil
}

// lookupProject 读一个项目；不存在时返回 ErrProjectNotFound。
func (r *Registry) lookupProject(projectID int64) (ProjectRecord, error) {
	row := r.db.QueryRow(`SELECT id, name, notes, status, authorized_until, db_path, created_at
		FROM project WHERE id=?`, projectID)
	rec, err := scanProjectRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ProjectRecord{}, fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	if err != nil {
		return ProjectRecord{}, err
	}
	return rec, nil
}

// scanner 是 *sql.Row 与 *sql.Rows 共有的 Scan：同一份列清单只写一次。
type scanner interface {
	Scan(dest ...any) error
}

func scanProjectRecord(s scanner) (ProjectRecord, error) {
	var (
		rec   ProjectRecord
		until sql.NullString
	)
	if err := s.Scan(&rec.ID, &rec.Name, &rec.Notes, &rec.Status, &until, &rec.DBPath, &rec.CreatedAt); err != nil {
		return ProjectRecord{}, err
	}
	if until.Valid {
		v := until.String
		rec.AuthorizedUntil = &v
	}
	return rec, nil
}

func (r *Registry) projectCount() (int, error) {
	var n int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM project`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count the registered projects: %w", err)
	}
	return n, nil
}

// DefaultProjectID 返回默认项目的 id：名字是 DefaultProjectName 的那一个。
//
// # 这条回退是明写的债，不是隐式行为
//
// MCP 的工具**没有** project 参数：它们走的是"不指定项目"的旧路径，靠的正是这个函数把它们
// 落到默认项目上。所以它存在的唯一理由就是"现有 MCP 客户端继续可用"，而不是"默认项目是
// 一个好设计"。将来给 MCP 加上 project 参数并删掉这条回退时，这个函数应该一起消失。
//
// 取名字而不是取 MIN(id)：默认项目由建库路径显式命名；一个被外部改过的注册表里 id 最小的
// 那一行不一定是它。名字找不到时退回 MIN(id)（被改名过）——一个项目都没有时返回 0 与 nil，
// "注册表里没有项目"是一个真实状态（操作者可以删掉最后一个项目），怎么处理它是调用方的判断。
func (r *Registry) DefaultProjectID() (int64, error) {
	var id int64
	err := r.db.QueryRow(`SELECT id FROM project WHERE name=? ORDER BY id LIMIT 1`, DefaultProjectName).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("look up the default project: %w", err)
	}
	if err := r.db.QueryRow(`SELECT COALESCE(MIN(id), 0) FROM project`).Scan(&id); err != nil {
		return 0, fmt.Errorf("look up the fallback default project: %w", err)
	}
	return id, nil
}

// ResolveProjectID 把"调用方点的项目"折成一个确定存在的项目 id。
//
// projectID == 0 表示调用方没点名 → 默认项目（见 DefaultProjectID 的那段债）。
// 非 0 时必须存在，否则 ErrProjectNotFound：**不许**把一个手误的 id 静默折成默认项目。
func (r *Registry) ResolveProjectID(projectID int64) (int64, error) {
	if projectID == 0 {
		return r.DefaultProjectID()
	}
	exists, err := r.ProjectExists(projectID)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	return projectID, nil
}

// ProjectExists 报告一个项目是否存在。"不存在"与"存在但没有数据"是两件事：前者是 404，
// 后者是空态，而把它们混成一个的界面会让人以为项目丢了。
func (r *Registry) ProjectExists(projectID int64) (bool, error) {
	var one int
	err := r.db.QueryRow(`SELECT 1 FROM project WHERE id=?`, projectID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look up project %d: %w", projectID, err)
	}
	return true, nil
}

// CreateProject 建一个项目：注册表一行 + 它自己的数据库文件，返回它的卡片读数。
//
// 三条规则在注册表的写事务里成立（并发也不会建出两个同名项目）：
//   - 名称去首尾空白后必须非空（ErrProjectNameRequired）；
//   - authorized_until 只能是 YYYY-MM-DD 或 NULL；
//   - 名称唯一（ErrProjectNameTaken）。判据是 `WHERE NOT EXISTS`，受影响行数为 0 就是重名；
//     registry_schema.sql 的触发器是第二道（它挡的是绕过本函数直接 INSERT 的写入）。
//
// 项目库文件的创建在事务里无法回滚（文件系统不是 SQL）；失败时先回滚注册表行、再删掉
// 半成品文件。最坏情况是进程在两步之间崩掉：磁盘上留下一个孤儿 .db，而注册表里没有它——
// 那比"注册表记着一个不存在的库"安全（后者会让启动失败）。
func (r *Registry) CreateProject(name, authorizedUntil, notes string) (ProjectSummary, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ProjectSummary{}, ErrProjectNameRequired
	}
	until, err := validatedAuthorizedUntil(authorizedUntil)
	if err != nil {
		return ProjectSummary{}, err
	}
	notes = strings.TrimSpace(notes)
	ts := now()

	tx, err := r.db.Begin()
	if err != nil {
		return ProjectSummary{}, fmt.Errorf("begin the create-project transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`INSERT INTO project(name, notes, status, authorized_until, db_path, created_at)
		SELECT ?, ?, 'active', ?, '', ?
		WHERE NOT EXISTS (SELECT 1 FROM project WHERE name = ?)`,
		trimmed, notes, nullableString(until), ts, trimmed)
	if err != nil {
		if isProjectNameConflict(err) {
			return ProjectSummary{}, fmt.Errorf("%w: %q", ErrProjectNameTaken, trimmed)
		}
		return ProjectSummary{}, fmt.Errorf("create project %q: %w", trimmed, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ProjectSummary{}, fmt.Errorf("rows affected by creating project %q: %w", trimmed, err)
	}
	if affected == 0 {
		return ProjectSummary{}, fmt.Errorf("%w: %q", ErrProjectNameTaken, trimmed)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ProjectSummary{}, fmt.Errorf("last insert id for project %q: %w", trimmed, err)
	}
	dbPath := r.projectDBPathFor(id)
	db, err := createProjectDatabase(dbPath, id, trimmed, notes, "active", until, ts)
	if err != nil {
		return ProjectSummary{}, err
	}
	if err := db.Close(); err != nil {
		removeProjectFiles(dbPath)
		return ProjectSummary{}, fmt.Errorf("close the new database of project %q: %w", trimmed, err)
	}
	if _, err := tx.Exec(`UPDATE project SET db_path=? WHERE id=?`, projectDBRelPath(id), id); err != nil {
		removeProjectFiles(dbPath)
		return ProjectSummary{}, fmt.Errorf("record the database path of project %q: %w", trimmed, err)
	}
	if err := tx.Commit(); err != nil {
		removeProjectFiles(dbPath)
		return ProjectSummary{}, fmt.Errorf("commit the created project (nothing was written): %w", err)
	}
	return r.LoadProjectSummary(id, time.Now())
}

// UpdateProject 只改传了的字段，返回更新后的卡片读数。
//
// 注册表是权威：先写注册表（一个事务里做重名判定与更新），再让项目库的影子行跟上。
// 影子行写失败会返回错误——不静默吞掉一个"注册表说 A、项目库说 B"的分叉。
func (r *Registry) UpdateProject(projectID int64, patch ProjectPatch) (ProjectSummary, error) {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return ProjectSummary{}, err
	}
	name := rec.Name
	if patch.Name != nil {
		name = strings.TrimSpace(*patch.Name)
		if name == "" {
			return ProjectSummary{}, ErrProjectNameRequired
		}
	}
	notes := rec.Notes
	if patch.Notes != nil {
		notes = strings.TrimSpace(*patch.Notes)
	}
	until := rec.AuthorizedUntil
	if patch.AuthorizedUntilSet {
		if patch.AuthorizedUntil == nil {
			until = nil
		} else {
			v, err := validatedAuthorizedUntil(*patch.AuthorizedUntil)
			if err != nil {
				return ProjectSummary{}, err
			}
			until = v
		}
	}

	tx, err := r.db.Begin()
	if err != nil {
		return ProjectSummary{}, fmt.Errorf("begin the update-project transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if name != rec.Name {
		var one int
		err := tx.QueryRow(`SELECT 1 FROM project WHERE name=? AND id<>?`, name, projectID).Scan(&one)
		switch {
		case err == nil:
			return ProjectSummary{}, fmt.Errorf("%w: %q", ErrProjectNameTaken, name)
		case errors.Is(err, sql.ErrNoRows):
			// 没有重名，继续。
		default:
			return ProjectSummary{}, fmt.Errorf("check whether project name %q is taken: %w", name, err)
		}
	}
	res, err := tx.Exec(`UPDATE project SET name=?, notes=?, authorized_until=? WHERE id=?`,
		name, notes, nullableString(until), projectID)
	if err != nil {
		if isProjectNameConflict(err) {
			return ProjectSummary{}, fmt.Errorf("%w: %q", ErrProjectNameTaken, name)
		}
		return ProjectSummary{}, fmt.Errorf("update project %d: %w", projectID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ProjectSummary{}, fmt.Errorf("rows affected by updating project %d: %w", projectID, err)
	}
	if affected == 0 {
		return ProjectSummary{}, fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	if err := tx.Commit(); err != nil {
		return ProjectSummary{}, fmt.Errorf("commit the update of project %d: %w", projectID, err)
	}

	updated := ProjectRecord{ID: rec.ID, Name: name, Notes: notes, Status: rec.Status,
		AuthorizedUntil: until, DBPath: rec.DBPath, CreatedAt: rec.CreatedAt}
	db, release, err := r.AcquireProjectDB(projectID)
	if err != nil {
		return ProjectSummary{}, err
	}
	if err := ensureLocalProjectRow(db, updated); err != nil {
		release()
		return ProjectSummary{}, fmt.Errorf("project %d was updated in the registry, but its own database "+
			"still carries the old project row (fix %s): %w", projectID, rec.DBPath, err)
	}
	release()
	return r.LoadProjectSummary(projectID, time.Now())
}

// DeleteProject 删除一个项目：先关闭项目库句柄，再删它的数据库文件（含 -wal/-shm/-journal），
// 最后从注册表删掉那一行。
//
// confirm 必须是这个项目当前的名字（机器可验证的二次确认）。路径必须来自注册表自己的
// db_path，且必须是本布局拥有的文件；任何越界都在**删任何东西之前**拒绝（ErrProjectPathRefused），
// 所以一个被外部改过的注册表不能借这个接口删掉数据目录里的其它文件。
func (r *Registry) DeleteProject(projectID int64, confirm string) error {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(confirm) != rec.Name {
		return fmt.Errorf("%w: this project is named %q, got %q", ErrProjectConfirmMismatch, rec.Name, confirm)
	}
	path, err := r.resolveProjectDBPath(rec.DBPath)
	if err != nil {
		return fmt.Errorf("%w: project %d (%q): %v", ErrProjectPathRefused, rec.ID, rec.Name, err)
	}
	if err := r.verifyDeletablePath(rec, path); err != nil {
		return err
	}

	// DELETE 持项目锁的写端：所有经 AcquireProjectDB 的读/写请求先结束，之后才关闭句柄
	// 并删文件。按项目分开，删 A 不会等 B，更不会把 B 的句柄一起关掉。
	lock := r.projectLock(projectID)
	lock.Lock()
	defer lock.Unlock()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return errors.New("the project registry is closed")
	}
	db := r.projectDBs[projectID]
	delete(r.projectDBs, projectID)
	r.mu.Unlock()
	if db != nil {
		// WAL 的 -wal/-shm 在关闭连接前也各占句柄；先 checkpoint 一次能减少 Close 之后
		// 残留的文件。失败不是致命的（可能有外部读者），真正的判据是后面的删除重试。
		_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		if err := db.Close(); err != nil {
			return fmt.Errorf("%w: close the database of project %d before deleting it: %v",
				ErrProjectDBBusy, projectID, err)
		}
	}
	// Windows 上文件句柄的释放可能滞后于 Close；最多重试 5 次（每次 100ms），仍失败就返回
	// ErrProjectDBBusy，由 HTTP 层换成可读中文并保留原始错误链到服务端日志。
	if err := removeProjectFilesWithRetry(path); err != nil {
		return fmt.Errorf("%w: delete the database of project %d: %v", ErrProjectDBBusy, projectID, err)
	}
	res, err := r.db.Exec(`DELETE FROM project WHERE id=?`, projectID)
	if err != nil {
		return fmt.Errorf("delete project %d from the registry: %w", projectID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected by deleting project %d: %w", projectID, err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	return nil
}

// verifyDeletablePath 判定解析后的绝对路径是不是这个项目自己的文件。
//
// 三个条件，任何一条不成立都拒绝（不删）：
//  1. 路径 clean 之后仍在 `<data>/` 之内（`..` 不算"在内"；越界在 resolveProjectDBPath
//     那一步已经拒绝，这里再核一次，因为删除是唯一不可撤销的动作）；
//  2. 不是注册表自己（`<data>/projects.db` 也在数据目录内，删了它等于删掉所有项目）；
//  3. 形状是本布局写过的两种之一：`<data>/vh.db`（收养来的项目 #1），或
//     `<data>/projects/<这个项目的 id>.db`。最后这条挡的是"项目 1 的 db_path 被改成
//     项目 2 的文件"——那种情况下路径确实在数据目录内，但那个文件不属于它。
func (r *Registry) verifyDeletablePath(rec ProjectRecord, path string) error {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: project %d: resolved db_path %q is not absolute", ErrProjectPathRefused, rec.ID, path)
	}
	root := filepath.Clean(r.dataDir)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: project %d: db_path %q is outside the data directory %s",
			ErrProjectPathRefused, rec.ID, rec.DBPath, root)
	}
	if sameFilePath(path, r.registryPath) {
		return fmt.Errorf("%w: project %d: db_path points at the project registry itself (%s)",
			ErrProjectPathRefused, rec.ID, r.registryPath)
	}
	if sameFilePath(path, filepath.Join(root, LegacyDBFileName)) {
		return nil
	}
	if sameFilePath(filepath.Dir(path), filepath.Join(root, projectDBDirName)) &&
		strings.EqualFold(filepath.Base(path), fmt.Sprintf("%d.db", rec.ID)) {
		return nil
	}
	return fmt.Errorf("%w: project %d: db_path %q is not this project's database "+
		"(expected %s or %s)",
		ErrProjectPathRefused, rec.ID, rec.DBPath,
		filepath.Join(root, LegacyDBFileName),
		filepath.Join(root, projectDBDirName, fmt.Sprintf("%d.db", rec.ID)))
}

// ---------------------------------------------------------------------------
// 项目读模型：卡片读数、范围条、授权
// ---------------------------------------------------------------------------

// LoadProjectSummaries 按 id 升序读全部项目的卡片读数。
//
// 元数据（名称/备注/状态/授权/创建时间）来自注册表；三个计数与最后活动来自**各自的项目
// 库**（store.LoadX 那一组函数不认识注册表，本层负责把正确的 *sql.DB 交给它们）。
//
// now 由调用方给，理由与 ReadAuthorization 相同：这一层不看时钟，"同一份数据在同一秒里读
// 两次得到同一个答案"因此可以被单元测试钉住。
func (r *Registry) LoadProjectSummaries(now time.Time) ([]ProjectSummary, error) {
	records, err := r.listProjects()
	if err != nil {
		return nil, err
	}
	out := make([]ProjectSummary, 0, len(records))
	for _, rec := range records {
		sum, err := r.summaryOf(rec, now)
		if err != nil {
			// 一个项目库落在旧目录（数据目录被复制/搬走）时，整个项目管理页不该变成 500：
			// 其余项目照常显示，这一项带上显式错误与它的原路径。其它错误仍然向上抛——
			// "文件读不了"与"路径需要重新指向"不是同一类问题。
			if errors.Is(err, ErrProjectDBOutsideDataDir) {
				out = append(out, r.unavailableSummary(rec, err, now))
				continue
			}
			return nil, err
		}
		out = append(out, sum)
	}
	return out, nil
}

// unavailableSummary 为一个解析不到项目库的项目生成卡片：元数据是真的、错误是真的，
// **三个计数与字节数是 null，不是 0**。0 会读成"这个项目没有数据"，而真相是"没读到"。
func (r *Registry) unavailableSummary(rec ProjectRecord, cause error, now time.Time) ProjectSummary {
	display := rec.DBPath
	if !filepath.IsAbs(display) {
		display = filepath.Join(r.dataDir, filepath.FromSlash(display))
	}
	p := ProjectSummary{
		ID:               rec.ID,
		Name:             rec.Name,
		Status:           rec.Status,
		Notes:            rec.Notes,
		CreatedAt:        rec.CreatedAt,
		CreatedAtText:    LocalTimeText(rec.CreatedAt),
		DBPath:           display,
		LastActivityText: "—",
		Error:            cause.Error(),
	}
	if auth, err := authorizationFromColumn(rec.AuthorizedUntil, now); err != nil {
		p.ScopeWarning = err.Error()
	} else if auth != nil {
		until, days := auth.Until, auth.DaysLeft
		p.AuthorizedUntil, p.DaysLeft = &until, &days
	}
	return p
}

// LoadProjectSummary 读一个项目的卡片读数；不存在时返回 ErrProjectNotFound。
func (r *Registry) LoadProjectSummary(projectID int64, now time.Time) (ProjectSummary, error) {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return ProjectSummary{}, err
	}
	return r.summaryOf(rec, now)
}

// projectCounts 是一个项目库里的三个计数与两个"最近时刻"。
type projectCounts struct {
	runs, requests, findings int64
	lastRun, lastRequest     sql.NullString
}

// loadProjectCounts 在**一个项目库**上算卡片需要的三个计数与最后活动。
//
// 每个项目库只装一个项目的数据（迁移收养的多项目单库是唯一例外），但过滤条件仍然写
// project_id=：一个被外部改过的库不能让卡片把别的项目的数字算进来。
func loadProjectCounts(db *sql.DB, projectID int64) (projectCounts, error) {
	var c projectCounts
	err := db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM run WHERE project_id = ?),
		(SELECT COUNT(*) FROM request WHERE run_id IN (SELECT id FROM run WHERE project_id = ?)),
		(SELECT COUNT(*) FROM finding WHERE run_id IN (SELECT id FROM run WHERE project_id = ?)),
		(SELECT MAX(started_at) FROM run WHERE project_id = ?),
		(SELECT MAX(last_seen) FROM request WHERE run_id IN (SELECT id FROM run WHERE project_id = ?))`,
		projectID, projectID, projectID, projectID, projectID,
	).Scan(&c.runs, &c.requests, &c.findings, &c.lastRun, &c.lastRequest)
	if err != nil {
		return projectCounts{}, fmt.Errorf("count project %d: %w", projectID, err)
	}
	return c, nil
}

func (r *Registry) summaryOf(rec ProjectRecord, now time.Time) (ProjectSummary, error) {
	path, err := r.resolveProjectDBPath(rec.DBPath)
	if err != nil {
		return ProjectSummary{}, err
	}
	db, release, err := r.AcquireProjectDB(rec.ID)
	if err != nil {
		return ProjectSummary{}, err
	}
	defer release()
	counts, err := loadProjectCounts(db, rec.ID)
	if err != nil {
		return ProjectSummary{}, err
	}
	size, err := projectSizeBytes(path)
	if err != nil {
		return ProjectSummary{}, fmt.Errorf("measure the database of project %d (%s): %w", rec.ID, path, err)
	}

	p := ProjectSummary{
		ID:            rec.ID,
		Name:          rec.Name,
		Status:        rec.Status,
		Notes:         rec.Notes,
		CreatedAt:     rec.CreatedAt,
		CreatedAtText: LocalTimeText(rec.CreatedAt),
		RunCount:      counts.runs,
		RequestCount:  counts.requests,
		FindingCount:  counts.findings,
		DBPath:        path,
		SizeBytes:     size,
	}
	if auth, err := authorizationFromColumn(rec.AuthorizedUntil, now); err != nil {
		// 一条坏的 authorized_until 不该让项目管理页（应用首页）变成 500：读得到的东西照常
		// 显示，读不动的那一格说清它读不动。与 scope_json 时代同一个取舍。
		p.ScopeWarning = err.Error()
	} else if auth != nil {
		until, days := auth.Until, auth.DaysLeft
		p.AuthorizedUntil, p.DaysLeft = &until, &days
	}

	latest := ""
	if counts.lastRun.Valid {
		latest = counts.lastRun.String
	}
	if counts.lastRequest.Valid && counts.lastRequest.String > latest {
		latest = counts.lastRequest.String
	}
	if latest != "" {
		v := latest
		p.LastActivity = &v
		p.LastActivityText = LocalTimeText(v)
	} else {
		p.LastActivityText = "—"
	}
	return p, nil
}

// LoadProjects 按 id 升序读范围条需要的项目清单（含每个项目的批次数）。
func (r *Registry) LoadProjects() ([]ProjectRow, error) {
	records, err := r.listProjects()
	if err != nil {
		return nil, err
	}
	out := make([]ProjectRow, 0, len(records))
	for _, rec := range records {
		db, release, err := r.AcquireProjectDB(rec.ID)
		if err != nil {
			return nil, err
		}
		counts, err := loadProjectCounts(db, rec.ID)
		release()
		if err != nil {
			return nil, err
		}
		out = append(out, ProjectRow{
			ID: rec.ID, Name: rec.Name, Status: rec.Status,
			CreatedAt: rec.CreatedAt, CreatedAtText: LocalTimeText(rec.CreatedAt),
			Notes: rec.Notes, Batches: counts.runs,
		})
	}
	return out, nil
}

// ProjectScopeJSON 返回一个项目的授权范围在当前布局下的**等价值**：没有授权时是 '{}'，
// 有授权时是 {"authorized_until":"YYYY-MM-DD"}。
//
// 注册表没有 scope_json 列（见 registry_schema.sql 的说明），界面上的"目标范围"页要显示
// "这一格里到底存着什么"；它显示的因此是注册表里那个被解释的字段，而不是另一份可能分叉的
// JSON 副本。坏日期的原文照样返回，由 Authorization 报出读不动的 warning。
func (r *Registry) ProjectScopeJSON(projectID int64) (string, error) {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return "", err
	}
	return scopeJSONFromUntil(rec.AuthorizedUntil), nil
}

// Authorization 从注册表的 authorized_until 列折出"授权剩 N 天"。
//
// 三种结局与 ReadAuthorization 完全一致：没有值（NULL）→ (nil, nil)；格式不对 → 错误；
// 合法 → Authorization。now 由调用方给（这一层不看时钟）。
func (r *Registry) Authorization(projectID int64, now time.Time) (*Authorization, error) {
	rec, err := r.lookupProject(projectID)
	if err != nil {
		return nil, err
	}
	return authorizationFromColumn(rec.AuthorizedUntil, now)
}

// authorizationFromColumn 是 authorized_until 列的解析器：只接受 YYYY-MM-DD。
func authorizationFromColumn(until *string, now time.Time) (*Authorization, error) {
	if until == nil {
		return nil, nil
	}
	raw := strings.TrimSpace(*until)
	if raw == "" {
		return nil, fmt.Errorf("project.authorized_until is empty: expected a YYYY-MM-DD date or NULL")
	}
	day, err := time.ParseInLocation("2006-01-02", raw, now.Location())
	if err != nil {
		return nil, fmt.Errorf("project.authorized_until=%q is not a YYYY-MM-DD date: %w", raw, err)
	}
	return &Authorization{Until: day.Format("2006-01-02"), DaysLeft: daysBetween(now, day)}, nil
}

// scopeJSONFromUntil 把 authorized_until 列编成界面看的那一格。
func scopeJSONFromUntil(until *string) string {
	if until == nil || strings.TrimSpace(*until) == "" {
		return "{}"
	}
	return fmt.Sprintf(`{"%s":%q}`, scopeAuthorizedUntil, strings.TrimSpace(*until))
}

// validatedAuthorizedUntil 校验并折成列值。空串 → NULL（"没有授权信息"），
// 非空必须是真实存在的 YYYY-MM-DD。
func validatedAuthorizedUntil(raw string) (*string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if _, err := time.ParseInLocation("2006-01-02", trimmed, time.Local); err != nil {
		return nil, fmt.Errorf("%w: got %q", ErrProjectDateInvalid, raw)
	}
	return &trimmed, nil
}

func nullableString(v *string) any {
	if v == nil {
		return nil
	}
	return *v
}

// isProjectNameConflict 认出触发器/唯一约束的重名错误。生产路径上第一道
// WHERE NOT EXISTS 已经拦住了它；这条只兜并发窗口。
func isProjectNameConflict(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "project.name must be unique") ||
		strings.Contains(msg, "UNIQUE constraint failed: project.name")
}

// ---------------------------------------------------------------------------
// 项目库的创建与影子行
// ---------------------------------------------------------------------------

// createProjectDatabase 建一个全新的项目库：Open（会创建文件）+ Migrate + 写入影子 project 行。
// 它只在"这个文件不存在、要被建出来"的路径上调用（新建项目 / 建默认项目）。
func createProjectDatabase(dbPath string, id int64, name, notes, status string, until *string, createdAt string) (*sql.DB, error) {
	db, err := Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("create the database of project %d at %s: %w", id, dbPath, err)
	}
	if err := Migrate(db); err != nil {
		db.Close()
		removeProjectFiles(dbPath)
		return nil, fmt.Errorf("create the database of project %d: apply the schema: %w", id, err)
	}
	if err := replaceLocalProjectRow(db, id, name, notes, status, until, createdAt); err != nil {
		db.Close()
		removeProjectFiles(dbPath)
		return nil, fmt.Errorf("create the database of project %d: write its project row: %w", id, err)
	}
	return db, nil
}

// replaceLocalProjectRow 在**刚建出来**的项目库里写影子 project 行。
//
// Migrate 会给新库建一条默认项目（id=1）；这里的 id 可能不是 1，所以先清空再按注册表的
// id 写入。只允许在空库上调用——调用方是 createProjectDatabase。
func replaceLocalProjectRow(db *sql.DB, id int64, name, notes, status string, until *string, createdAt string) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin the project-row transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM project`); err != nil {
		return fmt.Errorf("clear the schema's default project row: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO project(id, name, status, scope_json, created_at, notes)
		VALUES(?, ?, ?, ?, ?, ?)`,
		id, name, status, scopeJSONFromUntil(until), createdAt, notes); err != nil {
		return fmt.Errorf("write project %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit the project row: %w", err)
	}
	return nil
}

// ensureLocalProjectRow 让项目库里的影子 project 行与注册表一致。
//
// 它同时是"一个注册表行存在、项目库里却没有 project 行"的修复路径（那种库会让
// run_project_must_exist_insert 拒绝每一次写入）。注册表是权威：名字/备注/状态/授权
// 以注册表为准，项目库只是照着抄一份。
func ensureLocalProjectRow(db *sql.DB, rec ProjectRecord) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin the project-row transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var one int
	err = tx.QueryRow(`SELECT 1 FROM project WHERE id=?`, rec.ID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.Exec(`INSERT INTO project(id, name, status, scope_json, created_at, notes)
			VALUES(?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.Name, rec.Status, scopeJSONFromUntil(rec.AuthorizedUntil), rec.CreatedAt, rec.Notes); err != nil {
			return fmt.Errorf("insert project %d: %w", rec.ID, err)
		}
		return tx.Commit()
	}
	if err != nil {
		return fmt.Errorf("look up project %d: %w", rec.ID, err)
	}
	if _, err := tx.Exec(`UPDATE project SET name=?, status=?, scope_json=?, created_at=?, notes=? WHERE id=?`,
		rec.Name, rec.Status, scopeJSONFromUntil(rec.AuthorizedUntil), rec.CreatedAt, rec.Notes, rec.ID); err != nil {
		return fmt.Errorf("update project %d: %w", rec.ID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit the project row: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// 文件系统
// ---------------------------------------------------------------------------

// projectDBRelPath 是新建项目库在注册表里的**相对路径**：`projects/<id>.db`。
//
// 注册表存相对路径，所以整个数据目录可以被复制/搬移到另一个盘；运行时统一由
// Registry.resolveProjectDBPath 拼上当前 dataDir。用 "/" 而不是 filepath.Join，是为了让
// 同一个注册表在 Windows 与 Unix 上都读得懂（解析时从 slash 转回本机分隔符）。
func projectDBRelPath(projectID int64) string {
	return projectDBDirName + "/" + fmt.Sprintf("%d.db", projectID)
}

// projectDBPathFor 是新建项目库文件在磁盘上的绝对路径：`<data>/projects/<id>.db`。
// 只用于**创建/打开文件**；写进注册表的是 projectDBRelPath。
func (r *Registry) projectDBPathFor(projectID int64) string {
	return filepath.Join(r.dataDir, filepath.FromSlash(projectDBRelPath(projectID)))
}

// projectSizeBytes 量出一个项目数据库在磁盘上的实际字节数：主库 + 存在的 -wal。
//
// 口径由需求写死："有 -wal 就一起算"。-shm 是共享内存索引、不是数据文件，不计入。
// 主库不存在时按 0 计（"文件不在"是真的 0 字节，不是一个猜出来的数），其它 stat 错误
// 显式上报：一个"算不出来"的 size 不许被写成 0。
func projectSizeBytes(dbPath string) (int64, error) {
	var total int64
	for _, suffix := range []string{"", "-wal"} {
		path := dbPath + suffix
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return 0, fmt.Errorf("stat %s: %w", path, err)
		}
		if info.IsDir() {
			return 0, fmt.Errorf("stat %s: is a directory", path)
		}
		total += info.Size()
	}
	return total, nil
}

// removeProjectFiles 删掉一个数据库与它的伴生文件。缺失的文件不算错误：重复删除同一次
// 清空的结果不该取决于谁先到。
func removeProjectFiles(dbPath string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		path := dbPath + suffix
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return nil
}

// removeProjectFilesWithRetry 在 Windows 上等文件句柄真正释放。
//
// SQLite 关闭连接后，-wal/-shm 的句柄由驱动/系统在稍后释放，DELETE 立刻 Remove 可能拿到
// ERROR_SHARING_VIOLATION。这里最多等 5×100ms；仍失败就返回原始错误，由 DeleteProject 包成
// ErrProjectDBBusy（内存/网络文件系统上的锁可能永远不会释放，不能无限等）。
func removeProjectFilesWithRetry(dbPath string) error {
	const attempts = 5
	const interval = 100 * time.Millisecond
	var err error
	for i := 0; i < attempts; i++ {
		if err = removeProjectFiles(dbPath); err == nil {
			return nil
		}
		if i+1 < attempts {
			time.Sleep(interval)
		}
	}
	return err
}

// sameFilePath 比较两个路径是不是同一个文件路径。
//
// Windows 上路径大小写不敏感，而 filepath.Rel 的元素比较是大小写敏感的；这里把两侧都
// Clean 之后在 Windows 上做不区分大小写的比较（不是 EvalSymlinks：删除删的是名字，
// 一个符号链接本身就该按名字处理）。
func sameFilePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if os.PathSeparator == '\\' {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, fmt.Errorf("stat %s: %w", path, err)
}

func fileMissing(path string) (bool, error) {
	exists, err := fileExists(path)
	if err != nil {
		return false, err
	}
	return !exists, nil
}
