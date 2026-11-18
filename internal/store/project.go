// 本文件是**项目维度**的存储层：建项目、列项目摘要、回答"默认项目是谁"。
//
// 为什么单独一个文件而不是塞进 read.go：read.go 是**读**侧的 loader（请求/发现/主机/批次），
// 这里有两件事它在结构上做不到——建一行 project（写），以及把"这个项目的请求数、发现数、
// 最后一次活动"这三个跨表统计一次算清（那是界面首页的卡片，不是任何一张列表的抽屉）。
//
// 这一层不解释 scope_json，除了 CreateProject 写入时把 authorized_until 编进去：解析归
// ReadAuthorization（read.go），两件事分开才能各自说清"这一格里存的是什么"与"它意味着什么"。
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 三类失败各有自己的哨兵：调用方（HTTP 层、CLI）按类别决定状态码与措辞，不靠匹配文本。
var (
	// ErrProjectNameRequired 是"名称为空"。项目靠名字认（界面上、卡片上、报告里），
	// 一个没有名字的项目在任何地方都无法被指认，所以它不是一个可选字段。
	ErrProjectNameRequired = errors.New("project name is required")

	// ErrProjectNameTaken 是"重名"。**拒绝而不是自动改名**：静默地把「甲方」改成「甲方 (2)」
	// 会让操作者以为自己建的是同一个项目，而之后所有链接与报告都指着另一个 id。
	ErrProjectNameTaken = errors.New("a project with this name already exists")

	// ErrProjectNotFound 是"点名了一个不存在的项目"。它**不许**退化成默认项目：
	// 一个手误的 id 得到另一个项目的数据，是这一层最糟糕的一种"成功"。
	ErrProjectNotFound = errors.New("project not found")

	// ErrProjectDateInvalid 是 authorized_until 不是 YYYY-MM-DD。
	ErrProjectDateInvalid = errors.New("authorized_until must be a YYYY-MM-DD date")
)

// ProjectSummary 是项目在**项目管理页**上的样子，也是 GET /api/projects 的每一项。
//
// 与 ProjectRow 的分工：ProjectRow 是范围条那个下拉需要的四五个字段（它在 UI 上的用途是
// "当前是哪个项目"），ProjectSummary 是卡片需要的全部读数（"这个项目里有什么、最后一次动
// 是什么时候"）。两者都从 project 表出发，但一个是选项、一个是卡片，混成一个结构会让下拉
// 的响应带上三个它永远不显示的统计数字。
//
// 三个计数的语义与界面上那句"这是真的 0"一致：一个刚建出来的项目 run_count=0 是真的 0
// （它还没有批次），不是"没查"。
//
// AuthorizedUntil / DaysLeft 是**指针**：nil 表示 scope_json 里没有写授权截止日，界面上那
// 一格**不显示**——"没有授权信息"与"剩余 0 天（今天到期）"是两句不同的话，后者是一句断言。
type ProjectSummary struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	Notes         string `json:"notes"`
	CreatedAt     string `json:"created_at"`
	CreatedAtText string `json:"created_at_text"`

	AuthorizedUntil *string `json:"authorized_until"`
	DaysLeft        *int    `json:"days_left"`

	RunCount     int64 `json:"run_count"`
	RequestCount int64 `json:"request_count"`
	FindingCount int64 `json:"finding_count"`

	// LastActivity 是项目里最近一次"有事发生"的时刻（最近一批的开始时间与最近一条请求的
	// last_seen 取较晚者），UTC RFC3339；从来没有活动时是 nil（不是空串：空串会被读成
	// "有一条活动记录，只是时间为空"）。
	LastActivity     *string `json:"last_activity"`
	LastActivityText string  `json:"last_activity_text"`

	// ScopeWarning 是一条**坏的** scope_json 的说明（空串 = 没有坏数据）。
	//
	// 为什么不是让整个列表失败：项目管理页是首页。一条被外部改坏的 scope_json 不该让"打开
	// 应用"变成一句 500——那两件事（数据有问题 / 应用坏了）必须分得开。这里与 /api/scope 的
	// warnings 是同一个取舍：读得到的东西照常显示，读不动的那一格说清它读不动。
	ScopeWarning string `json:"scope_warning,omitempty"`
}

// LoadProjectSummaries 按 id 升序读全部项目的卡片读数，一次查询算完三个计数与最后活动。
//
// 为什么一条 SQL 而不是"先 LoadProjects 再逐个查"：项目管理页是首页，项目多起来之后
// N+1 会让这个页面变成最慢的一页；而三个子查询各自走 (run.project_id / request.run_id /
// finding.run_id) 的索引，代价与项目数成正比、与请求数无关（COUNT 的是索引项）。
//
// now 由调用方给，理由与 ReadAuthorization 相同：这一层不看时钟，"同一份数据在同一秒里读
// 两次得到同一个答案"因此可以被单元测试钉住。
func LoadProjectSummaries(db *sql.DB, now time.Time) ([]ProjectSummary, error) {
	return loadProjectSummaries(db, now, 0)
}

// LoadProjectSummary 读**一个**项目的卡片读数；不存在时返回 ErrProjectNotFound。
func LoadProjectSummary(db *sql.DB, projectID int64, now time.Time) (ProjectSummary, error) {
	out, err := loadProjectSummaries(db, now, projectID)
	if err != nil {
		return ProjectSummary{}, err
	}
	if len(out) == 0 {
		return ProjectSummary{}, fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	return out[0], nil
}

// loadProjectSummaries 是上面两个入口的实现；onlyID 为 0 表示"全部"。
func loadProjectSummaries(db *sql.DB, now time.Time, onlyID int64) ([]ProjectSummary, error) {
	query := `SELECT p.id, p.name, p.status, p.notes, p.created_at, p.scope_json,
       (SELECT COUNT(*) FROM run WHERE project_id = p.id),
       (SELECT COUNT(*) FROM request
         WHERE run_id IN (SELECT id FROM run WHERE project_id = p.id)),
       (SELECT COUNT(*) FROM finding
         WHERE run_id IN (SELECT id FROM run WHERE project_id = p.id)),
       (SELECT MAX(started_at) FROM run WHERE project_id = p.id),
       (SELECT MAX(last_seen) FROM request
         WHERE run_id IN (SELECT id FROM run WHERE project_id = p.id))
  FROM project p`
	args := []any{}
	if onlyID != 0 {
		query += ` WHERE p.id = ?`
		args = append(args, onlyID)
	}
	query += ` ORDER BY p.id`

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query project summaries: %w", err)
	}
	defer rows.Close()

	out := make([]ProjectSummary, 0, 4)
	for rows.Next() {
		var (
			p                    ProjectSummary
			scopeJSON            string
			lastRun, lastRequest sql.NullString
		)
		if err := rows.Scan(&p.ID, &p.Name, &p.Status, &p.Notes, &p.CreatedAt, &scopeJSON,
			&p.RunCount, &p.RequestCount, &p.FindingCount, &lastRun, &lastRequest); err != nil {
			return nil, fmt.Errorf("scan project summary: %w", err)
		}
		p.CreatedAtText = LocalTimeText(p.CreatedAt)

		// 授权：没有这个键 → nil（界面不显示那一格）；有这个键但是坏数据 → 记一条 warning，
		// 这一格不显示（"不知道"），而不是让首页打不开。
		auth, err := ReadAuthorization(scopeJSON, now)
		if err != nil {
			p.ScopeWarning = err.Error()
		} else if auth != nil {
			until, days := auth.Until, auth.DaysLeft
			p.AuthorizedUntil, p.DaysLeft = &until, &days
		}

		// 最后活动：两个可以是 NULL 的列里取较晚的那个。时间戳是 UTC RFC3339 且等长，
		// 所以字符串比较与时间比较给出同一个答案（这里不解析日期，也就不存在时区歧义）。
		latest := ""
		if lastRun.Valid {
			latest = lastRun.String
		}
		if lastRequest.Valid && lastRequest.String > latest {
			latest = lastRequest.String
		}
		if latest != "" {
			v := latest
			p.LastActivity = &v
			p.LastActivityText = LocalTimeText(v)
		} else {
			// 从未活动：显示形态是 "—"（与状态 0 同一规矩：缺 value 不写 0，也不留空白格）。
			p.LastActivityText = "—"
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate project summaries: %w", err)
	}
	return out, nil
}

// CreateProject 建一个项目，返回它的卡片读数。
//
// 三条规则都在**写事务的第一条语句**里成立，所以并发（`vhk serve` 与 `vhk mcp` 同时开着）
// 也不会建出两个同名项目：
//   - 名称去首尾空白后必须非空（ErrProjectNameRequired）；
//   - scope_json 由 authorized_until 编出来；没给就是 '{}'（"没有授权信息"），不是
//     {"authorized_until":""}——后者会让 ReadAuthorization 报一条坏数据；
//   - 名称唯一（ErrProjectNameTaken）。判据是 `WHERE NOT EXISTS`，受影响行数为 0 就是重名；
//     schema_v2.sql 里那条 project_name_must_be_unique_insert 触发器是第二道（它挡的是绕过
//     本函数直接 INSERT 的写入）。
func CreateProject(db *sql.DB, name, authorizedUntil, notes string) (ProjectSummary, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ProjectSummary{}, ErrProjectNameRequired
	}
	scopeJSON := "{}"
	if au := strings.TrimSpace(authorizedUntil); au != "" {
		// 只接受 YYYY-MM-DD 且必须能在本地日历上存在（2026-02-30 是坏日期）。
		if _, err := time.ParseInLocation("2006-01-02", au, time.Local); err != nil {
			return ProjectSummary{}, fmt.Errorf("%w: got %q", ErrProjectDateInvalid, authorizedUntil)
		}
		scopeJSON = fmt.Sprintf(`{"%s":%q}`, scopeAuthorizedUntil, au)
	}

	ts := now()
	tx, err := db.Begin()
	if err != nil {
		return ProjectSummary{}, fmt.Errorf("begin the create-project transaction: %w", err)
	}
	// 提交成功后再 Rollback 是空操作；这里只兜失败的路径。
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(
		`INSERT INTO project(name, status, scope_json, created_at, notes)
		 SELECT ?, 'active', ?, ?, ?
		 WHERE NOT EXISTS (SELECT 1 FROM project WHERE name = ?)`,
		trimmed, scopeJSON, ts, strings.TrimSpace(notes), trimmed)
	if err != nil {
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
	if err := tx.Commit(); err != nil {
		return ProjectSummary{}, fmt.Errorf("commit the created project (nothing was written): %w", err)
	}
	return LoadProjectSummary(db, id, time.Now())
}

// ProjectExists 报告一个项目是否存在。"不存在"与"存在但没有数据"是两件事：前者是 404，
// 后者是空态，而把它们混成一个的界面会让人以为项目丢了。
func ProjectExists(db *sql.DB, projectID int64) (bool, error) {
	var one int
	err := db.QueryRow(`SELECT 1 FROM project WHERE id=?`, projectID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look up project %d: %w", projectID, err)
	}
	return true, nil
}

// DefaultProjectID 返回"默认项目"的 id：名字是 DefaultProjectName 的那一个。
//
// # 这条回退是明写的债，不是隐式行为
//
// MCP 的五个工具（ingest.request / analyze.run / query.* / report.export）**没有** project
// 参数：它们走的是"不指定项目"的旧路径，靠的正是这个函数把它们落到默认项目上。所以它存在
// 的**唯一**理由就是"现有 MCP 客户端继续可用"，而不是"默认项目是一个好设计"。将来给 MCP
// 加上 project 参数并删掉这条回退时，这个函数应该一起消失。
//
// 取名字而不是取 MIN(id)：默认项目由 ensureDefaultProject 显式写成 id=1 且名字固定，但一个
// 从外部改过的库里 id 最小的那一行不一定是它；名字是界面上认得出的那个标识。
// 名字找不到时退回 MIN(id)（库被改名过），一个项目都没有时返回 0 与 nil——"库里没有项目"
// 是一个真实状态，怎么处理它是调用方的判断（Migrate 保证它不该发生）。
func DefaultProjectID(db *sql.DB) (int64, error) {
	var id int64
	err := db.QueryRow(`SELECT id FROM project WHERE name=? ORDER BY id LIMIT 1`, DefaultProjectName).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("look up the default project: %w", err)
	}
	if err := db.QueryRow(`SELECT COALESCE(MIN(id), 0) FROM project`).Scan(&id); err != nil {
		return 0, fmt.Errorf("look up the fallback default project: %w", err)
	}
	return id, nil
}

// ResolveProjectID 把"调用方点的项目"折成一个确定存在的项目 id。
//
// projectID == 0 表示调用方没点名 → 默认项目（见 DefaultProjectID 的那段债）。
// 非 0 时必须存在，否则 ErrProjectNotFound：**不许**把一个手误的 id 静默折成默认项目。
func ResolveProjectID(db *sql.DB, projectID int64) (int64, error) {
	if projectID == 0 {
		return DefaultProjectID(db)
	}
	exists, err := ProjectExists(db, projectID)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	return projectID, nil
}
