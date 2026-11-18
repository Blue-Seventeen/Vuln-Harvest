// 本文件是**单项目数据库**的项目维度辅助函数：默认项目的本地解析。
//
// 多库布局的权威在 registry.go（`<data>/projects.db` + 每项目一个文件）。这里只剩两件事：
//
//  1. ProjectSummary —— 项目管理页一张卡片的形状，也是 GET /api/projects 的每一项。
//     它由 registry.go 从注册表 + 各自的项目库拼出来；
//  2. LocalDefaultProjectID / ResolveLocalProjectID —— 在一个**已经打开的项目库**上回答
//     "这个库里的默认项目是谁"。它们读的是项目库里那一行影子 project（见 registry.go 的
//     文件头注释），不是注册表：调用方（pipeline.Ingest）手里只有一个 *sql.DB，而它已经是
//     某个项目的库了。
//
// 为什么两个解析器都留着：注册表层回答"哪个项目"（HTTP 的 ?project=、MCP 启动时的默认
// 项目），本地层回答"这个库里的那一行是哪个 id"（写入时给 run.project_id 用）。两者在
// 正常布局里给出同一个 id；把它们混成一个是让"打开的是哪个库"这件事重新变成隐式的。
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

// ProjectSummary 是项目在**项目管理页**上的样子，也是 GET /api/projects 的每一项。
//
// 元数据来自注册表（projects.db），三个计数与最后活动来自**各自的项目库**。两者都是真的：
// 一个刚建出来的项目 run_count=0 是真的 0（它还没有批次），不是"没查"。
//
// AuthorizedUntil / DaysLeft 是**指针**：nil 表示注册表里没有写授权截止日，界面上那一格
// **不显示**——"没有授权信息"与"剩余 0 天（今天到期）"是两句不同的话，后者是一句断言。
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

	// DBPath 是这个项目数据库的**绝对路径**：界面上要说清"这个项目的证据在哪个文件里"，
	// 而一个相对路径在另一次启动里会指向另一个文件。
	DBPath string `json:"db_path"`

	// SizeBytes 是这个项目数据库文件的实际字节数（主库 + 存在的 -wal，见 projectSizeBytes）。
	// 它是 os.Stat 量出来的，不是 page_count * page_size 算出来的。
	SizeBytes int64 `json:"size_bytes"`

	// LastActivity 是项目里最近一次"有事发生"的时刻（最近一批的开始时间与最近一条请求的
	// last_seen 取较晚者），UTC RFC3339；从来没有活动时是 nil（不是空串：空串会被读成
	// "有一条活动记录，只是时间为空"）。
	LastActivity     *string `json:"last_activity"`
	LastActivityText string  `json:"last_activity_text"`

	// ScopeWarning 是一条**坏的** authorized_until 的说明（空串 = 没有坏数据）。
	//
	// 为什么不是让整个列表失败：项目管理页是首页。一行被外部改坏的日期不该让"打开应用"
	// 变成一句 500——那两件事（数据有问题 / 应用坏了）必须分得开。读得到的东西照常显示，
	// 读不动的那一格说清它读不动。
	ScopeWarning string `json:"scope_warning,omitempty"`

	// Error 非空表示"这张卡片的项目库读不到"（目前是 db_path 落在当前数据目录之外，
	// 典型原因是整个数据目录被复制/搬走，而注册表里仍是旧目录的绝对路径）。
	//
	// 此时 DBPath 仍是原路径（绝对路径），RunCount/RequestCount/FindingCount/SizeBytes
	// 在 JSON 里是 **null**，不是 0：0 会被读成"项目里没有数据"，而真相是"没读到"。
	// 用户需要把数据目录搬回原位，或重新指向这个项目。
	Error string `json:"error,omitempty"`
}

// MarshalJSON 在 Error != "" 时把四个实测读数写成 null，而不是让 Go 的零值伪装成 0。
// 其余字段（元数据、授权、原路径、错误说明）照常输出；正常项目的形状不变。
func (p ProjectSummary) MarshalJSON() ([]byte, error) {
	if p.Error == "" {
		type plain ProjectSummary
		return json.Marshal(plain(p))
	}
	return json.Marshal(struct {
		ID               int64   `json:"id"`
		Name             string  `json:"name"`
		Status           string  `json:"status"`
		Notes            string  `json:"notes"`
		CreatedAt        string  `json:"created_at"`
		CreatedAtText    string  `json:"created_at_text"`
		AuthorizedUntil  *string `json:"authorized_until"`
		DaysLeft         *int    `json:"days_left"`
		RunCount         *int64  `json:"run_count"`
		RequestCount     *int64  `json:"request_count"`
		FindingCount     *int64  `json:"finding_count"`
		DBPath           string  `json:"db_path"`
		SizeBytes        *int64  `json:"size_bytes"`
		LastActivity     *string `json:"last_activity"`
		LastActivityText string  `json:"last_activity_text"`
		ScopeWarning     string  `json:"scope_warning,omitempty"`
		Error            string  `json:"error"`
	}{
		ID:               p.ID,
		Name:             p.Name,
		Status:           p.Status,
		Notes:            p.Notes,
		CreatedAt:        p.CreatedAt,
		CreatedAtText:    p.CreatedAtText,
		AuthorizedUntil:  p.AuthorizedUntil,
		DaysLeft:         p.DaysLeft,
		DBPath:           p.DBPath,
		LastActivity:     p.LastActivity,
		LastActivityText: p.LastActivityText,
		ScopeWarning:     p.ScopeWarning,
		Error:            p.Error,
	})
}

// LocalDefaultProjectID 返回**一个项目库内部**默认项目的 id：名字是 DefaultProjectName 的
// 那一行，名字找不到时退回 MIN(id)。
//
// # 这条回退是明写的债，不是隐式行为
//
// MCP 的工具没有 project 参数，它们走的是"不指定项目"的旧路径：`vhk mcp` 把默认项目的
// 数据库句柄交给 MCP 层，pipeline.Ingest 再用这个函数把"没点名"落到那一行影子 project 上。
// 所以它存在的唯一理由就是"现有 MCP 客户端继续可用"，而不是"默认项目是一个好设计"。
//
// 项目库通常只装一个项目的行（run.project_id 恒等于注册表里的 id），所以这个函数在正常
// 布局里既快又不会选错；一个被外部改过的多项目单库仍然走"名字优先、然后 MIN(id)"的旧规则。
// 注册表层的默认项目解析在 Registry.DefaultProjectID，两者不是同一个问题。
func LocalDefaultProjectID(db *sql.DB) (int64, error) {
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

// ResolveLocalProjectID 把"调用方点的项目"折成一个**在这个项目库里**确定存在的项目 id。
//
// projectID == 0 表示调用方没点名 → 本地默认项目（见 LocalDefaultProjectID 的那段债）。
// 非 0 时必须存在，否则 ErrProjectNotFound：**不许**把一个手误的 id 静默折成默认项目。
//
// 注意它的名字里有 Local：点名的 id 只在这个库的 project 表里查。跨库的项目解析在
// Registry.ResolveProjectID；HTTP 层必须先经注册表解析、再打开对应的项目库，不能拿
// 默认项目的库去查另一个项目。
func ResolveLocalProjectID(db *sql.DB, projectID int64) (int64, error) {
	if projectID == 0 {
		return LocalDefaultProjectID(db)
	}
	var one int
	err := db.QueryRow(`SELECT 1 FROM project WHERE id=?`, projectID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	if err != nil {
		return 0, fmt.Errorf("look up project %d: %w", projectID, err)
	}
	return projectID, nil
}

// daysBetween 返回从 now 所在的那一天到 day 所在的那一天相差几个日历日（可能为负）。
//
// 用两个"当天零点"相减再四舍五入：直接除 24 小时的话，夏令时切换那天会差一个小时，于是
// 截断成整数就少一天——"授权剩 0 天"与"还剩 1 天"是两种完全不同的判断。
func daysBetween(now, day time.Time) int {
	y, m, d := now.In(now.Location()).Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	target := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, now.Location())
	return int(math.Round(target.Sub(today).Hours() / 24))
}
