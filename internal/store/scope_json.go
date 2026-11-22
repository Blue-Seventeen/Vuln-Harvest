// 本文件是 `project.scope_json` 的读写口。
//
// # 为什么单独成文件
//
// 这一列在历史上被别的东西用过（`{"authorized_until":...}`），现在它是**目标范围策略**的
// 落盘位置。读写各一个函数、意义写在一处，是为了让"这列现在到底装什么"只有一个答案；
// 而 internal/scope 负责那条策略的语义，store 只负责把它原样存进去、原样取出来。
//
// # 为什么不校验
//
// 这里的 raw 是调用方已经归一化过的 JSON 文本。store 不做二次校验：一份需要在两个地方解释
// 的格式，最后一定会在某一处被解释成两个样子。
package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// LoadProjectScopeJSON 在 read.go：它是读侧（目标范围页与 pipeline 的范围判定都读它）。
//
// 本文件只补**写**：这一列以前是只读的历史列（"不参与任何判断"），2026-11-22 起它装的是
// 目标范围策略，于是第一次有了写入口。

// SaveProjectScopeJSON 写入一个项目的范围策略原文。
//
// 返回受影响行数：0 行表示那个项目不存在（SQLite 的 UPDATE 不会为"没匹配到"报错，
// 而"保存成功了"却什么都没发生是这里最不能接受的结局）。
func SaveProjectScopeJSON(db *sql.DB, projectID int64, raw string) error {
	if db == nil {
		return errors.New("store: no database")
	}
	res, err := db.Exec(`UPDATE project SET scope_json = ? WHERE id = ?`, raw, projectID)
	if err != nil {
		return fmt.Errorf("store: write scope_json of project %d: %w", projectID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: rows affected: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("%w: project %d", ErrProjectNotFound, projectID)
	}
	return nil
}
