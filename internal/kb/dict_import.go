// 本文件是**导入批次**的读写（`dict_import`，schema v4）。
//
// # 它为什么不叫"字典"
//
// 用户定的模型（spec §17.5 A/J）：所有字典汇成一个仓库，靠**分类与标签**区分"这组值什么时候用"。
// 于是字典库里没有"字典条目"这个实体——`entries/dictionary/*.md` 那一层取消了。
//
// 但"这批值是从哪个文件、什么时候、以什么内容进来的"仍然必须记，否则三件事做不到：
//   - 幂等：同一个文件重导两次，来源不翻倍；
//   - 溯源：这个值是哪来的（`hint_count` 是跨文件累加的，不显示来源那个数就没法解释）；
//   - 差量：重导时算出"新增 N、删除 M"。
//
// 这三件事都不需要"标题/摘要/什么时候用"，所以这张表只有文件身份与计数。名字叫 import
// 而不是 dictionary，就是为了不再把它当成一个知识实体。
package kb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ImportRecord 是一个导入批次。Path 是它的身份（相对 KB 根的值文件路径）。
type ImportRecord struct {
	Path         string `json:"path"`
	ValuesSHA256 string `json:"values_sha256"`
	SourceSHA256 string `json:"source_sha256"`
	ValuesCount  int    `json:"values_count"`
	Note         string `json:"note"`
	ImportedAt   string `json:"imported_at"`
}

// HasHash 报告这条记录有没有"归一后内容的哈希"。
//
// 从 v3 迁过来的批次没有哈希（旧模型把哈希放在条目文件头上，库这边没存）。页面据此显示
// "来历不明，重导一次即可补齐"，而不是拿空哈希去和文件比、永远得到"不一致"。
func (r ImportRecord) HasHash() bool { return strings.TrimSpace(r.ValuesSHA256) != "" }

// ErrImportMissing 表示这个路径没有导入记录。
var ErrImportMissing = errors.New("kb: no such import")

// UpsertImport 写一条导入批次（在调用方的事务里）。
func upsertImport(ctx context.Context, tx *sql.Tx, rec ImportRecord) error {
	if strings.TrimSpace(rec.Path) == "" {
		return errors.New("kb: import path is empty")
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO dict_import (path, values_sha256, source_sha256, values_count, note, imported_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			values_sha256 = excluded.values_sha256,
			source_sha256 = excluded.source_sha256,
			values_count  = excluded.values_count,
			note          = excluded.note,
			imported_at   = excluded.imported_at`,
		rec.Path, rec.ValuesSHA256, rec.SourceSHA256, rec.ValuesCount, rec.Note, rec.ImportedAt); err != nil {
		return fmt.Errorf("kb: record import of %s: %w", rec.Path, err)
	}
	return nil
}

// Imports 列出所有导入批次，按导入时间倒序（最近的先看到）。
//
// 用 imported_at 倒序而不是 path：用户来看这一页通常是"我刚导的那份进去了吗"。
func (d *DictDB) Imports(ctx context.Context) ([]ImportRecord, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT path, values_sha256, source_sha256, values_count, note, imported_at
		FROM dict_import ORDER BY imported_at DESC, path ASC`)
	if err != nil {
		return nil, fmt.Errorf("kb: list imports: %w", err)
	}
	defer rows.Close()
	var out []ImportRecord
	for rows.Next() {
		var r ImportRecord
		if err := rows.Scan(&r.Path, &r.ValuesSHA256, &r.SourceSHA256,
			&r.ValuesCount, &r.Note, &r.ImportedAt); err != nil {
			return nil, fmt.Errorf("kb: scan import: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: list imports: %w", err)
	}
	return out, nil
}

// Import 读一条导入批次。没有这条记录时返回 ErrImportMissing（不是空记录）。
func (d *DictDB) Import(ctx context.Context, path string) (ImportRecord, error) {
	var r ImportRecord
	err := d.db.QueryRowContext(ctx, `
		SELECT path, values_sha256, source_sha256, values_count, note, imported_at
		FROM dict_import WHERE path = ?`, path).
		Scan(&r.Path, &r.ValuesSHA256, &r.SourceSHA256, &r.ValuesCount, &r.Note, &r.ImportedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrImportMissing
	}
	if err != nil {
		return r, fmt.Errorf("kb: read import %s: %w", path, err)
	}
	return r, nil
}

// DeleteImportSources 删掉一个导入批次的**全部来源行**。值留在池里（它可能被别的批次收录，
// 也可能作为独立知识留着）。返回删了几条来源。
//
// 这也是 hint_count 的第二个写入点：删完来源必须重算，否则物化列与来源不一致。
func (d *DictDB) DeleteImportSources(ctx context.Context, importPath string) (int, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("kb: begin delete sources of %s: %w", importPath, err)
	}
	defer func() { _ = tx.Rollback() }()

	// 先记下受影响的 value id：删掉来源之后这些值的 hint_count 都变了。
	rows, err := tx.QueryContext(ctx, `SELECT value_id FROM dict_value_source WHERE import_path = ?`, importPath)
	if err != nil {
		return 0, fmt.Errorf("kb: read sources of %s: %w", importPath, err)
	}
	var touched []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("kb: scan source of %s: %w", importPath, err)
		}
		touched = append(touched, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("kb: read sources of %s: %w", importPath, err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM dict_value_source WHERE import_path = ?`, importPath); err != nil {
		return 0, fmt.Errorf("kb: delete sources of %s: %w", importPath, err)
	}
	if err := refreshHintCounts(ctx, tx, touched); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("kb: commit delete sources of %s: %w", importPath, err)
	}
	return len(touched), nil
}

// ForgetImport 删掉一个导入批次的记录，连带它的来源行。
//
// 两件事必须在**同一个事务**里：留下一条"有记录但没有来源"的批次，页面会显示它收录了 0 条
// 值；反过来留下"有来源但没有记录"的批次，溯源就断了。两者都是看起来正常、实际错的数据。
//
// 值本身不删——它们是知识，可能还被别的批次收录。要清孤儿值有单独的一步（PurgeOrphanValues），
// 且必须由用户显式发起。
func (d *DictDB) ForgetImport(ctx context.Context, importPath string) (int, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("kb: begin forget import %s: %w", importPath, err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT value_id FROM dict_value_source WHERE import_path = ?`, importPath)
	if err != nil {
		return 0, fmt.Errorf("kb: read sources of %s: %w", importPath, err)
	}
	var touched []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("kb: scan source of %s: %w", importPath, err)
		}
		touched = append(touched, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("kb: read sources of %s: %w", importPath, err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM dict_value_source WHERE import_path = ?`, importPath); err != nil {
		return 0, fmt.Errorf("kb: delete sources of %s: %w", importPath, err)
	}
	if err := refreshHintCounts(ctx, tx, touched); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM dict_import WHERE path = ?`, importPath)
	if err != nil {
		return 0, fmt.Errorf("kb: delete import %s: %w", importPath, err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return 0, ErrImportMissing
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("kb: commit forget import %s: %w", importPath, err)
	}
	return len(touched), nil
}

// ImportPaths 返回所有有来源行的导入路径（排序后）。
//
// 用来和"库里记着的批次"对账：有来源但没有批次记录 = 溯源断了（v3 迁移会补上，但手工改库
// 或中断的写入可能留下这种状态），页面要把它显式列出来。
func (d *DictDB) ImportPaths(ctx context.Context) ([]string, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT DISTINCT import_path FROM dict_value_source`)
	if err != nil {
		return nil, fmt.Errorf("kb: list import paths with sources: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("kb: scan import path: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: list import paths with sources: %w", err)
	}
	sort.Strings(out)
	return out, nil
}
