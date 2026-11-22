package store

import (
	"path/filepath"
	"testing"
)

// TestEnsureLocalProjectRowKeepsTheScope 钉住"启动不会清空目标范围"。
//
// 真实事故（2026-11-22）：scope_json 的语义从"不承载信息的历史列"改成"目标范围策略"之后，
// ensureLocalProjectRow 里那句 `scope_json='{}'` 变成了**每次启动清空用户的策略**。
// 现象是"保存一份白名单 → 重启服务 → 策略回到 {}"，而页面上看不出任何异常。
//
// 这条测试同时钉住两件事：scope_json 一个字节都不动，而名字/备注仍然跟着注册表走——
// 只钉前者的话，一个"整个函数什么都不做"的实现也能通过。
func TestEnsureLocalProjectRowKeepsTheScope(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "project.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Migrate 会建默认项目；清空之后自己造一行，id 与 CreatedAt 都由测试控制。
	if _, err := db.Exec(`DELETE FROM project`); err != nil {
		t.Fatalf("clear project rows: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO project(id, name, status, scope_json, created_at, notes)
		VALUES(1, '旧名字', 'active', '{}', '2026-11-01T00:00:00Z', '')`); err != nil {
		t.Fatalf("seed project: %v", err)
	}

	want := `{"version":1,"allow":[{"kind":"suffix","value":".acme.example"}],"deny":[],"allow_all_when_empty":true}`
	if _, err := db.Exec(`UPDATE project SET scope_json=? WHERE id=1`, want); err != nil {
		t.Fatalf("write scope: %v", err)
	}

	// 模拟一次启动：注册表里的名字变了，本地影子行要跟上。
	rec := ProjectRecord{ID: 1, Name: "新名字", Notes: "备注", Status: "active", CreatedAt: "2026-11-01T00:00:00Z"}
	if err := ensureLocalProjectRow(db, rec); err != nil {
		t.Fatalf("ensureLocalProjectRow: %v", err)
	}

	var gotScope, gotName string
	if err := db.QueryRow(`SELECT scope_json, name FROM project WHERE id=1`).Scan(&gotScope, &gotName); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if gotScope != want {
		t.Fatalf("启动同步清空了目标范围：scope_json = %q，期望 %q", gotScope, want)
	}
	if gotName != "新名字" {
		t.Fatalf("名字没有跟着注册表同步（这条测试可能只是函数没做事）：%q", gotName)
	}
}

// TestSaveProjectScopeJSONReportsMissingProject：保存到一个不存在的项目必须是错误。
//
// SQLite 的 UPDATE 不会为"没匹配到"报错，于是"保存成功"与"什么都没发生"在返回值上一样。
func TestSaveProjectScopeJSONReportsMissingProject(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "project.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM project`); err != nil {
		t.Fatalf("clear project rows: %v", err)
	}
	err = SaveProjectScopeJSON(db, 999, `{"allow":[]}`)
	if err == nil {
		t.Fatal("保存到不存在的项目却返回了成功")
	}
	if !isProjectNotFound(err) {
		t.Fatalf("错误不是 ErrProjectNotFound：%v", err)
	}
}

// isProjectNotFound 避免在这个文件里再引一次 errors 包（两个测试都要用）。
func isProjectNotFound(err error) bool {
	for err != nil {
		if err == ErrProjectNotFound {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
