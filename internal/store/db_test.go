package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestNewDBUsesFullAutoVacuum(t *testing.T) {
	db := openTestDB(t)
	var v int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&v); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if v != 1 {
		t.Fatalf("want auto_vacuum=FULL(1), got %d", v)
	}
}

// TestMigrateIsIdempotentOnExistingDB 覆盖 resolution #5：同一路径重复 Open+Migrate
// 必须安全（后续任务每次运行都会重开同一个库），并且 v1 的每张表都真的建出来了。
func TestMigrateIsIdempotentOnExistingDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	tables := []string{"meta", "run", "request", "finding", "finding_event"}
	for round := 1; round <= 2; round++ {
		db, err := Open(path)
		if err != nil {
			t.Fatalf("open #%d: %v", round, err)
		}
		for i := 0; i < 2; i++ { // 同一次打开内再重放一次
			if err := Migrate(db); err != nil {
				db.Close()
				t.Fatalf("migrate #%d.%d: %v", round, i+1, err)
			}
		}
		var version string
		if err := db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
			db.Close()
			t.Fatalf("schema_version: %v", err)
		}
		if version != "1" {
			db.Close()
			t.Fatalf("want schema_version=1, got %q", version)
		}
		for _, name := range tables {
			var got string
			err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&got)
			if err != nil {
				db.Close()
				t.Fatalf("table %s missing: %v", name, err)
			}
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close #%d: %v", round, err)
		}
	}
}

func TestSecureDeleteIsOn(t *testing.T) {
	db := openTestDB(t)
	var v int
	if err := db.QueryRow("PRAGMA secure_delete").Scan(&v); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if v != 1 {
		t.Fatalf("want secure_delete=1, got %d", v)
	}
}
