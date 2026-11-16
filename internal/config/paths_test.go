package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveDataDirPrefersExeSibling(t *testing.T) {
	dir := t.TempDir()
	got, err := ResolveDataDir(filepath.Join(dir, "vhk.exe"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(got, dir) {
		t.Fatalf("want dir under %s, got %s", dir, got)
	}
	if !strings.HasSuffix(got, "data") {
		t.Fatalf("want suffix data, got %s", got)
	}
}
