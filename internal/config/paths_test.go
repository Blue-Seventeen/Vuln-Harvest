package config

import (
	"os"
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

func TestResolveDataDirFallsBackWhenCandidateIsFile(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("cannot create blocker file: %v", err)
	}
	got, err := ResolveDataDir(filepath.Join(blocker, "vhk.exe"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.HasPrefix(got, blocker) {
		t.Fatalf("want fallback outside %s, got %s", blocker, got)
	}
	reason := LastFallbackReason()
	if reason == nil {
		t.Fatalf("want non-nil fallback reason, got nil")
	}
	if !strings.Contains(reason.Error(), filepath.Join(blocker, "data")) {
		t.Fatalf("want reason to name the unusable candidate, got %v", reason)
	}
}

func TestLastFallbackReasonClearedOnSuccess(t *testing.T) {
	// 先制造一次退回，确保后面的 nil 断言不是空断言。
	prime := t.TempDir()
	blocker := filepath.Join(prime, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("cannot create blocker file: %v", err)
	}
	if _, err := ResolveDataDir(filepath.Join(blocker, "vhk.exe")); err != nil {
		t.Fatalf("unexpected error while priming fallback: %v", err)
	}
	if LastFallbackReason() == nil {
		t.Fatalf("precondition failed: want non-nil fallback reason after priming")
	}
	dir := t.TempDir()
	if _, err := ResolveDataDir(filepath.Join(dir, "vhk.exe")); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if reason := LastFallbackReason(); reason != nil {
		t.Fatalf("want nil fallback reason after success, got %v", reason)
	}
}
