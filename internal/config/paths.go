package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// lastFallbackReason 记录最近一次 ResolveDataDir 退回用户主目录的原因；
// 成功使用可执行文件同级 data/ 时清空，避免上一次的结果误报给调用方。
var lastFallbackReason error

// LastFallbackReason 返回最近一次 ResolveDataDir 退回用户主目录的原因，
// 未发生退回时返回 nil。预留的错误原因用于让调用方提示用户（Global Constraint：退回时必须提示）。
func LastFallbackReason() error {
	return lastFallbackReason
}

// ResolveDataDir 返回数据目录：优先可执行文件同级的 data/，
// 该目录不可写时退回用户主目录下的 .vuln-harvest。
// 调用方负责把返回值展示给用户（Global Constraint：退回时必须提示）。
func ResolveDataDir(exePath string) (string, error) {
	lastFallbackReason = nil
	candidate := filepath.Join(filepath.Dir(exePath), "data")
	candidateErr := os.MkdirAll(candidate, 0o755)
	if candidateErr == nil {
		candidateErr = probeWritable(candidate)
	}
	if candidateErr == nil {
		return candidate, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	fallback := filepath.Join(home, ".vuln-harvest")
	if err := os.MkdirAll(fallback, 0o755); err != nil {
		return "", err
	}
	// 保住原始错误：调用方据此判断是权限不足、磁盘满还是同名文件占位。
	lastFallbackReason = fmt.Errorf("exe-sibling data dir %s unusable: %w", candidate, candidateErr)
	return fallback, nil
}

func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		return err
	}
	return os.Remove(name)
}
