package config

import (
	"os"
	"path/filepath"
)

// ResolveDataDir 返回数据目录：优先可执行文件同级的 data/，
// 该目录不可写时退回用户主目录下的 .vuln-harvest。
// 调用方负责把返回值展示给用户（Global Constraint：退回时必须提示）。
func ResolveDataDir(exePath string) (string, error) {
	candidate := filepath.Join(filepath.Dir(exePath), "data")
	if err := os.MkdirAll(candidate, 0o755); err == nil {
		if probeWritable(candidate) == nil {
			return candidate, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	fallback := filepath.Join(home, ".vuln-harvest")
	if err := os.MkdirAll(fallback, 0o755); err != nil {
		return "", err
	}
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
