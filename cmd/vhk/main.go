package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Blue-Seventeen/vuln-harvest/internal/config"
)

const version = "0.1.0-m1"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("vhk", version)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot resolve executable path: %v\n", err)
		os.Exit(1)
	}
	dataDir, err := config.ResolveDataDir(exe)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot resolve data dir: %v\n", err)
		os.Exit(1)
	}
	// 退回用户主目录时必须在 stderr 明确提示，stdout 的正常输出保持不变。
	if candidate := filepath.Join(filepath.Dir(exe), "data"); dataDir != candidate {
		fmt.Fprintf(os.Stderr, "warning: exe-sibling data dir unusable, fell back to %s\n", dataDir)
		if reason := config.LastFallbackReason(); reason != nil {
			fmt.Fprintf(os.Stderr, "warning: reason: %v\n", reason)
		}
	}
	fmt.Println("data dir:", dataDir)
}
