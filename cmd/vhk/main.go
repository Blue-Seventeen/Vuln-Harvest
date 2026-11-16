package main

import (
	"fmt"
	"os"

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
	fmt.Println("data dir:", dataDir)
}
