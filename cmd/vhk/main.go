package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/config"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpapi"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

const version = "0.1.0-m1"

// defaultAddr 只绑回环：M1 没有任何认证，一个默认配置就把渗透测试控制台
// （以及它采集到的凭据）挂到所有网卡上，等于把它交给整个局域网。
const defaultAddr = "127.0.0.1:8080"

const usageText = `usage:
  vhk                     print the resolved data dir
  vhk version             print the version
  vhk serve [-addr ADDR]  serve the local HTTP UI (default ` + defaultAddr + `)
`

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println("vhk", version)
			return
		case "serve":
			os.Exit(runServe(os.Args[2:], os.Stderr))
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\n%s", os.Args[1], usageText)
			os.Exit(2)
		}
	}
	dataDir, err := resolveDataDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	fmt.Println("data dir:", dataDir)
}

// resolveDataDir 解析数据目录，并在退回用户主目录时把原因写到 stderr。
//
// 退回的提示格式是 Task 1 定下的契约（Global Constraint：退回时必须提示），
// 无参数路径与 serve 共用这一份，避免两条路径对同一件事给出不同说法。
func resolveDataDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("cannot resolve executable path: %w", err)
	}
	dataDir, err := config.ResolveDataDir(exe)
	if err != nil {
		return "", fmt.Errorf("cannot resolve data dir: %w", err)
	}
	// 退回用户主目录时必须在 stderr 明确提示，stdout 的正常输出保持不变。
	if candidate := filepath.Join(filepath.Dir(exe), "data"); dataDir != candidate {
		fmt.Fprintf(os.Stderr, "warning: exe-sibling data dir unusable, fell back to %s\n", dataDir)
		if reason := config.LastFallbackReason(); reason != nil {
			fmt.Fprintf(os.Stderr, "warning: reason: %v\n", reason)
		}
	}
	return dataDir, nil
}

// runServe 装配并启动本地服务，直到被中断。
//
// 这里只有装配：解析地址 → 解析数据目录 → 开库 → 迁移 → 建分析器注册表 → 交给 httpapi。
// 任何 HTTP 逻辑都不落在这个文件里（handler 全在 internal/httpapi），所以 cli 层
// 没有可以独立于 handler 出错的路由行为。
func runServe(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", defaultAddr, "listen address (loopback only unless overridden)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *addr == "" {
		fmt.Fprintln(stderr, "serve: -addr must not be empty")
		return 2
	}
	// 非回环地址是允许的（操作者可能故意做端口转发），但绝不能悄悄发生：
	// 先警告一行，然后照常服务。
	if !isLoopbackAddr(*addr) {
		fmt.Fprintf(stderr, "warning: %s is not a loopback address and this server has no authentication: "+
			"anyone who can reach that port can read every captured request and run analyzers\n", *addr)
	}

	dataDir, err := resolveDataDir()
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	dbPath := filepath.Join(dataDir, "vh.db")
	db, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	defer db.Close()
	// 生产路径上必须自己迁移。没有这一步，第一次 analyze 就会失败在
	// finding 的唯一索引上（ON CONFLICT clause does not match any PRIMARY KEY
	// or UNIQUE constraint）——建表语句是 Migrate 的职责，不是 Open 的。
	if err := store.Migrate(db); err != nil {
		fmt.Fprintf(stderr, "serve: migrate %s: %v\n", dbPath, err)
		return 1
	}

	reg := analyzer.NewRegistry(analyzer.NewSecretAnalyzer())
	handler := httpapi.New(db, reg)

	// 先 Listen、再打印：端口被占用属于启动失败，应当在打印之前就暴露出来，
	// 而不是先打一个连不上的 URL 再去报错。
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "serve: listen %s: %v\n", *addr, err)
		return 1
	}
	srv := &http.Server{
		Handler:           handler.Handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Fprintf(stderr, "data dir: %s\n", dataDir)
	fmt.Fprintf(stderr, "database: %s\n", dbPath)
	// 打印的地址要能直接点开：ln.Addr() 会把 "0.0.0.0:8080" 报成 "[::]:8080"（真实的 socket，
	// 但不是能用的 URL）；"-addr :8080" 是"所有网卡"的写法，实际能连的入口仍是回环地址。
	fmt.Fprintf(stderr, "listening on %s\n", listenURL(*addr))
	if _, port, err := net.SplitHostPort(*addr); err == nil && port == "0" {
		fmt.Fprintf(stderr, "actual listen address: %s (port 0 was requested)\n", ln.Addr())
	}

	// 一个前台进程就是一个会话：handler 在第一次导入时创建 session run 并缓存到进程结束。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "serve: %v\n", err)
			return 1
		}
		return 0
	case <-ctx.Done():
		fmt.Fprintln(stderr, "interrupted, shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			fmt.Fprintf(stderr, "serve: shutdown: %v\n", err)
			return 1
		}
		return 0
	}
}

// listenURL 把监听地址变成给操作者看的 URL。
//
// 空 host（"-addr :8080"，即所有网卡）补成 127.0.0.1：这是操作者在同一台机器上实际
// 能用的入口，而 "http://:8080/" 既不是合法 URL 也没法点。端口 0 原样保留，调用方
// 会另打一行 "actual listen address" 给出内核分配的端口。
func listenURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr + "/"
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/"
}

// isLoopbackAddr 判断监听地址是否只对本机开放。
//
// ":8080" 与 "0.0.0.0:8080" 都表示所有网卡；localhost、127.0.0.0/8 与 ::1 才是回环。
// 解析不出来（含空串）一律按"非回环"处理：宁可多打一行警告，也不要把一个面向局域网的
// 绑定当成安全默认。域名不做 DNS 解析——一次启动时的解析结果不能代表之后的绑定目标。
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
