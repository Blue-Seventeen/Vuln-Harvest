package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/config"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpapi"
	"github.com/Blue-Seventeen/vuln-harvest/internal/mcp"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// version 是程序版本。定义在 internal/mcp 里、这里只做别名，是为了让 serverInfo 报告的版本与
// `vhk version` 打印的版本永远是同一个字符串：两份字面量迟早会漂，而漂了没有编译错误。
const version = mcp.Version

// defaultAddr 只绑回环：M1 没有任何认证，一个默认配置就把渗透测试控制台
// （以及它采集到的凭据）挂到所有网卡上，等于把它交给整个局域网。
const defaultAddr = "127.0.0.1:8080"

const usageText = `usage:
  vhk                     print the resolved data dir
  vhk version             print the version
  vhk serve [-addr ADDR]  serve the local HTTP UI (default ` + defaultAddr + `).
                          The data directory holds projects.db (the project registry) and
                          one SQLite file per project under projects/; a pre-existing
                          single-database vh.db is adopted in place as project #1 on the
                          first run (it is not copied, moved or deleted).
  vhk mcp                 serve the five MCP tools on stdin/stdout for an AI client:
                          ingest.request and analyze.run write, query.assets,
                          query.findings and report.export read.
                          No network port is opened, and stdout carries protocol
                          frames only (diagnostics go to stderr). The database must
                          already exist: run 'vhk serve' once first. It may run at
                          the same time as 'vhk serve'. When the data directory holds a
                          project registry, the tools operate on the **default project's**
                          database (the MCP tools have no project argument; an unqualified
                          call means the default project - see store.Registry.DefaultProjectID).
                          Otherwise a single-database vh.db is used directly, which is the
                          legacy layout served unchanged.
  vhk purge --run N [--project ID] [--yes]
  vhk purge --all    [--project ID] [--yes]
                          delete one run or the whole harvest from ONE project database.
                          Without a project registry this is <data>/vh.db (the legacy
                          single-database layout). With a registry it is the database of
                          -project, or of the default project when -project is omitted.
                          The registry, other projects' files and the per-project layout
                          are not touched: this command has always been a single-database
                          tool. --run and --all are mutually exclusive and exactly one is
                          required. Without --yes it only prints the plan (rows per table,
                          file sizes, resolved paths) and exits non-zero; it deletes nothing.
                          A --run id that does not exist is an error: purge says so, deletes
                          nothing and exits non-zero (a typo must not look like a successful
                          purge to a script). A database this build does not recognise is
                          refused without being written: with no -wal/-shm/-journal beside it the probe
                          reads it in place, read-only (mode=ro&immutable=1: no locks, no WAL
                          recovery, no writes); otherwise it probes a temporary copy.
                          Nothing is written in either case.
                          Stop 'vhk serve' first: it is another process with no coordination,
                          and a server holding the database open can make the WAL checkpoint
                          fail, which means the destruction cannot be confirmed.

environment:
  VHK_DATA_DIR            use this directory instead of the exe-sibling data/.
                          It is checked first; if it cannot be created or written to,
                          the command fails instead of falling back elsewhere (you named
                          a directory, so a different one would be the wrong answer).
                          Needed for 'go run', whose binary lives in a temp build
                          directory that Go deletes on exit.
`

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println("vhk", version)
			return
		case "serve":
			os.Exit(runServe(os.Args[2:], os.Stderr))
		case "mcp":
			os.Exit(runMCP(os.Stdin, os.Stdout, os.Stderr))
		case "purge":
			os.Exit(runPurge(os.Args[2:], os.Stdout, os.Stderr))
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

// DataDirEnv 是可以取代"可执行文件同级 data/"的目录来源。
//
// 它存在的原因是 `go run`：go run 把二进制放在临时构建目录里，于是 os.Executable()
// 指向 %TEMP%\go-buildNNN\…，数据跟着落进临时目录，而 go run 退出时会把这个目录删掉——
// 源码运行因此只能看界面，不能真的用（实测两次运行的路径都不同，且跑完就没了）。
// 设了这个变量，源码运行就能指向一个固定的库。
const DataDirEnv = "VHK_DATA_DIR"

// resolveDataDir 解析数据目录，并在退回用户主目录时把原因写到 stderr。
//
// 优先级：DataDirEnv 指定的目录 > 可执行文件同级 data/ > 用户主目录 .vuln-harvest。
// 退回的提示格式是 Task 1 定下的契约（Global Constraint：退回时必须提示），
// 无参数路径与 serve 共用这一份，避免两条路径对同一件事给出不同说法。
//
// 注意两条路径对失败的处理不同，这是有意的：
//   - exe 同级不可写 → 退回主目录并**提示**（用户没有点名任何目录，总得给一个能用的）；
//   - DataDirEnv 不可用 → **直接报错，不退回**（用户点名了目录，换成别的等于骗他）。
func resolveDataDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv(DataDirEnv)); override != "" {
		abs, err := filepath.Abs(override)
		if err != nil {
			return "", fmt.Errorf("%s=%q cannot be resolved to a path: %w", DataDirEnv, override, err)
		}
		if err := config.PrepareDir(abs); err != nil {
			return "", fmt.Errorf("%s=%q is not usable: %w", DataDirEnv, override, err)
		}
		// 说清楚这个目录不是默认位置，免得以后有人对着两个库困惑。
		fmt.Fprintf(os.Stderr, "data dir from %s: %s\n", DataDirEnv, abs)
		return abs, nil
	}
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
	devStatic := fs.String("dev-static", "", "DEVELOPMENT ONLY: serve pages and shared assets from this directory on every request, so editing "+
		"CSS/JS/HTML needs only a browser refresh instead of a rebuild. Refused together with a non-loopback -addr.")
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
	// 开发模式 + 非回环地址 = 把"正在改的文件"暴露给网络，而且此时界面与二进制里嵌的
	// 内容不再必然一致。本地开发不需要这个组合，所以直接拒绝，而不是警告。
	if *devStatic != "" && !isLoopbackAddr(*addr) {
		fmt.Fprintln(stderr, "serve: -dev-static requires a loopback -addr (it is a development aid, not a deployment mode)")
		return 2
	}
	if !isLoopbackAddr(*addr) {
		fmt.Fprintf(stderr, "warning: %s is not a loopback address and this server has no authentication: "+
			"anyone who can reach that port can read every captured request and run analyzers\n", *addr)
	}

	dataDir, err := resolveDataDir()
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	// 注册表是这一版唯一的总入口：它负责建库/收养单库布局、把每个项目库迁移到本 build 的
	// schema、并给 HTTP 层提供"项目 → 哪个 *sql.DB"的解析（见 store.OpenRegistry）。
	registry, err := store.OpenRegistry(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	defer registry.Close()
	// 布局警告必须出现在日志里（尤其"数据目录被搬走、db_path 仍指向旧位置"）：否则用户只会
	// 看到项目页读不到，却不知道原因与补救方式。
	for _, warning := range registry.Warnings() {
		fmt.Fprintf(stderr, "warning: %s\n", warning)
	}

	reg := analyzer.NewRegistry(analyzer.NewSecretAnalyzer())
	handler := httpapi.New(registry, reg)
	handler.SetRuntime(dataDir, version)
	// 开发模式：页面与共用资源每次从磁盘读。校验在这里而不是 httpapi 里，因为这里能
	// 在"启动失败"的位置给出一行可读的话，而不是让页面拿一百次 404。
	if *devStatic != "" {
		abs, err := filepath.Abs(*devStatic)
		if err != nil {
			fmt.Fprintf(stderr, "serve: -dev-static %s: %v\n", *devStatic, err)
			return 1
		}
		info, err := os.Stat(abs)
		if err != nil {
			fmt.Fprintf(stderr, "serve: -dev-static %s: %v\n", abs, err)
			return 1
		}
		if !info.IsDir() {
			fmt.Fprintf(stderr, "serve: -dev-static %s: not a directory\n", abs)
			return 1
		}
		handler.SetDevStatic(abs)
		// 缺文件只警告不退出：缺 app.js 的目录仍然能服务页面，但操作者必须当场知道——
		// 否则症状是"页面能开、按钮全没反应"，而那看起来像前端坏了。
		if missing := handler.DevStaticMissing(); len(missing) > 0 {
			fmt.Fprintf(stderr, "warning: -dev-static %s is missing: %s\n", abs, strings.Join(missing, ", "))
		}
	}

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
	if dir := handler.StaticDevDir(); dir != "" {
		fmt.Fprintf(stderr, "static: DEV MODE, reading from %s on every request (do not deploy this)\n", dir)
	}
	fmt.Fprintf(stderr, "data dir: %s\n", dataDir)
	fmt.Fprintf(stderr, "registry: %s\n", registry.RegistryPath())
	// 默认项目的库路径是操作者最常问的那一个（"我的数据在哪"）：打印它，而不是只打印注册表。
	// 注册表里一个项目都没有（操作者删掉了最后一个）不是错误，只是没有可打印的项目库。
	if id, err := registry.DefaultProjectID(); err == nil && id != 0 {
		if dbPath, err := registry.ProjectDBPath(id); err == nil {
			fmt.Fprintf(stderr, "default project database: %s\n", dbPath)
		}
	}
	// 打印的地址要能直接点开：ln.Addr() 会把 "0.0.0.0:8080" 报成 "[::]:8080"（真实的 socket，
	// 但不是能用的 URL）；"-addr :8080" 是"所有网卡"的写法，实际能连的入口仍是回环地址。
	fmt.Fprintf(stderr, "listening on %s\n", listenURL(*addr))
	if _, port, err := net.SplitHostPort(*addr); err == nil && port == "0" {
		fmt.Fprintf(stderr, "actual listen address: %s (port 0 was requested)\n", ln.Addr())
	}

	// 导入写进"库里最近一批"（没有就建一条），这条规则在 pipeline.DefaultRun 里，与
	// `vhk mcp` 和读侧默认范围是同一条。所以重启不会让界面上多出一批：本进程不缓存批次 id。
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

// runMCP 实现 `vhk mcp`：把 stdin/stdout 交给 internal/mcp，诊断一律走 stderr。
//
// 这个函数只做五件事：解析数据目录 → 拒绝不存在的/空的/不是我们的库 → 开库 → 探测 schema
// → 接线（库 + 与 serve 同一个分析器注册表）。协议、分帧、五个工具全在 internal/mcp 里，
// 所以 CLI 层没有可以独立于协议出错的分支；这里也**没有**任何一行写到 stdout 的东西——
// stdout 是客户端的协议流。
//
// 三道启动闸门，都发生在客户端连上之前，而且**都不会改动一个我们要拒绝的库**：
//   - 文件不存在：直接拒绝（store.OpenExisting 用 SQLite 的 mode=rw，驱动**不能**创建它，
//     所以这不是"先 stat 再 Open"的竞争判断，而是驱动自己的保证）；
//   - 文件是 0 字节：在**打开之前**就按尺寸拒绝。打开一个 0 字节文件会让驱动把它写成
//     4096 字节的"空库"——拒绝一个库的同时又改了它，是最不该做的事；
//   - 文件在、表不在（别人的 sqlite 库、手工放进去的空库）：store.ProbeSchemaWithoutWriting
//     用**两条路**之一核对 meta.schema_version 与列集合。这个库旁边没有 -wal/-shm/-journal
//     时，它用 `mode=ro&immutable=1` 原地只读地读一遍（SQLite 不加锁、不做日志/WAL 恢复、
//     不写文件），读完之后再比一次主库与伴生文件的尺寸、mtime、身份与头部字节，任何一项变了
//     就把那次判决作废、改在副本上重做；有伴生文件（或 stat 读不出来）时，直接把库连同
//     -wal/-shm/-journal 复制到临时目录，在副本上探测。
//     为什么不能"直接在原件上打开来探"：**无 PRAGMA 不等于只读**——打开一个带未 checkpoint
//     -wal 的 WAL 库、关闭时 SQLite 会把它折回主库并删掉 -wal/-shm（实测三种形状，见
//     store.RequireSchemaAt）。复制失败（磁盘满、无权限）时直接报错，不回退到探原件。
//
// 代价：没有伴生文件的常见情形只花一次只读探测（实测 48 MiB 的库 2.5 ms），有伴生文件时才
// 复制（实测 464 ms）。immutable 不能单独承重是有测量的：它读不到未 checkpoint 的 -wal，
// 实测能把"拒绝"读成"接受"（主库 v1、WAL 里写着 version=0），也能把一次崩溃后仍然健康的库
// 读成"不是我们的"（主库还没 meta、schema 全在 WAL 里）——表格在
// store.ProbeSchemaWithoutWriting 的注释里。所以"没有伴生文件才走它"这条条件与复制，都是为
// "不改动别人的库"付的钱，不是疏忽。
//
// 少了后两道，`vhk mcp` 会起在一个"有表没数据"或"连表都没有"的服务上，对任何查询都答
// "没有"或"No such table"。空库是最坏的一种错误信息：它看不出自己被骗了。
func runMCP(stdin io.Reader, stdout, stderr io.Writer) int {
	dataDir, err := dataDirFn()
	if err != nil {
		fmt.Fprintf(stderr, "mcp: %v\n", err)
		return 1
	}
	dbPath, registry, err := resolveMCPDatabase(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcp: %v\n", err)
		return 1
	}
	if registry != nil {
		defer registry.Close()
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(stderr,
				"mcp: no database at %s (this command does not create one; run 'vhk serve' first and import something)\n",
				dbPath)
			return 1
		}
		fmt.Fprintf(stderr, "mcp: %v\n", err)
		return 1
	}
	if info.Size() == 0 {
		fmt.Fprintf(stderr,
			"mcp: the database at %s is empty (0 bytes): run 'vhk serve' once to create its schema, then import something\n",
			dbPath)
		return 1
	}
	// schema 探测必须在**打开之前**：OpenExisting 的 DSN 会下发 _journal_mode=WAL（文件头
	// 持久变更），而即便是无 PRAGMA 的 mode=rw 连接，打开一个带未 checkpoint -wal 的库也会在
	// 关闭时把它折回主库并删掉 -wal/-shm——那是**写**。一个我们要拒绝的库不该被这个阶段以
	// 数据库方式打开：ProbeSchemaWithoutWriting 在没有伴生文件时用 mode=ro&immutable=1 原地
	// 只读地读（不加锁、不做 WAL 恢复、不写文件），有伴生文件时只在副本上探测。探测通过之后
	// 才真正打开来服务。
	if err := store.ProbeSchemaWithoutWriting(dbPath); err != nil {
		fmt.Fprintf(stderr, "mcp: %s: %v\n", dbPath, err)
		return 1
	}
	db, err := store.OpenExisting(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp: %v\n", err)
		return 1
	}
	defer db.Close()

	// 这三行是诊断，全部走 stderr。它们的存在本身就是本命令的说明：stdout 上只有帧。
	fmt.Fprintf(stderr, "data dir: %s\n", dataDir)
	fmt.Fprintf(stderr, "database: %s\n", dbPath)
	fmt.Fprintln(stderr, "mcp: stdio only, no port is opened; protocol frames go to stdout, this log goes to stderr")

	// 注册表与 serve 装的是同一份（同一个构造函数、同一个内置分析器清单）：analyze.run 能跑的
	// 分析器与页面上能点的是同一批。装两套清单，就会有"AI 能跑、界面不能跑"的那一天。
	reg := analyzer.NewRegistry(analyzer.NewSecretAnalyzer())
	if err := mcp.Serve(stdin, stdout, mcp.Deps{DB: db, Reg: reg}); err != nil {
		fmt.Fprintf(stderr, "mcp: %v\n", err)
		return 1
	}
	return 0
}

// resolveMCPDatabase 回答 `vhk mcp` 要服务哪一个数据库文件。
//
// 两种布局，**都不创建任何东西**：
//   - `<data>/projects.db` 存在：打开注册表（只读式：OpenRegistryExisting 不建、不收养），
//     解析默认项目，返回它的 db_path。注册表句柄随返回值交给调用方关闭。
//   - 否则：`<data>/vh.db`（单库布局）。这条路径与这一版之前逐字相同——一个只跑过旧版本的
//     数据目录不该因为升级了一个二进制而突然要"先跑 serve"。
//
// 注册表存在但一个项目都没有（操作者删掉了最后一个）是**错误**而不是"服务一个空库"：
// 一个对任何查询都答"没有"的服务看不出自己被骗了。补救是 `vhk serve` 里建一个项目。
func resolveMCPDatabase(dataDir string) (dbPath string, registry *store.Registry, err error) {
	regPath := filepath.Join(dataDir, store.RegistryFileName)
	if _, statErr := os.Stat(regPath); statErr == nil {
		reg, err := store.OpenRegistryExisting(dataDir)
		if err != nil {
			return "", nil, err
		}
		id, err := reg.DefaultProjectID()
		if err != nil {
			reg.Close()
			return "", nil, err
		}
		if id == 0 {
			reg.Close()
			return "", nil, fmt.Errorf("the project registry at %s holds no projects "+
				"(this command does not create one; run 'vhk serve' and create a project there first)", regPath)
		}
		path, err := reg.ProjectDBPath(id)
		if err != nil {
			reg.Close()
			return "", nil, err
		}
		return path, reg, nil
	} else if !os.IsNotExist(statErr) {
		return "", nil, fmt.Errorf("stat %s: %w", regPath, statErr)
	}
	return filepath.Join(dataDir, store.LegacyDBFileName), nil, nil
}

// dataDirFn 是 purge 与 mcp 解析数据目录的入口，生产环境就是 resolveDataDir。
//
// 留一个变量是为了让测试能把一次**真实的破坏性命令**限定在临时目录里：purge 走的是
// 与 serve 完全相同的目录解析（exe 同级 data/，不可用时退到用户目录），
// 测试如果照原样调用就会清空开发机上的用户数据。`vhk mcp` 用同一条钩子，
// 于是它的用例也不必碰开发机的数据目录——代价是这些用例不能并行跑（共用同一个变量）。
var dataDirFn = resolveDataDir

// purgeStopServerNote 是"先停服务"的提示，计划与结果两条路径都会打印。
//
// 清空是另一个进程，跟 `vhk serve` 之间没有任何协调（M1 刻意不做）。这里不再声称"服务端的
// 下一次导入会撞外键"：导入写进哪一批是每次现查的（pipeline.DefaultRun），被 purge 掉的批次
// 不会留在内存里，所以那次导入会正常开一批新的。真实的风险在压缩那一步——服务持着库，
// wal_checkpoint(TRUNCATE) 会 busy，删除已提交而销毁没能完成（退出码非零、输出里写着）。
const purgeStopServerNote = "note: stop 'vhk serve' before purging. The two processes do not coordinate: a " +
	"running server holds the database open, so the WAL checkpoint can fail and the destruction cannot be " +
	"confirmed (the rows are gone, the bytes may not be overwritten)."

// purgeBoundaryOutside 是每条清空路径都要说的那一半：本产品对数据目录之外的东西没有能力。
const purgeBoundaryOutside = "What happens to copies outside that directory - volume shadow copies, " +
	"the USN journal, antivirus quarantine, the pagefile, SSD wear levelling - is outside this " +
	"program's control and is not claimed here."

// purgeBoundaryDeleted 说明这次清空**做到**了什么、**没有**承诺什么（真的删了的路径）。
//
// 设计与全局约束都要求把边界写在输出里：本产品只负责自己库里的行与自己目录下的文件，
// 对操作系统层面的副本（卷影、USN 日志、杀软隔离区、页面文件、SSD 磨损均衡）没有任何能力，
// 因此不作任何承诺。措辞上刻意避开"彻底/不可恢复/无残留"——那些是做不到的承诺，
// 写出来就是把风险转嫁给相信它的人。
const purgeBoundaryDeleted = "boundary: this command deleted the rows reported above from the database " +
	"file, and reports files under the data dir. " + purgeBoundaryOutside

// purgeBoundaryNothingDeleted 是**没有删除任何东西**的三条路径（计划、回滚、范围不存在）共用的边界。
//
// 它与上面那条必须分开。以前两条路径共用一句"this command deleted rows from the database above"，
// 于是计划路径的输出是自相矛盾的两行：
//
//	no rows were deleted: this is the plan, and an irreversible command needs --yes.
//	boundary: this command deleted rows from the database above …
//
// 那段输出是操作者事后唯一的凭据（这个代码库自己这么说），而它在同一个屏幕里既说"没删"又说
// "删了"。措辞必须跟着实际发生的事走：没删的那几条路径说的是"这一行数字描述的是**这个范围**
// 现在有什么"，而不是"我删了什么"。
//
// 用 "this scope" 而不是 "the database"：--run 计划里那几行数的是那个 run 的行数，不是整库
// 的行数（整库计数只用于核对），说成"the database holds"就把范围说过头了。
const purgeBoundaryNothingDeleted = "boundary: this command deleted no rows and no files: the numbers " +
	"above describe what this scope holds right now. " + purgeBoundaryOutside

// scopeLabel 是这次清空的范围怎么说给操作者听。
//
// 范围本身（store.Scope）与"数什么、删什么"都在 internal/store：这里只负责把它翻译成一行字。
// 以前这个类型带着 count/purge 两个方法住在本文件里，于是范围的定义有两个入口；现在它只是
// 一个参数。
func scopeLabel(sc store.Scope) string {
	if sc.IsAll() {
		return "whole project database (run + request + finding + finding_event)"
	}
	return fmt.Sprintf("run %d only (its requests, findings, finding_events, and the run row)", sc.RunID())
}

// purgeFn 执行一次清空，生产环境就是 store.PurgeScope。
//
// 留成变量是为了让 CLI 测试能制造"删除已提交、随后测量失败"的情形：行已经没了、不可撤销，
// 而报告一旦被错误吞掉，操作者就失去了唯一的凭据——这条路径必须由测试驱动，而不是靠读代码。
// store 内部的尺寸测量在这条包边界之外注入不进来，所以钩子放在这里。
// 测试不能并行跑（会共享这个变量）。
var purgeFn = store.PurgeScope

// runPurge 实现 `vhk purge`：解析范围 → 解析数据目录 → 探测这个库是不是我们的 → 开库 →
// 报计划 →（-yes 时）删除 → 关库 → 另开连接核对 → 打印。
//
// 这个文件里没有一条 SQL，**也没有一条验收判据**：删除与压缩归 internal/store/purge.go，
// 独立核对与"这次清空对不对"归 internal/store/verify.go（容差、"删后这个范围必须为空"、
// "范围外的行数不许变"、"schema_version 必须活下来"都在那里）。CLI 只做：解析路径、调用、
// 打印、设退出码。破坏性命令的入口是 CLI 子命令而不是 HTTP 路由：一个能把取证库清空的动作
// 不该是一个页面能发出来的 URL。
func runPurge(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("purge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	var (
		runID     = fs.Int64("run", 0, "delete one run and everything under it (mutually exclusive with -all)")
		all       = fs.Bool("all", false, "delete every run/request/finding; meta (schema_version) is kept")
		projectID = fs.Int64("project", 0, "with a project registry: purge this project's database instead of the default project's")
		yes       = fs.Bool("yes", false, "really delete; without it purge only prints the plan and exits non-zero")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "purge: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	// 用 Visit 而不是"runID > 0"判断 -run 有没有给：-run 0 与 -run -3 需要报的是
	// "id 必须是正数"，而不是"你必须给一个范围"。
	runSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "run" {
			runSet = true
		}
	})
	switch {
	case *all && runSet:
		fmt.Fprintln(stderr, "purge: --run and --all are mutually exclusive")
		return 2
	case !*all && !runSet:
		fmt.Fprintln(stderr, "purge: one of --run N or --all is required")
		return 2
	case runSet && *runID <= 0:
		fmt.Fprintf(stderr, "purge: --run must be a positive run id, got %d\n", *runID)
		return 2
	case *projectID < 0:
		fmt.Fprintf(stderr, "purge: --project must be a positive project id, got %d\n", *projectID)
		return 2
	}

	dataDir, err := dataDirFn()
	if err != nil {
		fmt.Fprintf(stderr, "purge: %v\n", err)
		return 1
	}
	dbPath, err := purgeTargetPath(dataDir, *projectID)
	if err != nil {
		fmt.Fprintf(stderr, "purge: %v\n", err)
		return 1
	}
	// 上面已经保证 --all 与 --run 恰好给了一个：给了 --run 就是那个批次，否则是整库。
	sc := store.AllScope()
	if runSet {
		sc = store.RunScope(*runID)
	}
	return purgeDataDir(dataDir, dbPath, sc, *yes, stdout, stderr)
}

// purgeTargetPath 回答"这次 purge 动哪一个数据库文件"。
//
// 两种布局：
//   - `<data>/projects.db` 存在：purge 的目标是 `-project` 指定的项目库，缺省是默认项目的
//     db_path。**purge 不动注册表、也不动别的项目的文件**——它一直是单库工具，多库布局只是
//     把"那一个库"从 vh.db 换成了某个项目的文件（语义写在使用说明里）；
//   - 否则：`<data>/vh.db`（单库布局）。此时 `-project` 是一个无效参数：没有注册表就没有
//     "项目 id"可指，静默忽略它会让脚本以为清的是另一个项目。
func purgeTargetPath(dataDir string, projectID int64) (string, error) {
	regPath := filepath.Join(dataDir, store.RegistryFileName)
	if _, err := os.Stat(regPath); err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("stat %s: %w", regPath, err)
		}
		if projectID != 0 {
			return "", fmt.Errorf("-project needs a project registry (%s): this data directory is "+
				"a single-database layout, so there is one database to purge (%s)",
				regPath, filepath.Join(dataDir, store.LegacyDBFileName))
		}
		return filepath.Join(dataDir, store.LegacyDBFileName), nil
	}
	reg, err := store.OpenRegistryExisting(dataDir)
	if err != nil {
		return "", fmt.Errorf("read the project registry: %w", err)
	}
	defer reg.Close()
	id := projectID
	if id == 0 {
		id, err = reg.DefaultProjectID()
		if err != nil {
			return "", err
		}
	}
	if id == 0 {
		return "", fmt.Errorf("the project registry %s holds no projects: there is nothing to purge", regPath)
	}
	path, err := reg.ProjectDBPath(id)
	if err != nil {
		return "", err
	}
	return path, nil
}

// purgeDataDir 是 purge 的序列本身。退出码约定：
//
//	0  删了，而且两道核对（行数、字节数）都对得上，压缩也做成了
//	1  拒绝执行（没有 -yes）、库不存在、库不是我们的、范围不存在、出错，或者核对/压缩没通过
//	2  用法错误（由 runPurge 返回，不会走到这里）
//
// 核对没通过也返回 1：报告照实打印，但退出码要能让脚本知道"这次清理没有得到确认"。
//
// 顺序是承重的，而且是这次修复的重点：**先探测、再打开原件**。探测有两条路（见
// store.ProbeSchemaWithoutWriting）：
//  1. stat：库不存在就直接拒绝（Open 会创建它，而 purge 不该在磁盘上留下空库）；
//  2. ProbeSchemaWithoutWriting：先看 `vh.db` 旁边有没有 -wal/-shm/-journal。
//     没有 → 用 `mode=ro&immutable=1` 原地只读探测（SQLite 不加锁、不做日志/WAL 恢复、
//     不写文件与伴生文件），然后**再比一次**主库与伴生文件的尺寸、mtime、身份与头部字节：
//     只要有任何变化就作废刚才的判决、改在副本上重做（实测 mtime 在这里不够用，见
//     probeFileState）。
//     有（或 stat 出错）→ 直接把库与伴生文件复制进临时目录，在副本上探测，然后删掉副本；
//     复制前后各比一次文件状态，变了就重做，重做 probeCopyAttempts 次仍不稳则显式拒绝。
//     两条路的共同点是**原件不会被写**；区别只是快路读得到"没有 WAL 时的真状态"，而慢路
//     能读 WAL。为什么快路必须挂"没有伴生文件"这个条件：immutable 在带 pending -wal 的库上
//     读的是旧状态，实测能把"拒绝"读成"接受"。实测耗时（48 MiB 库）：immutable 2.5 ms、
//     复制 464 ms、mode=rw 13.7 ms。表格与理由在 store.ProbeSchemaWithoutWriting 的注释里；
//  3. FileSizes：尺寸必须在任何打开之前量，否则量到的是探针自己的脚印（-wal/-shm）；
//  4. 打开原件：--yes 走 store.Open（删除需要 secure_delete 等 PRAGMA），计划路径走
//     store.OpenBare（**不下发任何 PRAGMA**，所以不会改文件头）。走到这里说明库是我们的，
//     本来就该被打开/清空。
func purgeDataDir(dataDir, dbPath string, scope store.Scope, yes bool, stdout, stderr io.Writer) int {
	rawDir := filepath.Join(dataDir, "raw")
	fmt.Fprintf(stdout, "data dir: %s\n", dataDir)
	fmt.Fprintf(stdout, "database: %s\n", dbPath)
	fmt.Fprintln(stdout, purgeStopServerNote)

	// 先看文件在不在：Open 会创建不存在的库，而 purge 不该在磁盘上留下一个空库。
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(stderr, "purge: no database at %s (nothing to purge, and this command does not create one)\n", dbPath)
			return 1
		}
		fmt.Fprintf(stderr, "purge: %v\n", err)
		return 1
	}
	// 我们是不是这个库的主人？这一问必须在**任何以数据库方式的打开**之前回答，而且探针自己
	// 也不许写它：打开一个带未 checkpoint -wal 的库，关闭时就会把 WAL 折回主库并删掉
	// -wal/-shm（实测见 store.RequireSchemaAt 的注释）。所以：
	//   - 库旁边没有伴生文件时，用 immutable=1 原地只读探测（不锁、不做 WAL 恢复、不写），
	//     探测后按尺寸/mtime/身份/头部字节复查，任何变化都作废判决、在副本上重做；
	//   - 有伴生文件时，只探测**副本**：原件不会被任何 SQLite 连接打开。
	// 两条路都不写原件，差别只是"读不读得到 WAL"。同一句结论因此由测量支撑，而不是由参数挑选。
	if err := store.ProbeSchemaWithoutWriting(dbPath); err != nil {
		fmt.Fprintf(stderr, "purge: refusing to touch %s: %v\n", dbPath, err)
		fmt.Fprintln(stdout, "nothing was deleted: this database is not one this build can purge, "+
			"and it was not modified (the schema probe either opened it read-only with immutable=1 or "+
			"ran on a temporary copy; nothing was written in either case).")
		return 1
	}
	// 尺寸必须在**任何带 PRAGMA 的打开之前**量（探测是在副本上做的，原件此时还没被打开）。
	// store.Open 会给每条连接下发 _journal_mode=WAL：对回滚日志模式的老库那是一次持久变更，
	// 而且打开本身会立刻建出 -wal/-shm（≈32 KiB）。"你将要毁掉的东西"这一栏里的数字必须是
	// 对象的状态，不能是探针自己的脚印——Inspect 也是先量后开（见 inspect.go 的注释），
	// 两条路径同一个口径。
	sizes, err := store.FileSizes(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "purge: %v\n", err)
		return 1
	}
	var db *sql.DB
	if yes {
		// 真正的清空要连接级 PRAGMA（secure_delete=ON 是删除契约的一部分）。
		db, err = store.Open(dbPath)
	} else {
		// 计划路径不打开带 PRAGMA 的连接：一份"将要失去什么"的报告没有理由先改写那个文件。
		db, err = store.OpenBare(dbPath)
	}
	if err != nil {
		fmt.Fprintf(stderr, "purge: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "scope: %s\n", scopeLabel(scope))
	before, err := store.CountScope(db, scope)
	if err != nil {
		db.Close()
		fmt.Fprintf(stderr, "purge: %v\n", err)
		return 1
	}
	// 整库基线：独立核对要比的是"范围外的行数有没有变"，所以计划路径与删除路径都要整库数。
	// 按 run 清空时，范围内的计数与整库计数根本不是一个数（见 store.VerifyReport 的
	// ComplementUnchanged）。
	total, err := store.CountScope(db, store.AllScope())
	if err != nil {
		db.Close()
		fmt.Fprintf(stderr, "purge: %v\n", err)
		return 1
	}
	printPlan(stdout, before, sizes, dbPath, rawDir)

	// 范围不存在是一种**错误的输入**，不是一次成功的空操作。
	//
	// 以前 `purge --run 999 --yes` 会打一句 "deletions: committed (irreversible)"、一个
	// "freed bytes" 数字，然后 exit 0——一个脚本没法把它与一次真正的清空区分开。库层面
	// 仍然是空操作（四张表各删 0 行，见 store.PurgeScope），变的是**呈现与退出码**：
	// 说清不存在，并返回非零。计划路径同样要说，否则"计划里的 0"会被读成"范围是空的"。
	if !scope.IsAll() {
		exists, err := store.RunExists(db, scope.RunID())
		if err != nil {
			db.Close()
			fmt.Fprintf(stderr, "purge: %v\n", err)
			return 1
		}
		if !exists {
			closeErr := db.Close()
			fmt.Fprintf(stdout, "no run with id %d exists in %s: nothing was deleted.\n", scope.RunID(), dbPath)
			fmt.Fprintln(stdout, purgeBoundaryNothingDeleted)
			if closeErr != nil {
				fmt.Fprintf(stderr, "purge: close %s: %v\n", dbPath, closeErr)
			}
			return 1
		}
	}

	if !yes {
		// 没有 --yes：把"将要失去什么"全部打出来，然后什么都不删。
		// 句柄也要在这里关掉：Windows 上留着句柄连数据目录都删不掉，
		// 而"拒绝执行"本来就不该留下任何占用。
		closeErr := db.Close()
		fmt.Fprintln(stdout, "no rows were deleted: this is the plan, and an irreversible command needs --yes.")
		fmt.Fprintln(stdout, purgeBoundaryNothingDeleted)
		if closeErr != nil {
			fmt.Fprintf(stderr, "purge: close %s: %v\n", dbPath, closeErr)
		}
		return 1
	}

	rep, purgeErr := purgeFn(db, scope)
	// 句柄必须在核对之前关掉：核对的意义就是另开一个连接重读一遍。
	closeErr := db.Close()
	if !rep.Committed {
		// 事务没提交 = 一行都没删（回滚了）。此时一个数字都不能报——报了就是编造。
		// 也可能是调用方给了个自相矛盾的报告（无错误却又没提交），那同样不许当成功处理。
		fmt.Fprintln(stdout, "deletions: NOT committed (the delete transaction was rolled back; no rows were deleted)")
		if purgeErr != nil {
			fmt.Fprintf(stderr, "purge: %v\n", purgeErr)
		} else {
			fmt.Fprintln(stderr, "purge: internal error: the purge reported success without a committed transaction")
		}
		fmt.Fprintln(stdout, purgeBoundaryNothingDeleted)
		return 1
	}
	// 走到这里，行已经真的没了、且不可撤销。**不管后面出什么错，已提交的计数都必须打出来**：
	// 这是操作者事后唯一能拿到的凭据，不能因为一次测量失败就跟着错误一起丢掉。
	printPurgeReport(stdout, rep, sizes, purgeErr == nil)
	if purgeErr != nil {
		fmt.Fprintf(stderr, "purge: %v\n", purgeErr)
	}
	if closeErr != nil {
		fmt.Fprintf(stderr, "purge: close %s: %v\n", dbPath, closeErr)
	}

	// 判据全在 store.VerifyPurge 里：容差、"删后这个范围必须为空"、"范围外的行数不许变"、
	// "schema_version 必须活下来"。这里只负责打印与退出码。
	ver, verErr := store.VerifyPurge(dbPath, dataDir, scope,
		store.PurgeBaseline{Scope: before, Total: total, Sizes: sizes, FreedMeasured: purgeErr == nil}, rep)
	if verErr != nil {
		// 核对失败也要把已经拿到的部分打出来：VerifyPurge 会带回半份报告，
		// 丢掉它只会让操作者连"删了多少行"都看不见。
		fmt.Fprintf(stderr, "purge: verification failed: %v\n", verErr)
		fmt.Fprintf(stdout, "independent read-back: INCOMPLETE (%v)\n", verErr)
		for _, tv := range ver.Tables {
			fmt.Fprintf(stdout, "  %-14s %d\n", tv.Table, tv.TotalNow)
		}
		fmt.Fprintln(stdout, purgeBoundaryDeleted)
		return 1
	}

	printVerification(stdout, ver, dbPath, rawDir)
	fmt.Fprintln(stdout, purgeBoundaryDeleted)

	if purgeErr != nil || closeErr != nil || !ver.OK() {
		return 1
	}
	return 0
}

// printPlan 打印"将要删除什么"：这个范围下每张表的行数、三个文件的真实尺寸、解析到的路径。
func printPlan(w io.Writer, rows map[string]int64, sizes store.DBSizes, dbPath, rawDir string) {
	fmt.Fprintln(w, "rows this scope holds right now (counted before anything is deleted):")
	for _, table := range sortedTables(rows) {
		fmt.Fprintf(w, "  %-14s %d\n", table, rows[table])
	}
	fmt.Fprintf(w, "  %-14s kept: schema_version must survive, so meta is never purged\n", "meta")
	fmt.Fprintf(w, "database files right now, measured on disk (%d bytes in total):\n", sizes.Total())
	fmt.Fprintf(w, "  db  %12d  %s\n", sizes.DB, dbPath)
	fmt.Fprintf(w, "  wal %12d  %s-wal\n", sizes.WAL, dbPath)
	fmt.Fprintf(w, "  shm %12d  %s-shm\n", sizes.SHM, dbPath)
	fmt.Fprintf(w, "no file in the data dir is deleted: %s is neither cleared nor created by this command\n", rawDir)
}

// printPurgeReport 打印清空进程的自报结果。标题里写清"self-reported"，是因为
// 这一屏幕的数字与下面那块独立核对不是一回事，不能让人把自报当成验证。
//
// measured 说明尺寸测量是否成功：FreedBytes 只在测量成功时有意义，测量失败时它是 0，
// 而 0 的含义是"没量到"，绝不能打印成"释放了 0 字节"。
func printPurgeReport(w io.Writer, rep store.PurgeReport, before store.DBSizes, measured bool) {
	fmt.Fprintln(w, "deletions: committed (irreversible) - rows removed by the transaction, counted before compaction")
	fmt.Fprintln(w, "  (self-reported by this process; this is not the verification)")
	for _, table := range sortedTables(rep.DeletedRows) {
		fmt.Fprintf(w, "  %-14s %d\n", table, rep.DeletedRows[table])
	}
	if measured {
		fmt.Fprintf(w, "freed bytes: %d (db+wal were %d bytes before; a negative value means the files grew)\n",
			rep.FreedBytes, before.DB+before.WAL)
	} else {
		fmt.Fprintln(w, "freed bytes: not reported (measuring the database after the purge failed; "+
			"the sizes in the read-back below still say what is on disk)")
	}
	if rep.Compacted {
		fmt.Fprintln(w, "compaction: ok (wal_checkpoint(TRUNCATE) + VACUUM + wal_checkpoint(TRUNCATE), outside any transaction)")
		return
	}
	// 压缩失败**不是**"空间没回收"这么轻的一句话。实测的形状（TestPurgeAllReportsCompactionFailure
	// 一边持着读快照、一边清空，并把标记字符串在文件里的位置打出来）：删除提交了，行数读到 0，
	// 而抓到的标记字符串仍然在**磁盘上**——那次实测里它在 -wal 里（db=false wal=true：主库文件
	// 还没被它覆盖，因为那次写入先落在 WAL，而 WAL 正是压缩没能截断的那一份）。此时说"行没了、
	// 只是空间没回收"，等于告诉操作者"数据已经不在了"——而 spec §14 的删除契约要求的是
	// "删除区域已被覆写"，这一条并没有做到。
	// 所以这里说三件真事：行没了、字节可能还在文件里、这是一次失败的销毁（退出码非零）。
	fmt.Fprintln(w, "compaction: FAILED - the deletions committed, but this is a FAILED destruction, not a completed one.")
	fmt.Fprintf(w, "  the rows are gone from the database, but the captured bytes may still be present in the "+
		"database files: %s\n", rep.CompactErr)
	fmt.Fprintln(w, "  an uncheckpointed -wal or pages this run could not reclaim still hold them (measured: "+
		"the marker string is still on disk), so the deletion contract "+
		"(\"the deleted area has been overwritten\") is NOT met.")
}

// printVerification 打印 store.VerifyPurge 的结论。
//
// 它只做打印：每一条判据的名字、涉及的数字与结论都来自 VerifyReport 的字段。以前这里自己算
// before-deleted==now、自己拿 8 KiB 容差比字节数、自己判"meta 不许空"——判定与呈现混在一起，
// 于是"这次清空到底按什么算数"只能从打印格式里读出来，另一个调用方也无从复用（spec §14 的
// 「可验证」因此只是 CLI 的一个属性）。现在判据在 internal/store/verify.go，这里只念结果。
//
// 两个判据必须分开念（store.VerifyReport 上写着为什么）：这个范围是不是空了、以及范围之外
// 的行数有没有变。只念前者的话，"删了同样行数的另一个 run"与"删对了"在屏幕上完全一样。
func printVerification(w io.Writer, ver store.VerifyReport, dbPath, rawDir string) {
	fmt.Fprintln(w, "independent read-back (a fresh connection opened by path, not the purge handle):")
	for _, tv := range ver.Tables {
		if !tv.Purged {
			// meta 是唯一不在删除范围内、却必须活下来的表。
			switch {
			case ver.MetaSurvived:
				fmt.Fprintf(w, "  %-13s now %-6d (never purged), schema_version %q: survived\n",
					tv.Table, tv.TotalNow, ver.SchemaVersion)
			case tv.TotalNow == 0:
				fmt.Fprintf(w, "  %-13s now 0 but meta must never be empty: schema_version is gone: "+
					"DISAGREEMENT (a later serve would open an unversioned database)\n", tv.Table)
			default:
				fmt.Fprintf(w, "  %-13s schema_version reads %q, which is not the version this build writes: "+
					"DISAGREEMENT (a later serve would refuse this database)\n", tv.Table, ver.SchemaVersion)
			}
			continue
		}
		fmt.Fprintf(w, "  %-13s scope now %-6d = before %d - deleted %d: %s\n", tv.Table, tv.ScopeNow,
			tv.ScopeBefore, tv.Deleted, agreeText(tv.ScopeNow == 0 && tv.Deleted == tv.ScopeBefore))
		fmt.Fprintf(w, "  %-13s   outside the scope: before %d, now %d: %s\n", "", tv.ComplementBefore,
			tv.ComplementNow, agreeText(tv.ComplementBefore == tv.ComplementNow))
	}
	fmt.Fprintf(w, "  files: db %d bytes, wal %d bytes, shm %d bytes (stat of %s before this read opened it)\n",
		ver.DBBytes, ver.WALBytes, ver.SHMBytes, dbPath)
	switch {
	case ver.Leftovers == nil:
		fmt.Fprintf(w, "  leftovers under %s: none (the directory does not exist)\n", rawDir)
	case len(ver.Leftovers) == 0:
		fmt.Fprintf(w, "  leftovers under %s: none (the directory exists and is empty)\n", rawDir)
	default:
		fmt.Fprintf(w, "  leftovers under %s: %s (this command does not delete them)\n",
			rawDir, strings.Join(ver.Leftovers, ", "))
	}
	fmt.Fprintf(w, "verification: this scope is empty: %s; the complement is unchanged: %s; "+
		"the deleted rows match the plan: %s; schema_version survived: %s\n",
		agreeText(ver.ScopeEmpty), agreeText(ver.ComplementUnchanged),
		agreeText(ver.DeletedMatchesPlan), agreeText(ver.MetaSurvived))
	if ver.FreedChecked {
		fmt.Fprintf(w, "freed bytes cross-check (db+wal on both sides): purge reported %d, before-after sizes say %d: %s\n",
			ver.FreedReported, ver.FreedMeasured, freedVerdict(ver.FreedReported, ver.FreedMeasured, ver.FreedAgrees))
	} else {
		fmt.Fprintln(w, "freed bytes cross-check: skipped, the purge could not measure the database after deleting")
	}
}

// agreeText 是判据的两种说法。刻意不用 "OK"/"FAIL" 之外的第三种词：一段核对输出里出现
// "大概""应该"这类措辞，就等于把判据交回给读的人去猜。
func agreeText(ok bool) string {
	if ok {
		return "agree"
	}
	return "DISAGREEMENT (both numbers printed as they are)"
}

// freedVerdict 说明"清空自报的释放量"与"独立测量到的差值"是否一致。
//
// 与 agreeText 的差别只在**两个数字不相等但落在容差内**的情形：此时回声一句 "agree"，读者
// 会以为两个数相等（实测差 4152 字节也照样印 "agree"）。所以这里把差值与容差一并说出来。
// 判据仍然只有"一致 / 不一致"两种，不引入"大概""应该"这类第三种说法——只是不让一个
// "agree" 盖住两个不同的数字。
func freedVerdict(reported, measured int64, agrees bool) string {
	if !agrees {
		return agreeText(false)
	}
	if reported == measured {
		return "agree"
	}
	diff := reported - measured
	if diff < 0 {
		diff = -diff
	}
	return fmt.Sprintf("agree within tolerance (the two numbers differ by %d, tolerance %d)",
		diff, store.FreedTolerance)
}

// sortedTables 让打印顺序稳定（map 的遍历顺序是随机的）。
// 报告要能 diff，输出就不能每次换一个样子。
func sortedTables(m map[string]int64) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
