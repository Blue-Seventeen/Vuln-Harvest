// Package httpapi 是 Vuln-Harvest 的界面层：一套本地 JSON API 加内嵌页面。
//
// 页面分两层（见 pages.go）：全局四页（项目管理/插件管理/模型管理/知识中心，地址在根下）
// 与项目内六页（项目概览/目标范围/资产侦察/请求记录/漏洞发现/报告导出，地址在
// /p/{projectID}/ 下），外加一页说明"为什么文本框不是逐字节保真"与一页 404。全局页不属于
// 任何项目，项目内页把项目写进 URL——这是这一版修正的信息架构（以前两层混在一条 URL 空间里，
// 当前项目只能靠一个下拉框表达）。所有页面共用 static/app.css 与 static/app.js——样式与 JS
// 都不许出现在页面自己身上，那是十二个页面各漂一份的开始。
//
// 这一层只做搬运与整形（解 JSON、决定状态码、写响应），**不做任何解析、证据折合或去重**：
// 导入调 pipeline.Ingest，分析调 pipeline.RunOne，读侧调 internal/store 的 loader，报告调
// internal/report。这些能力每一个都只有一份实现，另一个门是 MCP（见 internal/mcp）——
// 两个门共用同一批函数，"AI 能做的和人能做的是同一件事"因此不靠两份代码对齐。
//
// **项目作用域**在这一层收敛成一个函数：scopedProject（见 scope.go）。每个数据端点的
// ?project= 都经过它，没点名时回退到默认项目——那条回退是 MCP 现有工具继续可用的原因，
// 也是这一版明写下来的债（注释在 scopedProject 与 store.Registry.DefaultProjectID 上）。
//
// 多库布局之后，这一层还多一条纪律：**项目内查询必须经 store.Registry.OpenProjectDB**
// （见 scopedProjectDB）。server 不再持有一个"全库"句柄；它持有注册表，项目库由注册表按
// 项目的 db_path 打开与缓存。/api/projects 的读写走注册表，项目内的六页走各自的项目库。
//
// 服务没有鉴权，所以只允许绑回环地址（见 cmd/vhk 的 serve），且每个入口的第一行都是 allow，
// 拦掉从别的页面发起的请求（见 guard）。
package httpapi

import (
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

//go:embed static/*.html static/*.css static/*.js
var staticFS embed.FS

const (
	// maxBodyBytes 只是内存护栏：报文大小的真正上限在 httpreq（8 MiB 体部）。
	maxBodyBytes = 16 << 20
)

// Server 持有依赖与路由。Handler 是唯一对外入口：测试调 srv.Handler.ServeHTTP，
// cmd/vhk 把它装进 http.Server。
//
// 它**不持有任何批次状态**：导入写进哪一批由 store.InsertOrMergeIntoProjectRun 在写事务里
// 决定（库里最近一批，没有就建一条），与 `vhk mcp` 和读侧用的是同一条规则。以前这里缓存着
// "本进程的 session run"，于是重启一次就多出一批：界面上两批、报告里一批，而两边都看不出异常。
//
// 它持有**注册表**而不是某个 *sql.DB：每个项目的证据在各自的项目库文件里，一个全局句柄
// 会让"项目 A 的数据不会出现在项目 B 的接口里"只剩下 SQL 谓词一层（而多库布局里连那一层
// 都不该必要）。项目库句柄由 Registry 缓存与关闭——DELETE 的"关句柄 → 删文件"依赖这一点。
type Server struct {
	registry *store.Registry
	reg      *analyzer.Registry
	dataDir  string
	version  string
	Handler  http.Handler

	// opener 是"在文件管理器里定位项目库"的能力（见 reveal.go）。默认 systemOpener；
	// 测试用 SetOpener 注入记录调用的假实现，保证测试不会真的弹窗。
	opener Opener

	// kbDictErr 记下"启动时升级字典库"失败的原因。空 = 升级成功或本来就没有库。
	//
	// 为什么在启动时升级（而不是第一次访问 GET 时）：`GET` 不许有副作用，而"把这个库升到
	// 新 schema"是写操作。曾经只在写路径上迁移，结果是——一个 v1 的库用 GET 打开会直接报
	// `no such table: dict_value_view`，页面上那句错误对用户毫无意义，而且他没有任何动作能
	// 触发升级。启动时升级一次，与 projects.db 的处理方式一致。
	kbDictErr string

	// collect 是被动收集的进程级状态（见 collect.go）。同一时刻最多一个监听器。
	//
	// 它跟着进程活，不跟着页面活：用户关掉浏览器之后代理仍要继续抓——那正是"被动收集"
	// 与"点一下导入"的区别。
	collect collectState

	// scopeBlocks 是被目标范围挡下来的请求（进程级，内存，只留最近几条）。
	// 它回答"刚才谁被拦了"，计数在代理的 Stats 里；两者都不落盘——被拦的请求没有证据，
	// 它不是数据，是事件。
	scopeBlocks scopeBlockLog

	// assets 是共用静态资源的服务层。指针留着，是为了让 SetDevStatic 能在 New 之后
	// 把它切到开发模式（见 static_assets.go）。
	assets *staticAssets

	// devStatic 非空 = `vhk serve -dev-static <dir>` 的开发模式：页面与共用资源每次
	// 请求从磁盘读，改 CSS/JS/HTML 只需刷新浏览器。
	//
	// 只用于开发。它让"正在运行的进程"读二进制之外的文件，于是"你看到的界面"与
	// "这个二进制里嵌的界面"不再必然一致；CLI 层因此拒绝与非回环地址同时使用。
	devStatic string
}

// ensureDictionarySchema 在**启动时**把字典库升到当前 schema（没有库就不管）。
//
// 不因为失败就退出：一个读不动的 kb.db 不该让整个控制台打不开，但它必须**说出来**——
// 记进 kbDictErr，值列表接口会把它当成 problem 回给页面，而不是让页面显示一句
// `no such table: ...` 的 SQL 错误。
func (s *Server) ensureDictionarySchema() {
	root := s.kbRoot()
	if root == "" {
		return
	}
	// 拆库之前叫 kb.db；先认出来并改名，否则用户升级后会看到"字典库是空的"。
	kb.AdoptLegacyDictDB(root)
	path := kb.DictDBPath(root)
	if _, err := os.Stat(path); err != nil {
		return // 还没有字典库：第一次导入时再建。
	}
	db, err := kb.OpenDictDB(path) // 这一步会迁移
	if err != nil {
		s.kbDictErr = "字典库升级失败：" + err.Error()
		return
	}
	db.Close()
}

// SetRuntime 记下本进程的运行时事实（数据目录与构建版本），供 GET /api/meta 报告。
//
// 为什么不在 New 的参数里：New 的调用方有一大批测试，它们不关心这两个字符串；把一个
// 与数据无关的运行时信息塞进构造函数，只会逼每个测试多传两个空串。cmd/vhk 在 New 之后
// 调一次，handler 在请求时才读，所以顺序不影响。
func (s *Server) SetRuntime(dataDir, version string) {
	s.dataDir = dataDir
	s.version = version
	// 字典库的 schema 升级放在这里，而不是 New 里：New 的时候还不知道数据目录（那是
	// SetRuntime 的事），所以 New 里调是空操作。升级一次、启动时做，与 projects.db 一致；
	// 放在第一次 GET 里做会让读取带上写副作用（tests 里的读侧守卫就是为这个立的）。
	s.ensureDictionarySchema()
}

// SetDevStatic 切到开发模式：页面与共用资源每次请求从目录 dir 读。
//
// 与 SetRuntime 同样放在 New 之后调用（见那里的理由）。必须在开始服务之前调用：
// 它改的是 handler 的读文件位置，服务之后改会让前一批请求与后一批看到不同来源。
//
// 目录本身由 CLI 层校验（存在、是目录、缺哪个文件）。这里只接受一个已经验过的路径。
func (s *Server) SetDevStatic(dir string) {
	s.devStatic = dir
	s.assets.SetDevDir(filepath.Join(dir))
}

// StaticDevDir 报告开发模式目录（空 = 内嵌模式）。CLI 用它启动后打印一行"正在读磁盘"。
func (s *Server) StaticDevDir() string { return s.devStatic }

// DevStaticMissing 列出开发目录里缺少的静态文件（相对 static/ 的名字）。
func (s *Server) DevStaticMissing() []string { return s.assets.checkDevDir(s.devStatic) }

// New 装配路由。registry 是 `<data>/projects.db` 的句柄（见 store.Registry）；项目内的
// 每一个数据端点都从它解析项目、再打开该项目的数据库。
func New(registry *store.Registry, reg *analyzer.Registry) *Server {
	s := &Server{registry: registry, reg: reg, opener: systemOpener{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/projects", s.handleProjectsEndpoint)
	// 单个项目的编辑、删除与"在文件管理器里打开"：{id} 由 net/http 的模式匹配解析
	// （Go 1.22+）。reveal 单独一条更长的模式，不会与 /api/projects/{id} 混。
	mux.HandleFunc("/api/projects/{id}/reveal", s.handleRevealProject)
	mux.HandleFunc("/api/projects/{id}", s.handleProjectItem)
	mux.HandleFunc("/api/import", s.handleImport)
	mux.HandleFunc("/api/analyze", s.handleAnalyze)
	mux.HandleFunc("/api/requests", s.handleRequests)
	// 详情抽屉：{id} 由 net/http 的模式匹配解析（Go 1.22+），r.PathValue("id") 取出。
	mux.HandleFunc("/api/requests/{id}", s.handleRequestDetail)
	mux.HandleFunc("/api/findings", s.handleFindings)
	mux.HandleFunc("/api/hosts", s.handleHosts)
	// 顶部范围条（项目 ▾ / 批次 ▾）的数据源。
	mux.HandleFunc("/api/scope", s.handleScope)
	mux.HandleFunc("/api/analyzers", s.handleAnalyzers)
	// 运行时事实：数据目录、schema 版本、构建版本、真实表行数、MCP 工具名。
	// 左栏底部与空态页的"我们实际有什么"都读这一份，不各自编数字。
	mux.HandleFunc("/api/meta", s.handleMeta)
	// 知识中心：跨项目共享，所以是全局端点。/api/kb/summary 给六类计数与坏文件清单，
	// /api/kb/entries 给筛选后的列表，/api/kb/entry 给单条详情。三者都只读文件。
	mux.HandleFunc("/api/kb/summary", s.handleKbSummary)
	mux.HandleFunc("/api/kb/entries", s.handleKbEntries)
	mux.HandleFunc("/api/kb/entry", s.handleKbEntry)
	// 字典值：值以 kb.db 为源（spec §3，D12），与上面的条目端点各管各的权威。
	// /api/kb/values 与 /api/kb/value 只读；/api/kb/dict/* 是唯一的写入口（预览 → 导入）。
	mux.HandleFunc("/api/kb/values", s.handleKbValues)
	mux.HandleFunc("/api/kb/value", s.handleKbValue)
	mux.HandleFunc("/api/kb/dict/preview", s.handleKbDictPreview)
	mux.HandleFunc("/api/kb/dict/import", s.handleKbDictImport)
	// 值级编辑与"配套值"关联：分类/标签/关联三张表必须有写入口，否则页面上那三列永远是空的。
	mux.HandleFunc("/api/kb/dict/value", s.handleKbDictValueEdit)
	mux.HandleFunc("/api/kb/dict/hit", s.handleKbDictHit)
	mux.HandleFunc("/api/kb/dict/association", s.handleKbDictAssociation)
	// 字典库的工具面板（手册的六件事：统计 / 导出 / 变型 / 生成 / 收集）。
	// 统计、导出、生成预览都**只读**：生成只算值，要入库得走下面的导入那条路。
	mux.HandleFunc("/api/kb/dict/stats", s.handleKbDictStats)
	mux.HandleFunc("/api/kb/dict/export", s.handleKbDictExport)
	mux.HandleFunc("/api/kb/dict/export/file", s.handleKbDictExportFile)
	mux.HandleFunc("/api/kb/dict/generate", s.handleKbDictGenerate)
	mux.HandleFunc("/api/kb/dict/generate/meta", s.handleKbDictGenerateMeta)
	// 被动收集：一个状态、两个开关、三个证书动作（见 collect.go）。
	// 采集本身挂在 Server 上，不挂在这个 mux 的请求生命周期上——关掉浏览器它还要继续抓。
	mux.HandleFunc("/api/collect/status", s.handleCollectStatus)
	mux.HandleFunc("/api/collect/start", s.handleCollectStart)
	mux.HandleFunc("/api/collect/stop", s.handleCollectStop)
	mux.HandleFunc("/api/collect/ca.crt", s.handleCollectCAFile)
	mux.HandleFunc("/api/collect/ca/install", s.handleCollectCAInstall)
	mux.HandleFunc("/api/collect/ca/uninstall", s.handleCollectCAUninstall)
	// 目标范围：读（含被拦记录）与保存同一路径、按方法分派。它不在范围条那条
	// /api/scope 上——那条回答"当前是哪一批"，这条回答"被允许碰什么"。
	mux.HandleFunc("/api/scope/policy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.handleScopePolicySave(w, r)
			return
		}
		s.handleScopePolicyGet(w, r)
	})
	// 资产视图：主机 → 端点 → 参数，三个视图共用这一份响应。
	mux.HandleFunc("/api/assets", s.handleAssets)
	// 报告预览：渲染后的 HTML + 下载入口 + MCP 连接信息。/api/report.md 仍然是那份可下载的
	// Markdown 本身，两者读的是同一个 run 与同一个 renderer。
	mux.HandleFunc("/api/report", s.handleReportPreview)
	// 报告是只读导出——现在这句话是真的：handleReportMarkdown 读 store.LatestRunOfProject，
	// 没有批次就渲染空报告，一行都不写（以前它会顺手 INSERT 一条 run，于是一个跨站 GET
	// 就能往库里写）。只读导出让它可以跟其他读端点一样挂在守卫之内（外层 allowed(mux)
	// 已经覆盖），而 guard 里那条 Sec-Fetch-Site: cross-site → 403 是读端点的第二层。
	mux.HandleFunc("/api/report.md", s.handleReportMarkdown)
	// /static/ 现在只服务 app.css 与 app.js：页面本身有干净的 URL（见 pages.go）。
	// 共用资源走自己的 handler，不用 http.FileServer：embed.FS 的文件 ModTime 是零值，
	// FileServer 于是不发 Last-Modified / ETag / Cache-Control，浏览器会启发式缓存 app.js——
	// 一次真实事故就是这么来的：HTML 已经是 8 列的值表，浏览器跑的还是 7 列的旧 JS，
	// 于是"数据模型改对了，界面上看不出任何变化"。详见 static_assets.go。
	s.assets = newStaticAssets(staticFS)
	mux.Handle("/static/", s.assets)
	mux.HandleFunc("/", s.handlePage)
	// 边界在**外层**：mux 自己合成的重定向/错误响应（301、307、400、404）也要过 guard，
	// 只靠 handler 里的 allow(...) 拦不到它们（见 guard.go）。
	s.Handler = allowed(mux)
	return s
}

// handleImport 是 HTTP 这一侧的全部：严格解 JSON、解析项目、把输入交给 pipeline.Ingest、
// 按错误类别决定状态码、把 pipeline.IngestResult 原样写回去。
//
// **项目解析在这一层，写入在 pipeline.Ingest。** pipeline 只收一个 *sql.DB，而多库布局下
// "哪个项目"要先经注册表解析、再打开该项目的库；pipeline 里的 store.ResolveLocalProjectID
// 只在这个库内部核对 project_id（防止调用方把一条请求写进一个本地不存在的项目）。
//
// 端点契约（四种写法各有不同后果，改之前先读 store.upsertRequestSQL 的合并语义）：
//   - 字段**不出现**（指针为 nil）：这次观测没抓到那一列 → 库里已有值原样保留，raw_ref 不动；
//   - "resp_status": 0：**不构成替换**——0 是"没有状态"的哨兵（见 store 的列谓词），一个
//     显式的 0 与省略这个字段得到的结果完全一样。想表达"服务器回了 0xx"是做不到的（HTTP
//     没有 0 号状态），所以这里不需要额外的歧义错误；
//   - "resp_body": ""（指针非 nil、值为空串）：**明确报告"体是空的"** → 库里已有的体被换成
//     零长 BLOB，raw_ref 指到这一包。这是有信息的陈述（服务器确实回了一个空体），不是"没说"，
//     所以它算一次替换；调用方要表达"没抓到"就必须省略这个字段，不能发空串；
//   - "resp_headers": ""：与上一条相反，**不构成替换**——resp_headers 只有 "" 一个空值，
//     "抓到一个空头部块"与"没抓到"在这里不可区分，合并只能把 "" 当成"没东西要说"
//     （不对称的原因见 schema_v1.sql 里 resp_headers 列的注释）；
//   - "resp_status" 的合法范围是 0..999，越界值（例如 -7）是 400，不是"另一个状态码"；
//   - **未知字段是 400**：一个把 resp_body_b64 拼成 resp_body_64 的调用方，如果键被静默
//     丢掉，会得到 200 与一条没有响应证据的记录——一次"成功"的半导入。
//
// 两条响应证据通道（文本有损 / base64 逐字节）与"同一字段两种形态不许同时出现"的规则写在
// pipeline.IngestInput 上——实现也在那里，这里只是把解出来的结构交过去。
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in pipeline.IngestInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// 项目可以写在查询串上（?project=N，界面走这条：它知道自己在哪个项目里），也可以写在
	// body 里（project_id，脚本与 curl 走这条）。两个都给且不同时**拒绝**，不挑一个信：
	// 挑一个信等于让"我以为导进了 A"变成一次无法解释的错位。
	queryProject, err := projectFromQuery(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if queryProject != 0 && in.ProjectID != 0 && queryProject != in.ProjectID {
		writeErr(w, http.StatusBadRequest,
			"project and project_id disagree: say which project this request belongs to once")
		return
	}
	want := queryProject
	if want == 0 {
		want = in.ProjectID
	}
	projectID, err := s.registry.ResolveProjectID(want)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if projectID == 0 {
		writeErr(w, http.StatusConflict,
			"no project exists to write into: create one first (POST /api/projects)")
		return
	}
	db, release, err := s.registry.AcquireProjectDB(projectID)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	defer release()
	// 交给 pipeline 的 ProjectID 是**已经解析过**的那个 id：它在这个项目库里必然存在，
	// 所以 pipeline 的本地核对不会把一个合法的导入拒掉，也不会把请求写进另一个项目。
	in.ProjectID = projectID
	res, err := pipeline.Ingest(db, in)
	if err != nil {
		switch {
		// 输入读不懂是 400，点名了一个不存在的项目是 404，目标越界是 403，
		// 其余（库写不进去）是 500。这个分派只有一份，判据是 typed error，不是字符串匹配。
		//
		// 403 单独一条是必须的：越界是**用户的策略在正常工作**，而 500 会让他去查一个
		// 好端端的库（实测就撞到过：加了白名单之后导入返回 500，看起来像服务端坏了）。
		case pipeline.IsBadInput(err):
			writeErr(w, http.StatusBadRequest, err.Error())
		case pipeline.IsOutOfScope(err):
			writeErr(w, http.StatusForbidden, err.Error())
		case errors.Is(err, store.ErrProjectNotFound):
			writeErr(w, http.StatusNotFound, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	// "parser" 让调用方（页面、脚本）看见这段输入是被哪一种解析器读懂的：两种形态的
	// 证据形状不同（curl 没有请求行，头部块的行终止符是合成的），猜错会让人对比错东西。
	writeJSON(w, res)
}

// handleAnalyze 与 MCP 的 analyze.run 是同一个动作的两个门：解同一个结构
// （pipeline.AnalyzeRequest）、调同一个 pipeline.RunOne、用同一个解码器。
//
// 参数校验（request_id 为正、analyzer 非空且已注册）**不在这一层**：它在 RunOne 里，
// 所以两个门对同一个坏输入给出逐字相同的错误文本。这里只按错误类别决定状态码。
func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in pipeline.AnalyzeRequest
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// 项目作用域只走查询串（?project=N）：这一侧的 body 是 pipeline.AnalyzeRequest，它与
	// **MCP 的 analyze.run 是同一个结构**，往里加一个 project_id 会让 MCP 那个工具也声明一个
	// 它并不解释的参数（"声明了但不生效"比"没声明"更糟）。查询串上的项目在这里做两件事：
	// 选项目库，并断言这条请求属于它（不是就是 404）。
	projectID, db, release, err := s.scopedProjectDB(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if release != nil {
		defer release()
	}
	if projectID == 0 || db == nil {
		writeErr(w, http.StatusNotFound, "no project exists yet, so there is no request to analyze")
		return
	}
	belongs, err := store.RequestBelongsToProject(db, in.RequestID, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !belongs && in.RequestID > 0 {
		writeErr(w, http.StatusNotFound,
			fmt.Sprintf("request %d does not exist in project %d", in.RequestID, projectID))
		return
	}
	results, err := pipeline.RunOne(db, s.reg, in.RequestID, in.Analyzer)
	if err != nil {
		// 错误原样上报：折成 {"count":0} 会让一次真实故障看起来像"这次没发现东西"。
		writeErr(w, analyzeStatus(err), err.Error())
		return
	}
	writeJSON(w, pipeline.NewAnalyzeResponse(results))
}

// analyzeStatus 决定 pipeline 失败时的状态码：参数不可能成立（request_id 非正、analyzer
// 为空或未注册）是调用方传错（400），请求不存在是 404，其余——分析器 panic、结果集非法、
// 事务失败——是服务端（500）。
//
// 判据是 pipeline 的 typed error，不是"再查一遍注册表"：以前这里用 reg.Get(name) 判断，
// 而 RunOne 在内部会对名字做归一化，于是同一个名字在两边可以有不同结论。
func analyzeStatus(err error) int {
	switch {
	case errors.Is(err, pipeline.ErrInvalidArgument):
		return http.StatusBadRequest
	case errors.Is(err, sql.ErrNoRows):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

// handleProjectsEndpoint 把同一个 URL 的三个方法分给三个文件里的 handler：
// GET /api/projects 在 projects.go（读侧，被"读侧不许写库"的守卫逐行扫），
// POST /api/projects 在 projectcreate.go（建行），PATCH/DELETE /api/projects/{id} 在
// projectedit.go / projectdelete.go。
//
// 为什么不在一个 handler 里 if 一下：守卫是按**文件**扫的。一个文件里同时放着 GET 与 POST，
// TestReadSideCannotWriteToTheDatabase 就只能对整份文件弃权，于是下一次有人往 GET 分支里加
// 一句写库，守卫是绿的。分文件之后，"这个文件不写库"这句话仍然是一句可以机械核对的话。
func (s *Server) handleProjectsEndpoint(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		s.handleProjects(w, r)
	case http.MethodPost:
		s.handleCreateProject(w, r)
	default:
		if !allow(w, r) {
			return
		}
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST only")
	}
}

// handleProjectItem 把 /api/projects/{id} 的两个方法分给两个写侧文件：
// PATCH（编辑）在 projectedit.go，DELETE（删除）在 projectdelete.go。
//
// 它按方法分派而不是各注册一个 pattern：同一个路径只有一处 405 的措辞，且两个写端点仍然
// 住在各自的文件里，读侧守卫不需要对整份文件弃权。
func (s *Server) handleProjectItem(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPatch:
		s.handleUpdateProject(w, r)
	case http.MethodDelete:
		s.handleDeleteProject(w, r)
	default:
		if !allow(w, r) {
			return
		}
		writeErr(w, http.StatusMethodNotAllowed, "PATCH or DELETE only")
	}
}
