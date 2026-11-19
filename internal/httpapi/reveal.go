// 本文件是 POST /api/projects/{id}/reveal：在**本机文件管理器**里打开一个项目的库文件。
//
// # 这个接口会起本机进程
//
// 它执行 explorer.exe / open / xdg-open 之一。服务只允许绑定回环地址（见 cmd/vhk 的 serve），
// 并且每个请求仍要过 guard（Host 必须是回环、POST 必须带 application/json）——这不是"额外
// 鉴权"，而是把"一个网页能让本机起进程"压到与其它写端点同一道边界上：跨站表单发不出
// application/json，于是预检/同源策略仍然有效。**它只适合 loopback 部署**；把服务绑到
// 0.0.0.0 就等于把"打开本机文件管理器"交给局域网。
//
// # 路径只来自注册表
//
// 请求体里没有任何路径参数：唯一来源是 Registry.ProjectDBPath(id)，它把注册表里的相对
// db_path 按当前数据目录解析，并拒绝空值、`..`、绝对路径与注册表自身。这里再做一次
// "所在目录必须在 <data>/ 之内"的防御性复核；任何解析失败都在**调用 opener 之前**返回。
//
// # 可测试性
//
// 真正起进程的实现是 systemOpener；Server.opener 可以被 SetOpener 替换成记录调用的假实现，
// 所以测试永远不会弹出窗口。
package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// Opener 是"在本机文件管理器里定位一个文件"的能力。生产实现是 systemOpener；测试注入假实现，
// 断言收到的路径与调用次数，而不真的打开窗口。
type Opener interface {
	OpenInFileManager(path string) error
}

// ErrFileManagerUnsupported 是"这个平台/环境没有可用的文件管理器 opener"。
//
// 它与"exec 失败"合并成同一个 501：对用户来说两者都是"这台机器上打不开"，区别只在诊断文本。
var ErrFileManagerUnsupported = errors.New(
	"当前系统不支持在本地文件管理器中打开（仅支持 Windows、macOS 与带桌面环境的 Linux）")

// systemOpener 按平台调用系统文件管理器。
//
// Windows 用 `explorer.exe /select,<file>`：`/select,` 是 explorer 的参数格式，逗号后面直接
// 跟路径（不再额外加引号或空格；Go 的 exec 把它作为一个 argv 传下去）。
// macOS 用 `open -R <file>`；Linux 用 `xdg-open <dir>`（xdg-open 没有"选中文件"的通用语义，
// 打开所在目录是各桌面都理解的等价动作）。
type systemOpener struct{}

func (systemOpener) OpenInFileManager(path string) error {
	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("explorer.exe", "/select,"+path)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("%w：无法启动 explorer.exe（%v）", ErrFileManagerUnsupported, err)
		}
		// explorer 通常在复用已有窗口时立刻返回，等待退出反而可能挂住；Start + Release
		// 只负责"进程起来了"，窗口是否前置由系统决定。
		if err := cmd.Process.Release(); err != nil {
			return fmt.Errorf("%w：无法释放 explorer.exe 进程（%v）", ErrFileManagerUnsupported, err)
		}
		return nil
	case "darwin":
		if err := exec.Command("open", "-R", path).Run(); err != nil {
			return fmt.Errorf("%w：无法启动访达（%v）", ErrFileManagerUnsupported, err)
		}
		return nil
	case "linux":
		dir := filepath.Dir(path)
		if err := exec.Command("xdg-open", dir).Run(); err != nil {
			return fmt.Errorf("%w：无法启动 xdg-open（%v）", ErrFileManagerUnsupported, err)
		}
		return nil
	default:
		return fmt.Errorf("%w：当前系统 %s 没有实现", ErrFileManagerUnsupported, runtime.GOOS)
	}
}

// SetOpener 替换本服务的文件管理器 opener。测试用它注入假实现，保证不会真的弹窗；
// 传 nil 恢复系统实现。
func (s *Server) SetOpener(opener Opener) {
	if opener == nil {
		opener = systemOpener{}
	}
	s.opener = opener
}

// revealResponse 是 reveal 成功的响应。path 是项目库文件的绝对路径（与 GET /api/projects
// 的 db_path 同义）；UI 需要它来告诉用户"打开的是哪一个文件"。
type revealResponse struct {
	Opened bool   `json:"opened"`
	Path   string `json:"path"`
}

// handleRevealProject 在文件管理器里定位一个项目的数据库文件。
//
// 只接受 POST：GET 会被浏览器预取、爬虫或 <img> 触发，而这是一个会起本机进程的**动作**。
//
// 状态码：
//   - 400：{id} 不是正整数；
//   - 404：项目不存在；
//   - 500：db_path 解析失败/越界、目录不存在（响应里带明确原因，**不调用 opener**）；
//   - 501：当前平台不支持，或系统 opener 启动失败（错误文本可直接给用户看）；
//   - 200：{"opened":true,"path":"<绝对路径>"}。
func (s *Server) handleRevealProject(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only: opening a local process on GET would be triggerable by prefetch or a crawler")
		return
	}
	projectID, err := projectIDFromPath(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	path, err := s.registry.ProjectDBPath(projectID)
	if err != nil {
		if errors.Is(err, store.ErrProjectNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "无法定位项目数据库："+err.Error())
		return
	}

	// 防御性复核：ProjectDBPath 已经拒绝目录外的值，这里再按"文件所在目录"核一次。
	// 删除是不可撤销的动作，reveal 只是起一个进程，但两者都不该让一个被外部改过的注册表
	// 把任意路径交给本机 shell/explorer。
	root := filepath.Clean(s.registry.DataDir())
	dir := filepath.Clean(filepath.Dir(path))
	rel, relErr := filepath.Rel(root, dir)
	if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf(
			"拒绝打开：项目库所在目录 %q 不在当前数据目录 %s 之内", dir, root))
		return
	}
	if info, statErr := os.Stat(dir); statErr != nil || !info.IsDir() {
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("拒绝打开：项目库所在目录 %q 不存在", dir))
		return
	}

	// 文件存在时定位到文件本身（explorer /select 会选中它）；文件不在了就打开目录，
	// 至少让用户看见"这个项目的文件确实没了"，而不是一个静默的失败。
	target := path
	if info, statErr := os.Stat(path); statErr != nil || info.IsDir() {
		target = dir
	}
	opener := s.opener
	if opener == nil {
		opener = systemOpener{}
	}
	if err := opener.OpenInFileManager(target); err != nil {
		writeErr(w, http.StatusNotImplemented, "无法在本地文件管理器中打开："+err.Error())
		return
	}
	writeJSONStatus(w, http.StatusOK, revealResponse{Opened: true, Path: path})
}
