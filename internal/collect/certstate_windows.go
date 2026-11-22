// 本文件回答一个问题：**用户装没装我们的根证书**，以及能不能一键装/卸。
//
// # 为什么检测不用 certutil
//
// 实测（2026-11-21）：`certutil -store -user Root <不存在的指纹>` 的**退出码是 0**，
// 只有输出文字里说找不到。靠退出码判断"没装"会得出"装了"；靠解析输出又会随系统语言变化
// （中文 Windows 与英文 Windows 的输出是两套文字）。两条都不可靠。
//
// 所以检测走**注册表**：证书一旦真的进了当前用户的 Root 存储，就会有
// `HKCU\Software\Microsoft\SystemCertificates\Root\Certificates\<SHA1 指纹>` 这个子键。
// 这是写进存储的物理痕迹，与界面语言无关。
//
// # 为什么还要"三态"
//
// 注册表子键只覆盖**物理装进存储**的证书；Windows 还会把自动更新下发的根证书聚合进来，
// 那些不在这个键下。反过来，某些组策略/企业环境可能只读其中一个位置。于是：
//
//	两处都查到          → installed
//	两处都没有          → missing
//	一处一处不一致/读不动 → unknown（并说明原因）
//
// 把"读不动"当成"没装"是最坏的结论：用户会去重装一张已经存在的证书。
package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// CertState 描述"我们的证书在这台机器上的存在情况"。
type CertState struct {
	// InstalledUser / InstalledMachine 是两处注册表各自的结论。
	InstalledUser    bool `json:"installed_user"`
	InstalledMachine bool `json:"installed_machine"`
	// State 是给人看的结论：installed / missing / unknown。
	State string `json:"install_state"`
	// Why 说明这个结论是怎么来的（unknown 时是原因）。
	Why string `json:"install_why"`
}

const (
	hkeyCurrentUser  = syscall.Handle(0x80000001)
	hkeyLocalMachine = syscall.Handle(0x80000002)
	keyRead          = 0x0001
	keyWow64_64      = 0x0100
	errFileNotFound  = syscall.Errno(2)
	errPathNotFound  = syscall.Errno(3)
	certSubKeyFmt    = `Software\Microsoft\SystemCertificates\Root\Certificates\%s`
)

// DetectCert 检查指纹为 fp 的证书在两处根存储里的存在情况。
//
// 它只读，不改任何东西。
func DetectCert(fp string) CertState {
	user, userErr := registryHasCert(hkeyCurrentUser, fp)
	machine, machineErr := registryHasCert(hkeyLocalMachine, fp)
	st := CertState{
		InstalledUser:    user,
		InstalledMachine: machine,
	}
	switch {
	case userErr != nil || machineErr != nil:
		st.State = "unknown"
		parts := []string{}
		if userErr != nil {
			parts = append(parts, "当前用户存储读不动："+userErr.Error())
		}
		if machineErr != nil {
			parts = append(parts, "本机存储读不动："+machineErr.Error())
		}
		st.Why = strings.Join(parts, "；")
	case user || machine:
		st.State = "installed"
		where := []string{}
		if user {
			where = append(where, "当前用户")
		}
		if machine {
			where = append(where, "本机（所有用户）")
		}
		st.Why = "在 " + strings.Join(where, " 与 ") + " 的根证书存储里找到它"
	default:
		st.State = "missing"
		st.Why = "两处根证书存储里都没有这个指纹"
	}
	return st
}

// registryHasCert 报告某个根存储里有没有这个指纹。返回 (存在, 错误)。
func registryHasCert(root syscall.Handle, fp string) (bool, error) {
	path := fmt.Sprintf(certSubKeyFmt, strings.ToUpper(fp))
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	var h syscall.Handle
	// KEY_WOW64_64KEY：本程序是 64 位，但显式声明可以避免在 32 位宿主上被重定向到
	// WOW6432Node 那个空壳里。
	if err := syscall.RegOpenKeyEx(root, p, 0, keyRead|keyWow64_64, &h); err != nil {
		if errors.Is(err, errFileNotFound) || errors.Is(err, errPathNotFound) {
			return false, nil
		}
		return false, err
	}
	_ = syscall.RegCloseKey(h)
	return true, nil
}

// certutilPath 返回系统 certutil 的绝对路径。
//
// 显式拼路径而不是扫 PATH：本项目从不在 PATH 里找可执行文件（spec 约束 C10），
// 而这个文件的位置在 Windows 上是固定的。
func certutilPath() (string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	p := filepath.Join(root, "System32", "certutil.exe")
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("collect: certutil not found at %s: %w", p, err)
	}
	return p, nil
}

// InstallUserRoot 把证书装进**当前用户**的根存储。
//
// 选当前用户而不是本机：装本机要管理员权限，而这个功能的使用者是普通权限的渗透工程师。
// 当前用户根存储对 Chrome / Edge / Go 程序都生效，覆盖面足够。
func InstallUserRoot(certPath string) error {
	out, err := runCertutil("-addstore", "-f", "-user", "Root", certPath)
	if err != nil {
		return fmt.Errorf("collect: certutil -addstore failed: %w: %s", err, condense(out))
	}
	return nil
}

// UninstallUserRoot 按指纹从当前用户根存储删掉这张证书。
func UninstallUserRoot(fp string) error {
	out, err := runCertutil("-delstore", "-user", "Root", strings.ToUpper(fp))
	if err != nil {
		return fmt.Errorf("collect: certutil -delstore failed: %w: %s", err, condense(out))
	}
	return nil
}

// runCertutil 跑一次 certutil，带超时，返回合并后的输出。
//
// 超时是必须的：`-addstore` 在桌面上会弹一个系统的确认框。用户不在电脑前时它会一直等，
// 而接口不能因此永久挂住。
func runCertutil(args ...string) (string, error) {
	bin, err := certutilPath()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	// 不弹窗：certutil 的确认框是它以交互方式启动时的行为，给一个隐藏窗口避免抢焦点。
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	runErr := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return buf.String(), errors.New("timed out after 30s (the Windows certificate prompt may be waiting for a click)")
	}
	return buf.String(), runErr
}

// condense 把 certutil 的多行输出压成一行可读的错误尾巴。
//
// 输出有中文/英文两套，且带一堆分隔线；界面上要的是"哪一句说错了"。
func condense(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(no output)"
	}
	lines := strings.Split(s, "\n")
	keep := make([]string, 0, 3)
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "CertUtil:") && len(keep) > 0 {
			continue
		}
		keep = append(keep, ln)
		if len(keep) == 3 {
			break
		}
	}
	out := strings.Join(keep, " / ")
	if len(out) > 400 {
		out = out[:400] + "…"
	}
	return out
}
