package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 默认必须只绑回环：M1 没有认证，绑到所有网卡等于把采集库暴露给局域网。
func TestDefaultAddrIsLoopback(t *testing.T) {
	if !isLoopbackAddr(defaultAddr) {
		t.Fatalf("defaultAddr = %q, want a loopback address", defaultAddr)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"127.0.0.2:8080", true},
		{"localhost:8080", true},
		{"LOCALHOST:8080", true},
		{"[::1]:8080", true},
		{"0.0.0.0:8080", false},
		{":8080", false}, // 空 host = 所有网卡
		{"[::]:8080", false},
		{"192.168.1.5:8080", false},
		{"example.com:8080", false},
		{"not-an-address", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isLoopbackAddr(c.addr); got != c.want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", c.addr, got, c.want)
		}
	}
}

// listenURL 打印给操作者的地址必须能直接点开："-addr :8080" 这种空 host 的写法
// 如果原样打印成 http://:8080/ 就是个坏 URL，实际能连的是回环地址。
func TestListenURL(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"127.0.0.1:8080", "http://127.0.0.1:8080/"},
		{":8080", "http://127.0.0.1:8080/"},
		{":0", "http://127.0.0.1:0/"},
		{"0.0.0.0:8080", "http://0.0.0.0:8080/"},
		{"[::1]:8080", "http://[::1]:8080/"},
		{"localhost:8080", "http://localhost:8080/"},
	}
	for _, c := range cases {
		if got := listenURL(c.addr); got != c.want {
			t.Errorf("listenURL(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

// TestDataDirEnvOverridesTheExeSiblingDir 钉住一件事：设了 VHK_DATA_DIR 就用它，
// 而且是**解析后的绝对路径**——`go run` 的场景下相对路径会随工作目录变化，
// 打印出来的必须就是实际用的那个目录。
func TestDataDirEnvOverridesTheExeSiblingDir(t *testing.T) {
	base := t.TempDir()
	want := filepath.Join(base, "named")
	t.Setenv(DataDirEnv, want)

	got, err := resolveDataDir()
	if err != nil {
		t.Fatalf("resolveDataDir with %s set: %v", DataDirEnv, err)
	}
	absWant, _ := filepath.Abs(want)
	if got != absWant {
		t.Fatalf("want the named dir %s, got %s", absWant, got)
	}
	if fi, err := os.Stat(got); err != nil || !fi.IsDir() {
		t.Fatalf("the named dir must exist and be a directory: %v", err)
	}
}

// TestDataDirEnvFailsInsteadOfFallingBack 钉住那个**不同**的方向：
// exe 同级不可写时退回主目录并提示（因为没人点名）；
// 点名了 VHK_DATA_DIR 却不可用时必须报错——悄悄换一个库，使用者会在空库面前以为数据丢了。
func TestDataDirEnvFailsInsteadOfFallingBack(t *testing.T) {
	base := t.TempDir()
	blocker := filepath.Join(base, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	// blocker 是文件，它下面的路径无法成为目录。
	t.Setenv(DataDirEnv, filepath.Join(blocker, "data"))

	got, err := resolveDataDir()
	if err == nil {
		t.Fatalf("want an error for an unusable %s, got dir %q", DataDirEnv, got)
	}
	if !strings.Contains(err.Error(), DataDirEnv) {
		t.Fatalf("the error must name %s so the user knows which setting is wrong: %v", DataDirEnv, err)
	}
	if got != "" {
		t.Fatalf("on failure the dir must be empty, not a silent substitute: %q", got)
	}
	// 关键：不能退回主目录。
	home, _ := os.UserHomeDir()
	if home != "" && strings.HasPrefix(got, home) {
		t.Fatalf("must not fall back to the home dir when %s was named", DataDirEnv)
	}
}

// TestBlankDataDirEnvIsTreatedAsUnset 钉住空白值不会被当成"用户点名了空目录"。
func TestBlankDataDirEnvIsTreatedAsUnset(t *testing.T) {
	t.Setenv(DataDirEnv, "   ")
	got, err := resolveDataDir()
	if err != nil {
		t.Fatalf("blank %s must behave as unset, got error: %v", DataDirEnv, err)
	}
	if strings.TrimSpace(got) == "" {
		t.Fatalf("want a real directory, got %q", got)
	}
}
