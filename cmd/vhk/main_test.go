package main

import "testing"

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
