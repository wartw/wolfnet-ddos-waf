package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPrepareKernel 確認只有閘道模式才開啟轉送，而且不覆蓋管理者自訂的核心設定。
func TestPrepareKernel(t *testing.T) {
	for _, x := range []struct {
		name, mode   string
		custom       bool
		forward, max string
	}{
		{"閘道", "gateway", false, "1", "1048576"},
		{"閘道且已自訂", "gateway", true, "1", "0"},
		{"單機", "host", false, "0", "0"},
	} {
		t.Run(x.name, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "sys") + "/"
			for _, s := range append(append([][2]string{}, forwarding...), tuning...) {
				if strings.Contains(s[0], "ipv6") {
					continue // 模擬沒有 IPv6 的核心
				}
				if err := os.MkdirAll(filepath.Dir(root+s[0]), 0o755); err != nil {
					t.Fatal(err)
				}
				os.WriteFile(root+s[0], []byte("0"), 0o644)
			}
			custom := filepath.Join(dir, "custom")
			if x.custom {
				os.WriteFile(custom, nil, 0o644)
			}
			conf := filepath.Join(dir, "scrubd.yaml")
			body := "node: {name: t, data_dir: " + dir + "}\nscrub: {mode: " + x.mode + "}\n"
			if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := prepareKernel(conf, root, custom); err != nil {
				t.Fatal(err)
			}
			for path, want := range map[string]string{"net/ipv4/ip_forward": x.forward, "net/netfilter/nf_conntrack_max": x.max} {
				if b, _ := os.ReadFile(root + path); string(b) != want {
					t.Errorf("%s = %s，應為 %s", path, b, want)
				}
			}
		})
	}
}
