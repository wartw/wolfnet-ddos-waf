package admin

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"scrubd/internal/hostctl"
	"scrubd/internal/sdwan"
)

// TestListenKept 確認不能移除管理介面綁定的位址。
func TestListenKept(t *testing.T) {
	p := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	old := []hostctl.NetIface{{NetConfig: hostctl.NetConfig{Iface: "eth0", Addrs: p}}}
	for _, c := range []struct {
		listen string
		n      hostctl.NetConfig
		ok     bool
	}{
		{"192.0.2.1:9443", hostctl.NetConfig{Iface: "eth0", Mode: "dhcp"}, false},
		{"192.0.2.1:9443", hostctl.NetConfig{Iface: "eth0", Mode: "static", Addrs: p}, true},
		{"192.0.2.1:9443", hostctl.NetConfig{Iface: "eth1", Mode: "dhcp"}, true},
		{":9443", hostctl.NetConfig{Iface: "eth0", Mode: "none"}, true},
		{"127.0.0.1:9443", hostctl.NetConfig{Iface: "eth0", Mode: "none"}, true},
	} {
		if err := listenKept(c.listen, old, c.n); (err == nil) != c.ok {
			t.Errorf("%s %+v：%v", c.listen, c.n, err)
		}
	}
}

// TestOwnedBy 確認由多線路設定位址的網卡會被辨識，包含 PPPoE 撥號用的網卡。
func TestOwnedBy(t *testing.T) {
	ls := []sdwan.Line{{Name: "A", Enabled: true, Type: "pppoe", Iface: "wan1", Parent: "eth0"}, {Name: "B", Enabled: true, Type: "system", Iface: "eth1"}, {Name: "C", Type: "dhcp", Iface: "eth2"}}
	for i, want := range map[string]int{"eth0": 1, "eth1": 0, "eth2": 0} {
		if got := ownedBy(ls, i); len(got) != want {
			t.Errorf("%s 得到 %v", i, got)
		}
	}
}

// TestIdentityNeedsCode 確認修改校時需要動態碼，檢視者完全不能使用。
func TestIdentityNeedsCode(t *testing.T) {
	s := accessServer(t, ":9443")
	s.d.Host = hostctl.NewClient("", s.d.Events, s.d.Log)
	body := `{"hostname":"gw","zone":"Asia/Taipei","ntp":[],"code":"abc"}`
	if code, out := ask(s, session(s, "admin"), "198.51.100.9", "POST", "/api/host/identity", body); code != http.StatusBadRequest || !strings.Contains(out, "動態碼") {
		t.Error(code, out)
	}
	for _, p := range []string{"identity", "network", "network/state"} {
		if code, _ := ask(s, session(s, "viewer"), "198.51.100.9", "GET", "/api/host/"+p, ""); code != http.StatusForbidden {
			t.Error(p, code)
		}
	}
}
