package hostctl

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// prefixes 把文字轉成位址清單。
func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// addrs 把文字轉成 IP 清單。
func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// TestNetValidate 確認會讓網路中斷或寫壞設定檔的內容被拒絕。
func TestNetValidate(t *testing.T) {
	for _, c := range []struct {
		name string
		n    NetConfig
		ok   bool
	}{
		{"DHCP", NetConfig{Iface: "eth0", Mode: ModeDHCP}, true},
		{"不設定", NetConfig{Iface: "eth0", Mode: ModeNone}, true},
		{"內部網路沒有閘道", NetConfig{Iface: "eth0.10", Mode: ModeStatic, Addrs: prefixes("10.0.0.1/24")}, true},
		{"雙協定", NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.2/24", "2001:db8::2/64"), Gateways: addrs("192.0.2.1", "fe80::1")}, true},
		{"點對點", NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.0/31"), Gateways: addrs("192.0.2.1")}, true},
		{"介面名稱有換行", NetConfig{Iface: "eth0\n[Link]", Mode: ModeDHCP}, false},
		{"介面名稱有路徑", NetConfig{Iface: "../x", Mode: ModeDHCP}, false},
		{"回送介面", NetConfig{Iface: "lo", Mode: ModeDHCP}, false},
		{"沒有 IP", NetConfig{Iface: "eth0", Mode: ModeStatic}, false},
		{"網段位址", NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.0/24")}, false},
		{"廣播位址", NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.127/25")}, false},
		{"閘道不在網段", NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.2/24"), Gateways: addrs("198.51.100.1")}, false},
		{"閘道是自己", NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.2/24"), Gateways: addrs("192.0.2.2")}, false},
		{"兩個 IPv4 閘道", NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.2/24"), Gateways: addrs("192.0.2.1", "192.0.2.3")}, false},
		{"DNS 有介面代號", NetConfig{Iface: "eth0", Mode: ModeDHCP, DNS: addrs("fe80::1%a")}, false},
		{"DHCP 指定 IP", NetConfig{Iface: "eth0", Mode: ModeDHCP, Addrs: prefixes("192.0.2.2/24")}, false},
		{"沒有連線方式", NetConfig{Iface: "eth0"}, false},
	} {
		if err := c.n.Validate(); (err == nil) != c.ok {
			t.Errorf("%s：%v", c.name, err)
		}
	}
}

// TestNetworkd 確認改位址時保留 VLAN、MTU 與靜態路由，並移除舊的位址與閘道。
func TestNetworkd(t *testing.T) {
	old := "[Match]\nPermanentMACAddress=52:54:00:00:00:01\nName=eth0\n\n[Link]\nMTUBytes=9000\n\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=ipv6\nAddress=192.0.2.9/24\nDNS=192.0.2.53\nVLAN=eth0.10\nVLAN=eth0.20\n\n[Route]\nDestination=0.0.0.0/0\nGateway=192.0.2.1\n\n[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.7\n\n[DHCP]\nRouteMetric=100\nUseMTU=true\n"
	n := NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("198.51.100.2/24"), Gateways: addrs("198.51.100.1"), DNS: addrs("1.1.1.1")}
	want := "[Match]\nName=eth0\n\n[Network]\nAddress=198.51.100.2/24\nGateway=198.51.100.1\nDNS=1.1.1.1\nVLAN=eth0.10\nVLAN=eth0.20\n\n[Link]\nMTUBytes=9000\n\n[Route]\nDestination=10.0.0.0/8\nGateway=192.0.2.7\n"
	_, got, _ := strings.Cut(n.networkd(old), "\n")
	if got != want {
		t.Errorf("固定 IP 得到：\n%s", got)
	}
	if again := n.networkd("#\n" + got); !strings.HasSuffix(again, want) { // 重複套用不會累積
		t.Errorf("再次套用得到：\n%s", again)
	}
	if s := (NetConfig{Iface: "eth0", Mode: ModeDHCP}).networkd(old); !strings.Contains(s, "DHCP=yes\nVLAN=eth0.10") || !strings.Contains(s, "[DHCP]\nRouteMetric=100") || strings.Contains(s, "192.0.2") {
		t.Errorf("DHCP 得到：\n%s", s)
	}
	if s := (NetConfig{Iface: "eth0", Mode: ModeNone}).networkd(old); !strings.HasSuffix(s, "Name=eth0\n\n[Link]\nUnmanaged=yes\n") {
		t.Errorf("不設定得到：\n%s", s)
	}
}

// TestNMArgs 確認 NetworkManager 的參數。
func TestNMArgs(t *testing.T) {
	arg := func(args []string, key string) string {
		for i := 3; i+1 < len(args); i += 2 {
			if args[i] == key {
				return args[i+1]
			}
		}
		return "沒有"
	}
	off := func(f string) string { return map[string]string{"ipv4": "auto", "ipv6": "disabled"}[f] }
	a := NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.2/24", "192.0.2.3/24"), Gateways: addrs("192.0.2.1"), DNS: addrs("1.1.1.1", "2606:4700::1111")}.nmArgs("x", off)
	for k, v := range map[string]string{"ipv4.method": "manual", "ipv4.addresses": "192.0.2.2/24,192.0.2.3/24", "ipv4.gateway": "192.0.2.1", "ipv4.dns": "1.1.1.1", "ipv6.method": "disabled", "ipv6.dns": "", "ipv6.addresses": ""} {
		if got := arg(a, k); got != v {
			t.Errorf("%s 得到 %q", k, got)
		}
	}
	a = NetConfig{Iface: "eth0", Mode: ModeDHCP}.nmArgs("x", func(string) string { return "manual" })
	if arg(a, "ipv4.method") != "auto" || arg(a, "ipv6.method") != "auto" || arg(a, "ipv4.ignore-auto-dns") != "no" {
		t.Error(a)
	}
}

// TestInterfacesModes 確認 ifupdown 的雙協定與不設定，以及 DNS 的讀取。
func TestInterfacesModes(t *testing.T) {
	old := "auto eth0\niface eth0 inet dhcp\n"
	got := NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: prefixes("192.0.2.2/24", "2001:db8::2/64"), Gateways: addrs("2001:db8::1"), DNS: addrs("1.1.1.1", "9.9.9.9")}.interfaces(old)
	want := "\nauto eth0\niface eth0 inet static\n    address 192.0.2.2/24\n    dns-nameservers 1.1.1.1 9.9.9.9\niface eth0 inet6 static\n    address 2001:db8::2/64\n    gateway 2001:db8::1\n"
	if got != want {
		t.Errorf("得到：\n%s", got)
	}
	if dns, on := ifaceDNS(got, "eth0"); !on || strings.TrimSpace(dns) != "1.1.1.1 9.9.9.9" {
		t.Error(dns, on)
	}
	if s := (NetConfig{Iface: "eth0", Mode: ModeNone}).interfaces(old); s != "" {
		t.Errorf("得到：\n%s", s)
	}
}

// TestRestoreFiles 確認換回時還原內容、補回刪除的檔案並移除新增的檔案。
func TestRestoreFiles(t *testing.T) {
	d := t.TempDir()
	a, b, c := filepath.Join(d, "a"), filepath.Join(d, "b"), filepath.Join(d, "c")
	os.WriteFile(a, []byte("舊"), 0o600)
	os.WriteFile(b, []byte("不變"), 0o644)
	old, err := snapshot([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(a)
	os.WriteFile(c, []byte("新增"), 0o600)
	changed, err := restoreFiles(old, []string{b, c}, true)
	if err != nil || strings.Join(changed, " ") != a+" "+c {
		t.Fatal(changed, err)
	}
	fi, err := os.Stat(a)
	if s, _ := os.ReadFile(a); err != nil || string(s) != "舊" || fi.Mode().Perm() != 0o600 {
		t.Error(string(s), err)
	}
	if _, err := os.Stat(c); err == nil {
		t.Error("新增的檔案沒有移除")
	}
}

// TestNetExpired 確認逾時、重新開機與套用到一半都會換回。
func TestNetExpired(t *testing.T) {
	p := netPending{Boot: "a", Deadline: 100, Applied: true}
	if p.expired("a", 99) || !p.expired("a", 100) || !p.expired("b", 1) {
		t.Error("期限判斷不正確")
	}
	if p.Applied = false; !p.expired("a", 1) {
		t.Error("沒有套用完成應該換回")
	}
}

// TestIdentity 確認主機名稱、時區與校時伺服器的檢查。
func TestIdentity(t *testing.T) {
	good := Identity{Hostname: "GW-1.example", Zone: "Asia/Taipei", NTP: []string{"time.stdtime.gov.tw", "192.0.2.1", "2001:db8::1"}}
	if err := good.Validate(); err != nil {
		t.Error(err)
	}
	for _, f := range []func(*Identity){
		func(x *Identity) { x.Hostname = "a b" }, func(x *Identity) { x.Hostname = "-a" }, func(x *Identity) { x.Hostname = "" },
		func(x *Identity) { x.Zone = "../../etc/passwd" }, func(x *Identity) { x.Zone = "" }, func(x *Identity) { x.Zone = "/etc" },
		func(x *Identity) { x.NTP = []string{"a\nb"} }, func(x *Identity) { x.NTP = []string{"a b"} }, func(x *Identity) { x.NTP = []string{"fe80::1%x y"} },
	} {
		x := good
		if f(&x); x.Validate() == nil {
			t.Errorf("接受了 %+v", x)
		}
	}
}

// TestChrony 確認指定伺服器後可以完整恢復原本的內容。
func TestChrony(t *testing.T) {
	old := "# 註解\npool 2.rocky.pool.ntp.org iburst\nsourcedir /run/chrony-dhcp\nmakestep 1.0 3\n"
	one := chronyServers(old, []string{"a.example"})
	want := "# 註解\n#scrubd# pool 2.rocky.pool.ntp.org iburst\n#scrubd# sourcedir /run/chrony-dhcp\nmakestep 1.0 3\n" + chronyBegin + "\nserver a.example iburst\n" + chronyEnd + "\n"
	if one != want {
		t.Errorf("得到：\n%s", one)
	}
	if two := chronyServers(one, []string{"a.example"}); two != want {
		t.Errorf("重複套用得到：\n%s", two)
	}
	if back := chronyServers(one, nil); back != old {
		t.Errorf("恢復後得到：\n%s", back)
	}
}

// TestHostsName 確認只改 127.0.1.1 這一行。
func TestHostsName(t *testing.T) {
	if got := hostsName("127.0.0.1 localhost\n127.0.1.1 old\n10.0.0.1 x\n", "gw.example"); got != "127.0.0.1 localhost\n127.0.1.1\tgw.example gw\n10.0.0.1 x\n" {
		t.Error(got)
	}
}
