package main

import (
	"net/netip"
	"slices"
	"testing"

	"scrubd/internal/autoopen"
	"scrubd/internal/policy"
)

// nets 解析多個網段。
func nets(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// TestDNSPorts 確認 DNS 只對內部網路放行，任何情況都不會變成不限制來源。
func TestDNSPorts(t *testing.T) {
	lan, wan := iface{"lan0", nets("10.0.0.0/24", "fe80::/64")}, iface{"wan0", nets("198.51.100.0/24")}
	for name, c := range map[string]struct {
		d         policy.DNSPolicy
		dhcp, wan []string
		ifs       []iface
		ifaces    []string
		src       []netip.Prefix
		n         int
	}{
		"內外網卡":       {wan: []string{"wan0"}, ifs: []iface{lan, wan}, ifaces: []string{"lan0"}, n: 2},
		"公開位址的非預設路由": {ifs: []iface{wan}, n: 0},
		"單一網卡":       {wan: []string{"lan0"}, ifs: []iface{lan}, ifaces: []string{"lan0"}, src: nets("10.0.0.0/24"), n: 2},
		"雲端主機只有公開位址": {wan: []string{"wan0"}, ifs: []iface{wan}, n: 0},
		"DHCP 介面":    {dhcp: []string{"br0"}, wan: []string{"wan0"}, ifs: []iface{wan, {"br0", nets("203.0.113.0/28")}}, ifaces: []string{"br0"}, n: 2},
		"強制 DNS 依網段": {d: policy.DNSPolicy{Enabled: true, Src: nets("10.9.0.0/16")}, wan: []string{"wan0"}, ifs: []iface{wan}, src: nets("10.9.0.0/16"), n: 2},
		"不理會容器網路":    {wan: []string{"wan0"}, ifs: []iface{wan, {"docker0", nets("172.17.0.0/16")}}, n: 0},
		"對外網卡使用內部位址": {wan: []string{"wan0"}, ifs: []iface{lan, {"wan0", nets("192.168.1.0/24")}}, ifaces: []string{"lan0"}, n: 2},
	} {
		got := dnsPorts(53, c.d, c.dhcp, c.wan, c.ifs)
		if len(got) != c.n {
			t.Errorf("%s：%+v", name, got)
			continue
		}
		for _, p := range got {
			if !slices.Equal(p.Ifaces, c.ifaces) || !slices.Equal(p.Src, c.src) || len(p.Ifaces)+len(p.Src) == 0 {
				t.Errorf("%s：%+v", name, p)
			}
			if len(p.Src) == 0 && len(p.Near) == 0 {
				t.Errorf("%s 沒有備用的來源限制", name)
			}
		}
	}
}

// TestListening 確認只聽本機的服務不會放行。
func TestListening(t *testing.T) {
	for in, want := range map[string]autoopen.Port{":443": {Port: 443}, "0.0.0.0:80": {Port: 80}, "[::]:80": {Port: 80}, "192.0.2.1:22": {Port: 22, Dst: netip.MustParseAddr("192.0.2.1")},
		"127.0.0.1:9443": {}, "[::1]:9443": {}, "localhost:1": {}, "": {}} {
		if got, ok := listening("", "", in); ok != (want.Port != 0) || got.Port != want.Port || got.Dst != want.Dst {
			t.Errorf("%q：%+v %v", in, got, ok)
		}
	}
}
