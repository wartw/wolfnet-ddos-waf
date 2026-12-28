package main

import (
	"slices"
	"testing"
)

// TestEdgeOf 確認對外介面的判斷：雙網卡時外部一律擋下，單一網卡時保留直接相連的內部網段。
func TestEdgeOf(t *testing.T) {
	lan, wan := iface{"lan0", nets("10.0.0.0/24", "fe80::/64")}, iface{"wan0", nets("192.168.1.0/24", "fe80::/64")}
	e := edgeOf(true, true, []string{"wan0", "", "wan0"}, nil, []iface{lan, wan})
	if !e.Drop || !slices.Equal(e.WANs, []string{"wan0"}) || !slices.Equal(e.Share, e.WANs) || len(e.Near) != 0 {
		t.Errorf("雙網卡：%+v", e)
	}
	idle := iface{"lan1", nets("fe80::/64")} // 沒有接線或沒有設定位址的網卡不算內部介面
	e = edgeOf(true, true, []string{"wan0"}, nil, []iface{wan, idle, {"docker0", nets("172.17.0.0/16")}})
	if !slices.Equal(e.Near, nets("192.168.1.0/24")) {
		t.Errorf("單一網卡：%+v", e)
	}
	e = edgeOf(true, true, []string{"wan0", "wan1"}, []string{"wan1"}, []iface{lan, wan})
	if !slices.Equal(e.Share, []string{"wan0"}) {
		t.Errorf("多線路的 NAT 不可重複處理：%+v", e)
	}
}

// TestInsideOf 確認只有內部介面可以對外轉送；共用一張網卡時只限內部網段。
func TestInsideOf(t *testing.T) {
	nets := func(s ...string) (out []netip.Prefix) {
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return
	}
	wan := iface{"wan0", nets("203.0.113.0/24", "fe80::/64")}
	lan := iface{"lan0", nets("192.168.1.0/24")}
	docker := iface{"docker0", nets("172.17.0.0/16")}
	if got := insideOf([]string{"wan0"}, []iface{wan, lan, docker}); len(got) != 1 || got[0].Iface != "lan0" || got[0].Src != nil {
		t.Errorf("得到 %+v", got)
	}
	one := iface{"eth0", nets("192.168.1.0/24", "203.0.113.0/24")}
	if got := insideOf([]string{"eth0"}, []iface{one, docker}); len(got) != 1 || len(got[0].Src) != 1 || got[0].Src[0].String() != "192.168.1.0/24" {
		t.Errorf("得到 %+v", got)
	}
	if got := insideOf(nil, []iface{lan}); got != nil {
		t.Errorf("沒有對外介面卻得到 %+v", got)
	}
}
