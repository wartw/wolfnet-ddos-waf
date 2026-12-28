package main

import (
	"slices"
	"testing"
)

// TestEdgeOf 確認對外介面的判斷：雙網卡時外部一律擋下，單一網卡時保留直接相連的內部網段。
func TestEdgeOf(t *testing.T) {
	lan, wan := iface{"lan0", nets("10.0.0.0/24", "fe80::/64"), nil}, iface{"wan0", nets("192.168.1.0/24", "fe80::/64"), nil}
	e := edgeOf(true, true, []string{"wan0", "", "wan0"}, nil, []iface{lan, wan})
	if !e.Drop || !slices.Equal(e.WANs, []string{"wan0"}) || !slices.Equal(e.Share, e.WANs) || len(e.Near) != 0 {
		t.Errorf("雙網卡：%+v", e)
	}
	idle := iface{"lan1", nets("fe80::/64"), nil} // 沒有接線或沒有設定位址的網卡不算內部介面
	e = edgeOf(true, true, []string{"wan0"}, nil, []iface{wan, idle, {"docker0", nets("172.17.0.0/16"), nil}})
	if !slices.Equal(e.Near, nets("192.168.1.0/24")) {
		t.Errorf("單一網卡：%+v", e)
	}
	e = edgeOf(true, true, []string{"wan0", "wan1"}, []string{"wan1"}, []iface{lan, wan})
	if !slices.Equal(e.Share, []string{"wan0"}) {
		t.Errorf("多線路的 NAT 不可重複處理：%+v", e)
	}
}

// TestTransitInside 確認轉送只從內部介面往外放行；共用一張網卡時只限內部網段。
func TestTransitInside(t *testing.T) {
	wan := iface{"wan0", nets("203.0.113.0/24", "fe80::/64"), nil}
	lan := iface{"lan0", nets("192.168.1.0/24"), nil}
	idle := iface{"lan1", nets("fe80::/64"), nil}
	docker := iface{"docker0", nets("172.17.0.0/16"), nil}
	got := transit(false, true, []string{"", "wan0", "wan0"}, []iface{wan, lan, idle, docker})
	if !slices.Equal(got.Inside, []string{"lan0"}) || !slices.Equal(got.Outside, []string{"wan0"}) || !slices.Equal(got.Skip, []string{"docker0"}) || !got.Guarded {
		t.Errorf("雙網卡：%+v", got)
	}
	one := iface{"eth0", nets("192.168.1.0/24", "203.0.113.0/24"), nil}
	got = transit(false, true, []string{"eth0"}, []iface{one, docker})
	if !slices.Equal(got.Inside, []string{"eth0"}) || !slices.Equal(got.Near, nets("192.168.1.0/24")) {
		t.Errorf("單一網卡：%+v", got)
	}
}
