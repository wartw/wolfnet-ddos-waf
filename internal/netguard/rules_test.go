package netguard

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

// sample 是單元測試共用的網路現況。
func sample() View {
	p := netip.MustParsePrefix
	return View{Ifaces: []Iface{{Name: "lan", MTU: 1500}, {Name: "ppp0", MTU: 1492, WAN: true}},
		Routes: []Route{{Iface: "lan", Dst: p("10.0.0.0/24")}, {Iface: "lan", Dst: p("10.9.0.0/16"), Gw: netip.MustParseAddr("10.0.0.9"), MAC: "02:00:00:00:00:09"}},
		Path:   map[string]int{}}
}

// TestClamps 確認 MSS 的來源與優先順序。
func TestClamps(t *testing.T) {
	s, v := Defaults(), sample()
	check := func(want ...Clamp) {
		t.Helper()
		got := clamps(s, v)
		if len(got) != len(want) {
			t.Fatalf("%+v", got)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("得到 %+v，應為 %+v", got[i], want[i])
			}
		}
	}
	check(Clamp{"ppp0", 1492, "iface", 1452, 1432})
	v.Path["ppp0"] = 1400
	check(Clamp{"ppp0", 1400, "path", 1360, 1340})
	s.MSS.Manual["ppp0"] = 1450
	check(Clamp{"ppp0", 1450, "manual", 1410, 1390})
	s.MSS.Manual["ppp0"] = 9000 // 不可超過介面本身的大小
	check(Clamp{"ppp0", 1492, "manual", 1452, 1432})
	s.MSS.Manual, v.Ifaces[0].MTU, v.Ifaces[1].MTU = nil, 9000, 1500 // 內部使用巨型封包
	v.Path["ppp0"] = 0
	check(Clamp{"ppp0", 1500, "iface", 1460, 1440})
	s.MSS.Enabled = false
	check()
}

// TestScript 確認規則內容隨模式與設定改變。
func TestScript(t *testing.T) {
	s, v := Defaults(), sample()
	full := script(s, Options{Gateway: true}, v)
	for _, want := range []string{"goto x_spoof", "jump loop_wan", "ether saddr 02:00:00:00:00:09 ip daddr 10.9.0.0/16", "masquerade", "priority -450"} {
		if !strings.Contains(full, want) {
			t.Errorf("缺少 %q", want)
		}
	}
	host := script(s, Options{}, v)
	if strings.Contains(host, "hook forward") || strings.Contains(host, "masquerade") {
		t.Error("單機模式不應處理轉送流量")
	}
	dry := script(s, Options{Gateway: true, DryRun: true}, v)
	if strings.Contains(dry, "goto x_") || strings.Contains(dry, "counter name g_spoof drop") || !strings.Contains(dry, "masquerade") {
		t.Error("觀察模式不可丟棄，但仍要修正 NAT")
	}
	for _, it := range Items {
		s.Actions[it.ID] = ActOff
	}
	if off := script(s, Options{Gateway: true}, v); strings.Contains(off, "jump x_") || strings.Contains(off, "goto x_") {
		t.Error("關閉後不應檢查")
	}
	// 較小的網段必須先比對，否則會把正常流量當成迴圈。
	_, rules := macLoops(v, "drop")
	if got := rules["lan"]; len(got) != 3 || !strings.Contains(got[0], "10.0.0.0/24 return") {
		t.Errorf("%q", got)
	}
	if f := badFlags(); strings.Contains(f, "0x2,") || strings.Contains(f, "0x12,") || !strings.Contains(f, "0x29,") {
		t.Error("旗標組合不正確：", f)
	}
}

// TestSettings 確認不合法的設定會被拒絕，損壞的設定檔會改用預設值。
func TestSettings(t *testing.T) {
	for name, change := range map[string]func(*Settings){
		"未知項目":     func(s *Settings) { s.Actions["x"] = ActBlock },
		"未知動作":     func(s *Settings) { s.Actions[Loop] = "drop" },
		"介面注入":     func(s *Settings) { s.WANs = []string{`a" accept`} },
		"MTU 介面注入": func(s *Settings) { s.MSS.Manual[`a"`] = 1400 },
		"MTU 過小":   func(s *Settings) { s.MSS.Manual["a"] = 100 },
		"連接埠":      func(s *Settings) { s.Services[0].Ports = "" },
		"協定":       func(s *Settings) { s.Services[0].Proto = "tcp drop" },
		"沒有上限":     func(s *Settings) { s.Services[0].PerSource = 0 },
		"ping":     func(s *Settings) { s.ICMPRate = 0 },
	} {
		s := Defaults()
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s 應該被拒絕", name)
		}
	}
	if s := Defaults(); s.Validate() != nil {
		t.Error("預設值必須合法")
	}
	if _, err := load(filepath.Join(t.TempDir(), "none")); err != nil {
		t.Error(err)
	}
}
