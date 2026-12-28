package qos

import (
	"math"
	"net/netip"
	"strings"
	"testing"
)

// TestAllocate 確認保底總和不超過扣掉冗餘後的頻寬，且多人時不會限死單一使用者。
func TestAllocate(t *testing.T) {
	for _, known := range []int{0, 1, 2, 7, 50, 400} {
		for _, exp := range []float64{0, 1, 30, 500} {
			p := allocate(500*mbit, maxFactor, known, known, exp, 20, 0)
			if sum := p.guarantee * math.Max(float64(known), exp); sum > p.total*0.8+1 {
				t.Errorf("known=%d expected=%v：保底總和 %.0f 超過可分配的 %.0f", known, exp, sum, p.total*0.8)
			}
			if p.total > 500*mbit*maxFactor || p.guarantee > p.ceil || p.ceil > p.total {
				t.Errorf("分配不合理：%+v", p)
			}
			if want := p.total * soloShare; known > 1 && p.ceil != want {
				t.Errorf("known=%d 上限 %.0f，預期 %.0f", known, p.ceil, want)
			}
		}
	}
	if p := allocate(100*mbit, maxFactor, 9, 1, 0, 20, 0); p.ceil != p.total {
		t.Error("只有一人在用時應可使用整條線路")
	}
	if p := allocate(100*mbit, maxFactor, 1, 1, 0, 20, 5*mbit); p.ceil != 5*mbit || p.guarantee != 5*mbit {
		t.Errorf("沒有套用每人上限：%+v", p)
	}
}

// TestTuner 確認只在滿載且延遲升高時調降、恢復後調回，以及調降無效時放棄。
func TestTuner(t *testing.T) {
	tu := newTuner()
	for range 100 {
		tu.step(false, true, 200)
	}
	if tu.factor != maxFactor {
		t.Error("沒有滿載時不應調降")
	}
	for range badTicks {
		tu.step(true, true, 200)
	}
	if tu.factor >= maxFactor {
		t.Error("滿載且延遲升高時應調降")
	}
	for range 200 {
		tu.step(true, false, 20)
	}
	if tu.factor != maxFactor {
		t.Errorf("延遲恢復後應調回，目前 %v", tu.factor)
	}
	low := 1.0
	for range 200 {
		tu.step(true, true, 200)
		low = min(low, tu.factor)
	}
	if low < minFactor || tu.factor != maxFactor || tu.hold == 0 {
		t.Errorf("調降無效時應恢復並暫停：%+v，最低 %v", tu, low)
	}
}

// TestBaseline 確認延遲判斷的門檻。
func TestBaseline(t *testing.T) {
	var b baseline
	for _, c := range []struct {
		rtt, loss float64
		slow      bool
	}{{20, 0, false}, {30, 0, false}, {60, 0, true}, {10, 0, false}, {30, 0, true}, {10, 8, true}} {
		if got := b.slow(c.rtt, c.loss); got != c.slow {
			t.Errorf("rtt=%v loss=%v：%v", c.rtt, c.loss, got)
		}
	}
}

// TestGroupLines 確認同一條實體線路只計算一次頻寬，沒有填寫的線路略過。
func TestGroupLines(t *testing.T) {
	ps := groupLines([]Line{
		{ID: 3, Name: "c", Iface: "wan3", Phys: "eth0", Down: 100, Up: 40},
		{ID: 2, Name: "b", Iface: "wan2", Phys: "eth0", Down: 100, Up: 40},
		{ID: 5, Name: "d", Iface: "eth1", Down: 300, Up: 0},
		{ID: 6, Name: "e", Iface: "eth2"},
		{ID: 7, Name: "bad", Iface: `x" drop`, Down: 1, Up: 1},
	})
	if len(ps) != 2 || ps[0].id != 2 || ps[0].down != 100*mbit || len(ps[0].ifaces) != 2 || ps[1].id != 5 {
		t.Fatalf("%+v", ps)
	}
	s := tableScript([]string{"lan0"}, ps)
	if strings.Contains(s, "goto up5") || !strings.Contains(s, "goto down5") || strings.Contains(s, "eth2") {
		t.Error("沒有填寫上傳的線路不應管理上傳：\n" + s)
	}
	if expected(100, ps, ps[0], 0) != 25 {
		t.Error("預計人數應依頻寬比例分配")
	}
}

// TestMinor 確認所有線路與名額的類別編號都在 16 位元內且不重複。
func TestMinor(t *testing.T) {
	seen := map[int]bool{}
	for l := 1; l <= maxLine; l++ {
		for _, s := range []int{0, 1, maxSlots, sysSlot} {
			if n := minor(l, s); n <= 0 || n > 0xffff || seen[n] {
				t.Errorf("線路 %d 名額 %d 的編號 %#x 不合法", l, s, n)
			} else {
				seen[n] = true
			}
		}
	}
}

// TestSettings 確認危險或不合理的設定會被拒絕。
func TestSettings(t *testing.T) {
	ok := Defaults()
	ok.Enabled, ok.LANs = true, []string{"br-lan", "eth1.20"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Settings){
		"沒有內網介面": func(s *Settings) { s.LANs = nil },
		"介面夾帶指令": func(s *Settings) { s.LANs = []string{`a";drop`} },
		"介面像選項":  func(s *Settings) { s.LANs = []string{"-batch"} },
		"介面換行":   func(s *Settings) { s.LANs = []string{"eth0\n"} },
		"整形介面":   func(s *Settings) { s.LANs = []string{ifbUp} },
		"重複":     func(s *Settings) { s.LANs = []string{"a", "a"} },
		"冗餘過低":   func(s *Settings) { s.Reserve = 0 },
		"人數為負":   func(s *Settings) { s.Users = -1 },
		"上限過低":   func(s *Settings) { s.UserDown = 0.01 },
		"非數字":    func(s *Settings) { s.UserUp = math.NaN() },
	} {
		s := ok
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s：應該拒絕", name)
		}
	}
}

// TestElemScript 確認 IPv4 與 IPv6 分別寫入各自的對應表。
func TestElemScript(t *testing.T) {
	s := elemScript("add", 1, map[netip.Addr]int{netip.MustParseAddr("10.0.0.2"): 1, netip.MustParseAddr("fd00::2"): 2})
	want := "add element inet scrubd_qos user1_4 { 10.0.0.2 : 5c:801 }\nadd element inet scrubd_qos user1_6 { fd00::2 : 5c:802 }\n"
	if s != want {
		t.Errorf("%q", s)
	}
}
