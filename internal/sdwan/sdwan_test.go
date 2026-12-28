package sdwan

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"scrubd/internal/wan"
)

// two 是兩條系統線路的基本設定。
func two() Config {
	c := Defaults()
	c.Enabled = true
	c.Lines = []Line{{ID: 1, Name: "主線", Iface: "w1", Enabled: true, NAT4: true}, {ID: 2, Name: "備援", Iface: "w2", Enabled: true, NAT4: true}}
	return c
}

// TestValidate 確認不合法與矛盾的設定都會被拒絕。
func TestValidate(t *testing.T) {
	ok := two()
	ok.Rules = []Rule{{Enabled: true, Proto: "tcp", Ports: "443", Apps: []string{"youtube"}, Domains: []string{"*.Example.com"}, Use: Strategy{Mode: ModeQuality, Lines: []int{2}}, Strict: true}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.Rules[0].Domains[0] != "example.com" || ok.Rules[0].Use.Stick != StickSource {
		t.Fatalf("%+v", ok.Rules[0])
	}
	ppp := func(c *Config) {
		for i := range c.Lines {
			c.Lines[i].Type, c.Lines[i].Parent, c.Lines[i].User, c.Lines[i].Password = wan.TypePPPoE, "eth1", "u", "p"
		}
	}
	for name, f := range map[string]func(*Config){
		"介面注入":    func(c *Config) { c.Lines[0].Iface = `w1" accept` },
		"撥號網卡注入":  func(c *Config) { ppp(c); c.Lines[0].Parent = "a b" },
		"介面重複":    func(c *Config) { c.Lines[1].Iface = "w1" },
		"編號重複":    func(c *Config) { c.Lines[1].ID = 1 },
		"編號過大":    func(c *Config) { c.Lines[1].ID = 17 },
		"沒有啟用的線路": func(c *Config) { c.Lines[0].Enabled, c.Lines[1].Enabled = false, false },
		"沒有檢查目標":  func(c *Config) { c.Check.Targets = nil },
		"目標為本機":   func(c *Config) { c.Check.Targets[0].Addr = netip.MustParseAddr("127.0.0.1") },
		"規則線路不存在": func(c *Config) { c.Default.Lines = []int{3} },
		"嚴格但沒選線路": func(c *Config) { c.Rules = []Rule{{Proto: "any", Strict: true, Use: Strategy{Mode: ModeFailover}}} },
		"從線路進入": func(c *Config) {
			c.Rules = []Rule{{Proto: "any", IfIn: []string{"w1"}, Use: Strategy{Mode: ModeFailover}}}
		},
		"固定 IP 缺閘道": func(c *Config) {
			c.Lines[0].Type, c.Lines[0].Addresses = wan.TypeStatic, []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24")}
		},
		"密碼換行":     func(c *Config) { ppp(c); c.Lines[0].Password = "a\nplugin x" },
		"共用線路速率不同": func(c *Config) { ppp(c); c.Lines[0].DownMbps = 100 },
		"應用不存在": func(c *Config) {
			c.Rules = []Rule{{Proto: "any", Apps: []string{"nope"}, Use: Strategy{Mode: ModeFailover}}}
		},
	} {
		c := two()
		f(&c)
		if c.Validate() == nil {
			t.Error(name, "應該被拒絕")
		}
	}
	c := two()
	ppp(&c)
	if err := c.Validate(); err != nil || c.Lines[0].Iface != "wan1" || c.Lines[1].Iface != "wan2" {
		t.Fatal(err, c.Lines)
	}
}

// TestSpread 確認依權重分配，而且一條線路中斷時不影響其他線路原本的來源。
func TestSpread(t *testing.T) {
	all := []share{{1, 3}, {2, 2}, {3, 1}}
	count := func(bs []int, id int) (n int) {
		for _, b := range bs {
			if b == id {
				n++
			}
		}
		return n
	}
	full := spread(all, []int{1, 2, 3})
	if len(full) != buckets || count(full, 1) != 120 || count(full, 2) != 80 || count(full, 3) != 40 {
		t.Fatal(count(full, 1), count(full, 2), count(full, 3))
	}
	part := spread(all, []int{1, 3})
	for i := range full {
		if full[i] != 2 && part[i] != full[i] {
			t.Fatal("正常線路的分配被改變", i)
		}
	}
	if count(part, 2) != 0 || count(part, 1) != 180 || count(part, 3) != 60 {
		t.Fatal(count(part, 1), count(part, 3))
	}
	if spread(all, nil) != nil {
		t.Fatal("沒有線路時不應該有結果")
	}
}

// TestShares 確認自動權重依速率計算，共用實體線路的線路平分速率。
func TestShares(t *testing.T) {
	ls := []*Line{{ID: 1, DownMbps: 300}, {ID: 2, DownMbps: 300}, {ID: 3, DownMbps: 150}}
	name := func(id int) string { return map[int]string{1: "a", 2: "a", 3: "b"}[id] }
	if got := shares(ls, name); !slices.Equal(got, []share{{1, 100}, {2, 100}, {3, 100}}) {
		t.Fatal(got)
	}
	ls[2].DownMbps = 0
	if got := shares(ls, name); !slices.Equal(got, []share{{1, 1}, {2, 1}, {3, 1}}) {
		t.Fatal(got)
	}
}

// TestQuality 確認品質計算。
func TestQuality(t *testing.T) {
	var w window
	for i := range 40 {
		w.add(time.Duration(10+i%2*4)*time.Millisecond, i%10 != 0)
	}
	q := w.quality()
	if q.Samples != windowSize || q.Loss != 10 || q.Latency < 11 || q.Latency > 13 || q.Jitter < 3 || q.Jitter > 4 {
		t.Fatalf("%+v", q)
	}
	var dead window
	for range 20 {
		dead.add(0, false)
	}
	if b := best([]window{dead, w}); b != q { // 目標故障不算在線路上
		t.Fatalf("%+v", b)
	}
	if b := best([]window{dead}); b.Loss != 100 || b.ready() {
		t.Fatalf("%+v", b)
	}
}

// TestChooser 確認品質短暫變動不會切換，持續較差才切換，中斷則立即切換。
func TestChooser(t *testing.T) {
	c, chk, now := chooser{}, Check{HoldSec: 30, MarginPct: 20}, time.Now()
	lat := map[int]float64{1: 20, 2: 30}
	q := func(id int) Quality { return Quality{Latency: lat[id], Samples: 30} }
	step := func(sec int, usable ...int) int {
		now = now.Add(time.Duration(sec) * time.Second)
		return c.pick(usable, q, chk, now)
	}
	if step(0, 1, 2) != 1 {
		t.Fatal("一開始應選品質最好的")
	}
	lat[1] = 80
	if step(1, 1, 2) != 1 || step(20, 1, 2) != 1 {
		t.Fatal("太早切換")
	}
	lat[1] = 20 // 短暫變差後恢復，必須重新計時
	step(1, 1, 2)
	lat[1] = 80
	if step(1, 1, 2) != 1 || step(29, 1, 2) != 1 || step(2, 1, 2) != 2 {
		t.Fatal("切換時機不正確")
	}
	lat[1] = 28 // 差距太小
	if step(1, 1, 2) != 2 || step(100, 1, 2) != 2 {
		t.Fatal("差距太小不應切換")
	}
	if step(1, 1) != 1 {
		t.Fatal("中斷時應立即切換")
	}
	if step(1) != 0 {
		t.Fatal("沒有線路")
	}
}

// TestGate 確認超過門檻需持續一段時間才停用，恢復也要持續一段時間。
func TestGate(t *testing.T) {
	var g gate
	now, hold := time.Now(), 30*time.Second
	step := func(good bool, sec int) bool {
		now = now.Add(time.Duration(sec) * time.Second)
		return g.update(good, hold, now)
	}
	if step(false, 1) || step(false, 4) || step(true, 1) || step(false, 1) || step(false, 4) || !step(false, 1) {
		t.Fatal("停用時機不正確")
	}
	if !step(true, 1) || !step(true, 29) || step(true, 1) {
		t.Fatal("恢復時機不正確")
	}
}

// TestPickText 確認嚴格規則在線路中斷時丟棄，其他規則則略過；有限制的 IP 版本不會變成不限制。
func TestPickText(t *testing.T) {
	c := two()
	c.Rules = []Rule{
		{Enabled: true, Proto: "any", Src: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}, Strict: true, Use: Strategy{Mode: ModeFailover, Lines: []int{2}}},
		{Enabled: true, Proto: "tcp", Ports: "443", Use: Strategy{Mode: ModeFailover, Lines: []int{2}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	one := choice{all: []share{{1, 1}}, usable: []int{1}}
	s := nftPick(c, [][2]choice{{{drop: true}, {drop: true}}, {}, {one, {}}})
	if strings.Count(s, "add rule") != 2 || !strings.Contains(s, "ip saddr { 10.0.0.5/32 } counter name h_0 drop") || !strings.Contains(s, "meta nfproto ipv4 goto l_1") {
		t.Fatal(s)
	}
}
