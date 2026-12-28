package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/core"
	"scrubd/internal/scrub"
)

// ip 產生測試用的來源。
func ip(s string) netip.Prefix { a := netip.MustParseAddr(s); return netip.PrefixFrom(a, a.BitLen()) }

// clock 是可以調整的時間。
type clock struct{ t time.Time }

// setup 建立使用假時間的分析模組。
func setup(t *testing.T, dir string, c *clock, opt Options) *Analyzer {
	t.Helper()
	if opt.Events == nil {
		opt.Events = core.NewEvents(100)
	}
	opt.Node, opt.Version = "test", "0"
	a, err := New(dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	if c.t.IsZero() {
		c.t = time.Date(2026, 12, 21, 0, 0, 0, 0, time.Local) // 星期一
	}
	a.col.now = func() time.Time { return c.t }
	a.col.cur = newHour(c.t.UTC().Truncate(time.Hour))
	a.col.mem.Since = c.t
	return a
}

// find 取得指定的分析結果。
func find(fs []Finding, id string) *Finding {
	if i := slices.IndexFunc(fs, func(f Finding) bool { return f.ID == id }); i >= 0 {
		return &fs[i]
	}
	return nil
}

// TestBrokenLogin 確認「大量失敗後成功」立即警示，失敗不足、來源不同、主機不同或時間過久則不會。
func TestBrokenLogin(t *testing.T) {
	c, ev := &clock{}, core.NewEvents(100)
	a := setup(t, t.TempDir(), c, Options{Events: ev})
	ev.Observe(a.col)
	send := func(kind, from, host string, n int) {
		for range n {
			ev.Incident(core.Incident{Time: c.t, Kind: kind, Source: ip(from), Module: "syslog", Host: host, Target: "root"})
		}
	}
	send(core.KindHostLogin, "198.51.100.1", "a", 5)
	send(core.KindLoginOK, "198.51.100.2", "a", 1) // 不同來源
	send(core.KindLoginOK, "198.51.100.1", "b", 1) // 不同主機
	send(core.KindHostLogin, "198.51.100.3", "a", 4)
	send(core.KindLoginOK, "198.51.100.3", "a", 1) // 次數不足
	send(core.KindHostLogin, "198.51.100.4", "a", 9)
	c.t = c.t.Add(2 * time.Hour)
	send(core.KindLoginOK, "198.51.100.4", "a", 1) // 隔太久
	if n := len(ev.Recent()); n != 0 {
		t.Fatal("不應警示", ev.Recent())
	}
	send(core.KindHostLogin, "198.51.100.1", "a", 6)
	send(core.KindLoginOK, "198.51.100.1", "a", 2) // 只有第一次成功要警示
	if es := ev.Recent(); len(es) != 1 || es[0].Level != "alert" || !strings.Contains(es[0].Text, "198.51.100.1 連續登入失敗 6 次") {
		t.Fatal(es)
	}
	if err := a.Analyze(); err != nil {
		t.Fatal(err)
	}
	r, _ := a.Latest()
	if f := find(r.Findings, "login-broken"); f == nil || r.Level != Critical || len(f.Items) != 1 {
		t.Fatalf("%+v", r.Findings)
	}
	if len(ev.Recent()) != 1 {
		t.Fatal("同一次登入不可重複警示")
	}
}

// TestNewLogin 確認學習期過後，才提示第一次出現的登入來源；重新啟動不會忘記。
func TestNewLogin(t *testing.T) {
	c, dir := &clock{}, t.TempDir()
	a := setup(t, dir, c, Options{})
	in := func(from string) *Suspicious {
		return a.col.count(core.Incident{Time: c.t, Kind: core.KindLoginOK, Source: ip(from), Module: "admin", Target: "bob"})
	}
	since := c.t
	if in("192.0.2.1") != nil {
		t.Fatal("學習期間不應提示")
	}
	if err := a.col.save(); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(8 * 24 * time.Hour)
	a = setup(t, dir, c, Options{})
	a.col.mem.Since = since
	if in("192.0.2.1") != nil {
		t.Fatal("已知來源不應提示")
	}
	if s := in("192.0.2.2"); s == nil || s.Reason != "new" {
		t.Fatal("新來源應提示")
	}
	if in("192.0.2.2") != nil {
		t.Fatal("只提示一次")
	}
}

// TestReport 模擬兩天的攻擊，確認統計、比較、各項規則、匯出與自動產生報表。
func TestReport(t *testing.T) {
	c, dir := &clock{}, t.TempDir()
	ev := core.NewEvents(500)
	a := setup(t, dir, c, Options{Events: ev, DryRun: true, Reports: []string{Daily, Weekly, Monthly}, Retention: 100 * 24 * time.Hour})
	start := c.t
	hourly := func(h int, attack bool) {
		c.t = start.Add(time.Duration(h)*time.Hour + time.Minute)
		p := scrub.Point{InBPS: 8e6, InPPS: 1000}
		if attack {
			p.DropPPS, p.DropBPS = 50000, 2e8
		}
		a.col.OnRate(p, 600)
		for range 5 {
			a.col.OnRate(scrub.Point{InBPS: 8e6, InPPS: 1000}, 600)
		}
		if h < 40 {
			a.col.OnLog("fw1", 3)
		}
	}
	for h := range 48 {
		hourly(h, h == 30)
		if h < 24 {
			continue
		}
		for i := range 10 {
			src := ip(fmt.Sprintf("198.51.100.%d", i+1))
			a.col.OnIncident(core.Incident{Time: c.t, Kind: core.KindWAF, Module: "web", Source: src, Rule: "942100", RuleName: "SQL <script>alert(1)</script>", Target: "商店"})
			if i < 2 {
				a.col.OnIncident(core.Incident{Time: c.t, Kind: core.KindSSHLogin, Module: "bastion", Source: src, Target: "堡壘機"})
			}
		}
		if h%6 == 0 {
			a.col.OnIncident(core.Incident{Time: c.t, Kind: core.KindBlock, Module: "web", Source: ip("198.51.100.1")})
		}
		a.col.OnIncident(core.Incident{Time: c.t, Kind: core.KindDeviceIDS, Module: "syslog", Host: "fw1", Source: ip("203.0.113.9"), Rule: "=cmd|calc", RuleName: "RCE", Severity: 1})
		a.col.OnIncident(core.Incident{Time: c.t, Kind: "host_process", Module: "edr", Host: "db1"}) // 沒有來源、也不認得的種類
	}
	a.col.OnEvent(core.Event{Time: c.t, Level: "alert", Module: "cert", Text: "憑證過期"})
	a.col.OnRecord(audit.Record{Action: "policy.try"})
	if err := a.col.save(); err != nil {
		t.Fatal(err)
	}
	c.t = start.AddDate(0, 0, 2).Add(10 * time.Minute)
	if err := a.schedule(c.t); err != nil {
		t.Fatal(err)
	}
	if l := a.List(); len(l) != 1 || l[0].ID != "daily-20261222" {
		t.Fatalf("只應產生昨天的每日報表：%+v", l)
	}
	// 重新啟動後從磁碟讀取，不可重複產生。
	a = setup(t, dir, c, Options{DryRun: true, Reports: []string{Daily}, Events: ev})
	created := a.List()[0].Created
	c.t = c.t.Add(time.Hour)
	if err := a.schedule(c.t); err != nil || !a.List()[0].Created.Equal(created) {
		t.Fatal("不應重複產生", err)
	}
	r, err := a.Get("daily-20261222")
	if err != nil {
		t.Fatal(err)
	}
	tt := r.Totals
	if tt.Attacks != 24*(10+2+1+1) || tt.Bans != 4 || tt.Sources != 11 || r.Previous == nil || r.Previous.Attacks != 0 || r.Coverage != 1 || len(r.Series) != 24 || r.Series[6].DropBPS == 0 {
		t.Fatalf("%+v 前期 %+v 完整度 %v", tt, r.Previous, r.Coverage)
	}
	if r.Sources[0].Prefix != "198.51.100.1" || r.Sources[0].Total != 48 || r.Sources[0].Bans != 4 {
		t.Fatalf("%+v", r.Sources[0])
	}
	for _, id := range []string{"flood", "dry-run", "brute", "campaign", "waf-detect", "ids", "repeat", "subnet", "growth", "silent", "health"} {
		if find(r.Findings, id) == nil {
			t.Errorf("缺少 %s", id)
		}
	}
	if find(r.Findings, "gap") != nil || r.Level != High {
		t.Errorf("%s", r.Level)
	}
	html, err := r.HTML()
	if err != nil || strings.Contains(string(html), "<script>alert") || !strings.Contains(string(html), "&lt;script&gt;alert") || strings.Contains(string(html), "ZgotmplZ") {
		t.Fatal("HTML 必須跳脫日誌內容", err)
	}
	if p := os.Getenv("SCRUBD_REPORT_OUT"); p != "" {
		os.WriteFile(p, html, 0o600)
	}
	r.Sources[0].ASN, r.Sources[0].ASName = 1, "=HYPERLINK(1)"
	csv, err := r.CSV()
	if err != nil || !strings.Contains(string(csv), "'=HYPERLINK") {
		t.Fatal("CSV 必須避免公式", err)
	}
	if _, err := r.JSON(); err != nil {
		t.Fatal(err)
	}
	m, err := a.Create("2026-12-21", "2026-12-23")
	if err != nil || m.Kind != Custom || m.Title != "自訂報表" {
		t.Fatal(m, err)
	}
	if x, _ := a.Get(m.ID); x.Totals.Attacks != tt.Attacks || len(x.Series) != 72 {
		t.Fatal("跨日合併不正確")
	}
	if m, err = a.Create("2026-12-01", "2026-12-23"); err != nil {
		t.Fatal(err)
	}
	x, _ := a.Get(m.ID)
	if x.Step != "day" || len(x.Series) != 23 || x.Series[21].Attacks != tt.Attacks || find(x.Findings, "gap") == nil {
		t.Fatal("每日統計不正確")
	}
	for _, bad := range [][2]string{{"2026-12-23", "2026-12-22"}, {"2026-12-23", "2026-12-24"}, {"2024-01-01", "2026-01-01"}, {"x", ""}} {
		if _, err := a.Create(bad[0], bad[1]); err == nil {
			t.Error("應拒絕", bad)
		}
	}
	for _, id := range []string{"../../etc/passwd", "daily-2026122", "daily-20261222/../x", ""} {
		if _, err := a.Get(id); !os.IsNotExist(err) {
			t.Error("應拒絕", id, err)
		}
	}
	if err := a.col.expire(start.AddDate(0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	if es, _ := filepath.Glob(filepath.Join(dir, "stats", "*"+hourSuffix)); len(es) != 24 {
		t.Fatal("應只刪除過期的統計", len(es))
	}
}

// TestAlertOnce 確認高風險狀況一天只警示一次，且自己的警示不會被當成新狀況。
func TestAlertOnce(t *testing.T) {
	c, ev := &clock{}, core.NewEvents(100)
	a := setup(t, t.TempDir(), c, Options{Events: ev, DryRun: true})
	ev.Observe(a.col)
	for range 30 {
		ev.Incident(core.Incident{Kind: core.KindWAF, Module: "web", Source: ip("198.51.100.1"), Target: "x", Blocked: true})
	}
	for range 3 {
		if err := a.Analyze(); err != nil {
			t.Fatal(err)
		}
	}
	if es := ev.Recent(); len(es) != 1 || es[0].Module != module {
		t.Fatal(es)
	}
	if r, _ := a.Latest(); find(r.Findings, "health") != nil {
		t.Fatal("自己的警示不應列入")
	}
}

// TestBounded 確認大量偽造來源不會耗盡記憶體，總數與主要來源仍然正確。
func TestBounded(t *testing.T) {
	c := &clock{}
	a := setup(t, t.TempDir(), c, Options{})
	for i := range 50000 {
		src := netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		n := core.Incident{Time: c.t, Kind: core.KindSSHLogin, Module: "bastion", Source: src, Rule: fmt.Sprint(i), Target: fmt.Sprint(i)}
		a.col.OnIncident(n)
		if i%10 == 0 {
			n.Source = ip("198.51.100.1")
			a.col.OnIncident(n)
		}
	}
	h := a.col.cur
	if len(h.Sources) > 2*keepSources || len(h.Rules) > 2*keepNames || len(h.Targets) > 2*keepNames || len(a.col.fails) > maxFails || !h.Trimmed {
		t.Fatal("沒有限制數量", len(h.Sources), len(h.Rules), len(a.col.fails))
	}
	if h.attacks() != 55000 || h.Sources[ip("198.51.100.1")].total() != 5000 {
		t.Fatal("統計不正確", h.attacks())
	}
}

// TestPeriods 確認每日、每週、每月的邊界。
func TestPeriods(t *testing.T) {
	at := func(s string) time.Time { x, _ := time.ParseInLocation("2006-01-02", s, time.Local); return x }
	for _, c := range []struct{ kind, now, id, from, to string }{
		{Daily, "2027-01-01", "daily-20261231", "2026-12-31", "2027-01-01"},
		{Weekly, "2026-12-27", "weekly-20261214", "2026-12-14", "2026-12-21"}, // 星期日
		{Weekly, "2026-12-28", "weekly-20261221", "2026-12-21", "2026-12-28"}, // 星期一
		{Monthly, "2027-01-31", "monthly-202612", "2026-12-01", "2027-01-01"},
	} {
		id, from, to := lastPeriod(c.kind, at(c.now).Add(time.Hour))
		if id != c.id || !from.Equal(at(c.from)) || !to.Equal(at(c.to)) || !reportRE.MatchString(id) {
			t.Error(c, id, from, to)
		}
	}
}

// TestRestart 確認重新啟動會接續同一小時的統計，損壞的檔案不會讓服務無法啟動。
func TestRestart(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, Options{Events: core.NewEvents(1)})
	if err != nil {
		t.Fatal(err)
	}
	a.col.OnIncident(core.Incident{Time: time.Now(), Kind: core.KindWAF, Source: ip("198.51.100.1")})
	if err := a.col.save(); err != nil {
		t.Fatal(err)
	}
	b, err := New(dir, Options{Events: core.NewEvents(1)})
	if err != nil || b.col.cur.attacks() != 1 && time.Now().Minute() != 0 {
		t.Fatal("應接續統計", err)
	}
	b.col.OnIncident(core.Incident{Time: time.Now(), Kind: core.KindWAF, Source: ip("198.51.100.1")})
	os.WriteFile(b.col.file(b.col.cur.Start), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "stats", "state.json"), []byte("{"), 0o600)
	os.WriteFile(filepath.Join(dir, "reports", "daily-20260101"+hourSuffix), []byte("x"), 0o600)
	if c, err := New(dir, Options{Events: core.NewEvents(1)}); err != nil || c.col.cur.attacks() != 0 {
		t.Fatal(err)
	}
}

// TestConcurrent 供 -race 檢查同時寫入、存檔與分析。
func TestConcurrent(t *testing.T) {
	a := setup(t, t.TempDir(), &clock{}, Options{})
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for j := range 500 {
				a.col.OnIncident(core.Incident{Kind: core.KindWAF, Source: ip(fmt.Sprintf("198.51.%d.%d", i, j%250)), Rule: "1", Target: "x"})
				a.col.OnLog("h", 6)
				if j%100 == 0 {
					a.col.save()
					a.Analyze()
				}
			}
		})
	}
	wg.Wait()
	if a.col.cur.attacks() != 2000 {
		t.Fatal(a.col.cur.attacks())
	}
}

// BenchmarkIncident 量測每件事件的統計成本。
func BenchmarkIncident(b *testing.B) {
	c, err := newCollector(b.TempDir(), func(string, ...any) {})
	if err != nil {
		b.Fatal(err)
	}
	i := 0
	for b.Loop() {
		i++
		c.OnIncident(core.Incident{Time: time.Now(), Kind: core.KindHTTPRate, Module: "web", Target: "x", Source: netip.PrefixFrom(netip.AddrFrom4([4]byte{11, 0, byte(i >> 8), byte(i)}), 32)})
	}
}

// BenchmarkMonth 量測產生一份資料滿載的每月報表（含前一期共 60 天）所需的時間。
func BenchmarkMonth(b *testing.B) {
	dir := b.TempDir()
	a, err := New(dir, Options{Events: core.NewEvents(1)})
	if err != nil {
		b.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for h := range 24 * 60 {
		x := newHour(start.Add(time.Duration(h) * time.Hour))
		for i := range keepSources {
			x.Sources[netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(h % 97), byte(i >> 8), byte(i)}), 32)] = &Source{Kinds: map[string]int{core.KindWAF: i, core.KindSSHLogin: 1}}
		}
		raw, _ := json.Marshal(x)
		if err := a.col.write(x.Start, raw); err != nil {
			b.Fatal(err)
		}
	}
	for b.Loop() {
		if _, err := a.build(Monthly, start.AddDate(0, 0, 30), start.AddDate(0, 0, 60)); err != nil {
			b.Fatal(err)
		}
	}
}

// TestAD 確認 AD 事件的等級、合併與立即警示。
func TestAD(t *testing.T) {
	c, ev := &clock{}, core.NewEvents(100)
	a := setup(t, t.TempDir(), c, Options{Events: ev})
	ev.Observe(a.col)
	send := func(kind string, severity int, text string) {
		ev.Incident(core.Incident{Time: c.t, Kind: kind, Module: "syslog", Host: "dc01", Rule: "1", RuleName: "x", Severity: severity, Text: text})
	}
	for range 3 {
		send(core.KindADAlert, 1, "DCSync")
	}
	send(core.KindADAlert, 2, "加入 Domain Admins")
	for i := range 6 {
		send(core.KindADLockout, 3, fmt.Sprint("鎖定", i))
	}
	send(core.KindADChange, 3, "建立帳號")
	src := netip.MustParsePrefix("10.0.0.5/32")
	for _, k := range []string{core.KindADLogin, core.KindADAlert} { // 同一次密碼噴灑會產生這兩種事件
		ev.Incident(core.Incident{Time: c.t, Kind: k, Module: "syslog", Host: "dc01", Severity: 2, Source: src, Text: "加入 Domain Admins"})
	}
	if es := ev.Recent(); len(es) != 2 || es[0].Level != "alert" {
		t.Fatal("相同內容只警示一次，一般變更不警示", es)
	}
	if err := a.Analyze(); err != nil {
		t.Fatal(err)
	}
	r, _ := a.Latest()
	for id, level := range map[string]string{"ad-critical": Critical, "ad-risk": High, "ad-lockout": High, "ad-change": Low} {
		if f := find(r.Findings, id); f == nil || f.Level != level {
			t.Errorf("%s 應為 %s：%+v", id, level, f)
		}
	}
	if find(r.Findings, "campaign") != nil {
		t.Error("同一次密碼噴灑不應算成攻擊多種服務")
	}
	if f := find(r.Findings, "ad-critical"); f != nil && (len(f.Items) != 1 || !strings.Contains(f.Items[0], "3 次")) {
		t.Error(f.Items)
	}
	if len(r.Notes) != 10 || r.Notes[0].Text != "DCSync" || r.Totals.Attacks != 12 {
		t.Errorf("%+v %d", r.Notes, r.Totals.Attacks)
	}
}

// TestPDF 確認 PDF 能產生、能跨頁，而且日誌中的特殊內容不會使它失敗。
func TestPDF(t *testing.T) {
	now := time.Now()
	r := &Report{Meta: Meta{Title: "每日報表", Level: High, From: now.Add(-24 * time.Hour), To: now, Created: now}, Node: "gw)<01>\\", Version: "test", Step: "hour"}
	b, err := r.PDF()
	if err != nil || !bytes.HasPrefix(b, []byte("%PDF-")) {
		t.Fatal("空白報表", err)
	}
	small := len(b)
	for i := range 24 {
		r.Series = append(r.Series, Point{Time: now.Add(time.Duration(i-24) * time.Hour), InBPS: 1e9 * float64(i), DropBPS: 1e8, Attacks: i, Seconds: float64(i % 5)})
	}
	odd := strings.Repeat("A", 3000) + "\x00\x1b[31m\u202e) Tj ET (网络🙂\xff"
	for range 50 {
		r.Findings = append(r.Findings, Finding{Level: Critical, Title: odd[:200], Detail: odd, Items: []string{odd, ""}, Advice: "建議"})
		r.Notes = append(r.Notes, Note{Host: "dc01", Name: "事件", Text: odd, Count: 1, Last: now})
	}
	start := time.Now()
	if b, err = r.PDF(); err != nil || len(b) <= small {
		t.Fatal(err, len(b))
	}
	t.Log(len(b), time.Since(start))
	if p := os.Getenv("SCRUBD_PDF"); p != "" {
		os.WriteFile(p, b, 0o600)
	}
}

// TestWrap 確認換行不遺失文字，而且標點不在行首。
func TestWrap(t *testing.T) {
	w := &writer{widths: map[rune]float64{}}
	for r := rune(1); r < 0xffff; r++ {
		w.widths[r] = 1
	}
	for in, want := range map[string]string{
		"": "", "一二三四五六": "一二三四|五六", "一二三四，五": "一二三|四，五", "ab cdef gh": "ab|cdef|gh", "abcdefghij": "abcd|efgh|ij",
	} {
		if got := strings.Join(w.wrap(in, 1, 4), "|"); got != want {
			t.Errorf("%q：得到 %q，應為 %q", in, got, want)
		}
	}
}
