package scrub

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// fakeBackend 模擬核心的區間集合：重疊或刪除不存在的項目都會失敗。
type fakeBackend struct {
	set    map[netip.Prefix]bool
	resets int
	broken bool
}

// Name 回傳名稱。
func (f *fakeBackend) Name() string { return "test" }

// Caps 回傳能力。
func (f *fakeBackend) Caps() platform.Caps { return platform.Caps{} }

// Setup 不做任何事。
func (f *fakeBackend) Setup(context.Context, platform.Options) error { return nil }

// Observe 回傳空的觀測結果。
func (f *fakeBackend) Observe(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{}, nil
}

// RefreshGeo 在測試中不做任何事。
func (*fakeBackend) RefreshGeo(context.Context) error { return nil }

// SetResolvers 不做任何事。
func (*fakeBackend) SetResolvers(context.Context, []netip.Prefix) error { return nil }

// DNSAttempts 不做任何事。
func (*fakeBackend) DNSAttempts(context.Context) ([]platform.DNSAttempt, error) { return nil, nil }

// SetEdge 不做任何事。
func (*fakeBackend) SetEdge(context.Context, platform.Edge) error { return nil }

// SetOpenings 不做任何事。
func (*fakeBackend) SetOpenings(context.Context, []platform.Opening) error { return nil }

// SetFeed 不做任何事。
func (f *fakeBackend) SetFeed(context.Context, []netip.Prefix) error { return nil }

// Capture 不做任何事。
func (f *fakeBackend) Capture(context.Context, func(platform.Packet)) error { return nil }

// ApplyPolicy 不做任何事。
func (f *fakeBackend) ApplyPolicy(context.Context, policy.Policy) error { return nil }

// Close 不做任何事。
func (f *fakeBackend) Close() error { return nil }

// Queue 不做任何事。
func (f *fakeBackend) Queue(context.Context, func() func(platform.QueuedPacket) platform.Verdict) error {
	return nil
}

// UpdateBlocks 套用增量更新，並檢查與核心相同的限制。
func (f *fakeBackend) UpdateBlocks(_ context.Context, add []platform.Block, del []netip.Prefix) error {
	if f.broken {
		return errors.New("模擬故障")
	}
	for _, p := range del {
		if !f.set[p] {
			return errors.New("刪除不存在的項目")
		}
		delete(f.set, p)
	}
	for _, b := range add {
		for q := range f.set {
			if q.Overlaps(b.Prefix) {
				return errors.New("區間重疊")
			}
		}
		f.set[b.Prefix] = true
	}
	return nil
}

// ResetBlocks 取代全部內容。
func (f *fakeBackend) ResetBlocks(_ context.Context, all []platform.Block) error {
	f.resets++
	f.set = map[netip.Prefix]bool{}
	for _, b := range all {
		f.set[b.Prefix] = true
	}
	return nil
}

// newGuard 建立測試用的封鎖管理員。
func newGuard(t *testing.T, dry bool) (*Guard, *fakeBackend) {
	t.Helper()
	l, err := audit.Open(filepath.Join(t.TempDir(), "a"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	b := &fakeBackend{set: map[netip.Prefix]bool{}}
	return NewGuard(GuardConfig{Allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, DryRun: dry,
		Duration: time.Minute, MaxDuration: 4 * time.Minute, MaxEntries: 5}, b, core.NewEvents(50), l), b
}

// TestGuardRules 確認允許名單、範圍上限、合併、延長與容量限制。
func TestGuardRules(t *testing.T) {
	g, b := newGuard(t, false)
	ctx, p := context.Background(), netip.MustParsePrefix
	for s, want := range map[string]error{"192.0.2.9/32": ErrAllowlisted, "192.0.0.0/16": ErrAllowlisted, "::ffff:192.0.2.9/128": ErrAllowlisted,
		"127.0.0.1/32": ErrAllowlisted, "fe80::1/128": ErrAllowlisted, "8.0.0.0/8": ErrTooWide, "::/0": ErrTooWide} {
		if err := g.Block(ctx, p(s), time.Minute, "t", ""); !errors.Is(err, want) {
			t.Errorf("%s：得到 %v，預期 %v", s, err, want)
		}
	}
	must := func(s string, d time.Duration) {
		t.Helper()
		if err := g.Block(ctx, p(s), d, "t", ""); err != nil {
			t.Fatal(s, err)
		}
	}
	must("203.0.113.5/32", 0)
	must("203.0.113.5/32", 3*time.Minute) // 延長
	if e := g.List(); len(e) != 1 || time.Until(e[0].Expires) < 2*time.Minute {
		t.Fatal(e)
	}
	must("203.0.113.0/24", time.Minute) // 吸收較小的封鎖
	must("203.0.113.77/32", 0)          // 已被涵蓋
	if len(g.List()) != 1 || len(b.set) != 1 || b.resets != 0 {
		t.Fatal(g.List(), b)
	}
	if !g.Denied(netip.MustParseAddr("203.0.113.77")) || g.Denied(netip.MustParseAddr("203.0.114.1")) {
		t.Fatal("查詢結果不正確")
	}
	for i := range 4 {
		must(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String()+"/32", 0)
	}
	if err := g.Block(ctx, p("198.51.100.99/32"), 0, "t", ""); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	b.broken = true
	if err := g.Unblock(ctx, p("203.0.113.0/24"), "t"); err != nil || b.resets != 1 || len(b.set) != 4 {
		t.Fatal("更新失敗時應整份重建", err, b)
	}
}

// TestCorrelation 確認跨模組訊號會合併計分，允許名單不受影響。
func TestCorrelation(t *testing.T) {
	g, _ := newGuard(t, false)
	ctx := context.Background()
	send := func(ip, kind string, w float64) {
		g.Report(ctx, Signal{Source: netip.MustParseAddr(ip), Origin: "t", Kind: kind, Weight: w})
	}
	send("203.0.113.5", "waf", 60)
	if len(g.List()) != 0 || len(g.Suspects(9)) != 1 {
		t.Fatal("未達門檻不應封鎖")
	}
	send("203.0.113.5", "ssh_login", 60)
	send("192.0.2.1", "waf", 500)
	send("127.0.0.1", "waf", 500)
	if l := g.List(); len(l) != 1 || l[0].Prefix.String() != "203.0.113.5/32" || len(g.Suspects(9)) != 0 {
		t.Fatal(l)
	}
	send("2001:db8::1", "waf", 60) // 同一個 /64 視為同一來源
	send("2001:db8::ffff", "waf", 60)
	if !g.Denied(netip.MustParseAddr("2001:db8::abcd")) {
		t.Fatal("IPv6 應以 /64 封鎖")
	}
}

// TestRepeatOffender 確認再犯時間加倍且不超過上限。
func TestRepeatOffender(t *testing.T) {
	g, _ := newGuard(t, false)
	p, now := netip.MustParsePrefix("203.0.113.5/32"), time.Now()
	for i, want := range []time.Duration{1, 2, 4, 4} {
		if d := g.nextDuration(p, now); d != want*time.Minute {
			t.Fatalf("第 %d 次為 %v", i+1, d)
		}
	}
}

// TestDryRun 確認觀察模式不會拒絕任何來源。
func TestDryRun(t *testing.T) {
	g, _ := newGuard(t, true)
	g.Block(context.Background(), netip.MustParsePrefix("203.0.113.5/32"), 0, "t", "")
	if len(g.List()) != 1 || g.Denied(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("觀察模式只應記錄")
	}
}

// TestStrikes 確認必須連續超標才判定。
func TestStrikes(t *testing.T) {
	d := NewStrikeDetector(2)
	over := platform.Snapshot{Over: []platform.Over{{Source: netip.MustParsePrefix("203.0.113.5/32"), Metric: "pps", Excess: 9}, {Source: netip.MustParsePrefix("203.0.113.5/32"), Metric: "syn", Excess: 9}}}
	if len(d.Inspect(over)) != 0 || len(d.Inspect(platform.Snapshot{})) != 0 || len(d.Inspect(over)) != 0 || len(d.Inspect(over)) != 1 {
		t.Fatal("連續次數計算錯誤")
	}
}

// TestBlockAll 確認整批封鎖的合併處理，以及個別失敗不影響其他來源。
func TestBlockAll(t *testing.T) {
	g, b := newGuard(t, false)
	p := netip.MustParsePrefix
	err := g.BlockAll(context.Background(), []Finding{{p("203.0.113.5/32"), ""}, {p("192.0.2.1/32"), ""}, {p("203.0.113.5/32"), ""}, {p("203.0.113.0/24"), ""}, {p("198.51.100.1/32"), ""}}, 0, "t")
	if !errors.Is(err, ErrAllowlisted) || len(g.List()) != 2 || len(b.set) != 2 || b.resets != 0 || !b.set[p("203.0.113.0/24")] {
		t.Fatal(err, g.List(), b)
	}
}
