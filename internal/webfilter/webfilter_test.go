package webfilter

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"scrubd/internal/config"
)

// TestClientAddr 確認偽造的 X-Forwarded-For 不會被採信。
func TestClientAddr(t *testing.T) {
	f := &Filter{cfg: config.WebFilter{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.5:1", "1.1.1.1", "203.0.113.5"},
		{"10.0.0.1:1", "1.1.1.1", "1.1.1.1"},
		{"10.0.0.1:1", "9.9.9.9, 1.1.1.1, 10.0.0.2", "1.1.1.1"},
		{"10.0.0.1:1", "garbage", "10.0.0.1"},
		{"10.0.0.1:1", "", "10.0.0.1"},
		{"[::ffff:203.0.113.5]:1", "", "203.0.113.5"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set("X-Forwarded-For", c.xff)
		if a, err := f.clientAddr(r); err != nil || a.String() != c.want {
			t.Errorf("%+v → %v %v", c, a, err)
		}
	}
}

// TestLimiter 確認突發上限、補充速度與記憶體上限。
func TestLimiter(t *testing.T) {
	l, now := newLimiter(10, 3), time.Now()
	src := netip.MustParsePrefix("203.0.113.5/32")
	n := 0
	for range 10 {
		if l.allow(src, now) {
			n++
		}
	}
	if n != 3 || !l.allow(src, now.Add(150*time.Millisecond)) || l.allow(src, now.Add(150*time.Millisecond)) {
		t.Fatal("限速不正確", n)
	}
	for i := range shards * maxPerShard * 2 {
		l.allow(netip.PrefixFrom(netip.AddrFrom4([4]byte{1, byte(i >> 16), byte(i >> 8), byte(i)}), 32), now)
	}
	total := 0
	for i := range l.shard {
		total += len(l.shard[i].m)
	}
	if total > shards*maxPerShard {
		t.Fatal("超過記憶體上限", total)
	}
}

// BenchmarkLimiter 量測多核心下的限速成本。
func BenchmarkLimiter(b *testing.B) {
	l := newLimiter(1e9, 1e9)
	b.RunParallel(func(pb *testing.PB) {
		i := uint32(0)
		for pb.Next() {
			i++
			l.allow(netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 2, byte(i >> 8), byte(i)}), 32), time.Now())
		}
	})
}
