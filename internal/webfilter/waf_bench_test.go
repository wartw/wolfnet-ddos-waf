package webfilter

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/scrub"
)

// BenchmarkWAF 量測一般請求經過完整規則檢查與轉送的成本。
func BenchmarkWAF(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer up.Close()
	log, err := audit.Open(filepath.Join(b.TempDir(), "a"))
	if err != nil {
		b.Fatal(err)
	}
	defer log.Close()
	ev := core.NewEvents(10)
	g := scrub.NewGuard(scrub.GuardConfig{Duration: time.Minute, MaxDuration: time.Hour, MaxEntries: 10}, nil, ev, log)
	f, err := New(config.WebFilter{Mode: "block", Paranoia: 1, MaxBodyMB: 1, MaxConns: 1000, RatePerSec: 1e9, RateBurst: 1e9,
		Sites: []config.Site{{Hosts: []string{"a.test"}, Upstream: up.URL}}}, b.TempDir(), nil, g, ev, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			r := httptest.NewRequest("GET", "http://a.test/items?id=42&sort=name", nil)
			r.Header.Set("User-Agent", "Mozilla/5.0")
			r.Header.Set("Accept", "text/html")
			w := httptest.NewRecorder()
			f.ServeHTTP(w, r)
			if w.Code != 200 {
				b.Error(w.Code)
				return
			}
		}
	})
}
