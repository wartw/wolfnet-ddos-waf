package webfilter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"scrubd/internal/audit"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/scrub"
)

// newFilter 建立測試用的網站過濾，後端會回應收到的路徑。
func newFilter(t *testing.T, dir string, cfg config.WebFilter, certs Certs) (*Filter, *scrub.Guard, string) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err == nil {
				_, b, _ := c.Read(r.Context())
				c.Write(r.Context(), websocket.MessageText, b)
				c.CloseNow()
			}
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Write([]byte("後端:" + r.Header.Get("X-Original-URL") + r.Header.Get("X-Forwarded-For") + ":" + string(b)))
	}))
	t.Cleanup(up.Close)
	log, err := audit.Open(filepath.Join(t.TempDir(), "a"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	ev := core.NewEvents(100)
	g := scrub.NewGuard(scrub.GuardConfig{Duration: time.Minute, MaxDuration: time.Hour, MaxEntries: 10}, nil, ev, log)
	cfg.MaxBodyMB, cfg.MaxConns, cfg.RatePerSec, cfg.RateBurst = 1, 100, 1e6, 1e6
	f, err := New(cfg, dir, certs, g, ev, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f, g, up.URL
}

// send 送出一個請求。
func send(f *Filter, method, target, body, src string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "a.test"
	r.RemoteAddr = src + ":1000"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "*/*")
	r.Header.Set("X-Original-URL", "/evil")
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	return w
}

const sqli = "id=1'%20UNION%20SELECT%20password%20FROM%20users--"

// TestSite 確認觀察、阻擋、例外、存取限制與限速的行為。
func TestSite(t *testing.T) {
	f, g, up := newFilter(t, t.TempDir(), config.WebFilter{}, nil)
	s := Site{Name: "測試", Enabled: true, Hosts: []string{"a.test"}, Upstream: up, Mode: ModeDetect, Paranoia: 1}
	apply := func() {
		t.Helper()
		rev, _ := f.Sites()
		if err := f.SetSites(rev, []Site{s}); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	if w := send(f, "GET", "/?"+sqli, "", "203.0.113.5"); w.Code != 200 || f.matched.Load() != 1 || len(g.Suspects(10)) != 0 {
		t.Fatal("觀察模式應放行、記錄，而且不影響來源", w.Code, f.matched.Load(), g.Suspects(10))
	}
	s.Mode = ModeBlock
	apply()
	w := send(f, "GET", "/shop?"+sqli, "", "203.0.113.5")
	if w.Code != 403 || !strings.Contains(w.Body.String(), "編號") || len(g.Suspects(10)) != 1 {
		t.Fatal("阻擋模式應擋下並通報", w.Code, w.Body, g.Suspects(10))
	}
	if w := send(f, "POST", "/login", "user=a&password=x'%20or%201=1--%20union%20select", "203.0.113.6"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := send(f, "GET", "/items?id=5", "", "203.0.113.5"); w.Code != 200 || w.Body.String() != "後端:203.0.113.5:" {
		t.Fatal("正常請求應通過，且偽造的標頭會被移除", w.Code, w.Body)
	}
	var last, login Entry
	for len(f.log.queue) > 0 {
		e := <-f.log.queue
		if e.Method == "POST" {
			login = e
		} else {
			last = e
		}
	}
	if len(last.Hits) == 0 || last.Action != "blocked" || !strings.Contains(w.Body.String(), last.ID) {
		t.Fatalf("%+v", last)
	}
	for _, h := range login.Hits {
		if strings.Contains(h.Target, "password") && h.Data != "（已遮蔽）" {
			t.Errorf("密碼欄位沒有遮蔽 %+v", h)
		}
	}

	// 例外只對指定的路徑與欄位生效，也不能用路徑技巧借到其他頁面。
	var ids []int
	for _, h := range last.Hits {
		ids = append(ids, h.ID)
	}
	s.Exceptions = []Exception{{Path: "/shop", Rules: ids, Target: "ARGS:id"}}
	apply()
	n := 10
	for target, want := range map[string]int{"/shop?" + sqli: 200, "/shop/a?" + sqli + "%2f": 200, "/?" + sqli: 403, "/shop?x" + sqli: 403,
		"/shop/../a?" + sqli: 403, "/shop/%2e%2e/a?" + sqli: 403, "/shop;/a?" + sqli: 403, "/shop//a?" + sqli: 403} {
		n++ // 每次使用不同來源，避免累積分數後被封鎖
		if w := send(f, "GET", target, "", fmt.Sprint("198.51.100.", n)); w.Code != want {
			t.Errorf("%s → %d，應為 %d", target, w.Code, want)
		}
	}

	s.Exceptions = nil
	s.Mode = ModeOff
	s.Access = []Access{{Path: "/admin", Allow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	s.Limits = []PathLimit{{Path: "/login", PerMinute: 3}}
	apply()
	for target, want := range map[string]int{"/admin": 403, "/ADMIN/x": 403, "//admin": 403, "/x/../admin": 403, "/%61dmin": 403, "/%2561dmin": 403, "/x;a/../admin;b/": 403, `/x\..\admin`: 403, "/ok": 200, "/?q=/admin": 200} {
		if w := send(f, "GET", target, "", "203.0.113.8"); w.Code != want {
			t.Errorf("%s → %d，應為 %d", target, w.Code, want)
		}
	}
	if w := send(f, "GET", "/admin", "", "10.1.1.1"); w.Code != 200 {
		t.Error("允許的來源應可進入", w.Code)
	}
	codes := 0
	for range 5 {
		codes += send(f, "GET", "/login", "", "203.0.113.9").Code
	}
	if codes != 3*200+2*429 || send(f, "GET", "/other", "", "203.0.113.9").Code != 200 {
		t.Error("路徑限速不正確", codes)
	}
	if w := send(f, "POST", "/", strings.Repeat("a", 2<<20), "203.0.113.9"); w.Code == 200 {
		t.Error("關閉檢查時仍應限制上傳大小")
	}
}

// TestSitesStore 確認匯入舊設定、版本衝突與不合法的內容。
func TestSitesStore(t *testing.T) {
	dir := t.TempDir()
	old := config.WebFilter{Mode: "block", Paranoia: 2, Sites: []config.Site{{Hosts: []string{"old.test"}, Upstream: "http://10.0.0.5"}}}
	f, _, up := newFilter(t, dir, old, nil)
	rev, sites := f.Sites()
	if len(sites) != 1 || sites[0].Mode != ModeBlock || sites[0].Paranoia != 2 {
		t.Fatal("應匯入舊設定", sites)
	}
	ok := Site{Name: "a", Enabled: true, Hosts: []string{"a.test"}, Upstream: up, Mode: ModeDetect, Paranoia: 1}
	if err := f.SetSites(rev, []Site{ok}); err != nil {
		t.Fatal(err)
	}
	if err := f.SetSites(rev, nil); !errors.Is(err, ErrStale) {
		t.Fatal("過期的編輯應拒絕", err)
	}
	f, _, _ = newFilter(t, dir, old, nil)
	if _, sites = f.Sites(); len(sites) != 1 || sites[0].Name != "a" {
		t.Fatal("重新啟動後應使用介面儲存的內容", sites)
	}
	for name, change := range map[string]func(*Site){
		"換行": func(s *Site) { s.Exceptions = []Exception{{Path: "/a\nSecRuleEngine Off", Rules: []int{942100}}} },
		"引號": func(s *Site) { s.Exceptions = []Exception{{Path: `/a" "id:1`, Rules: []int{942100}}} },
		"欄位": func(s *Site) {
			s.Exceptions = []Exception{{Path: "/a", Rules: []int{942100}, Target: "ARGS:a,ctl:ruleEngine=Off"}}
		},
		"計分規則": func(s *Site) { s.Exceptions = []Exception{{Path: "/a", Rules: []int{949110}}} },
		"後端":   func(s *Site) { s.Upstream = "file:///etc/passwd" },
		"憑證":   func(s *Site) { s.Certs = map[string]CertRef{"other.test": {Source: SourceFile, ID: "x"}} },
		"HSTS": func(s *Site) { s.HSTS = true },
		"空名單":  func(s *Site) { s.Access = []Access{{Path: "/a"}} },
	} {
		x := ok
		change(&x)
		if validateSites([]Site{x}) == nil {
			t.Errorf("%s 應拒絕", name)
		}
	}
	if validateSites([]Site{ok, {Name: "b", Hosts: ok.Hosts, Upstream: up, Mode: ModeOff, Paranoia: 1}}) == nil {
		t.Error("重複網域應拒絕")
	}
}

// fakeCerts 是測試用的憑證來源。
type fakeCerts struct{ hosts map[string]string }

func (c *fakeCerts) SetHosts(_ string, h map[string]string)            { c.hosts = h }
func (c *fakeCerts) HasProfile(id string) bool                         { return id == "" || id == "p" }
func (c *fakeCerts) DeleteProfile(string) error                        { return nil }
func (c *fakeCerts) Certificate(*tls.ClientHelloInfo) *tls.Certificate { return nil }
func (c *fakeCerts) Challenge(*tls.ClientHelloInfo) *tls.Certificate   { return nil }

// TestPlain 確認 HTTP 會轉到 HTTPS、不會被利用來轉到其他網站，且沒有憑證時拒絕連線。
func TestPlain(t *testing.T) {
	c := &fakeCerts{}
	f, _, up := newFilter(t, t.TempDir(), config.WebFilter{Listen: ":8443"}, c)
	if err := f.SetSites(0, []Site{{Name: "a", Enabled: true, Hosts: []string{"a.example.com"}, Upstream: up, Mode: ModeOff, Paranoia: 1, ACME: true, ForceHTTPS: true},
		{Name: "b", Enabled: true, Hosts: []string{"b.example.com"}, Upstream: up, Mode: ModeOff, Paranoia: 1}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.hosts["a.example.com"]; !ok || len(c.hosts) != 1 {
		t.Fatal(c.hosts)
	}
	for _, x := range []struct {
		host, loc string
		code      int
	}{{"A.example.com:80", "https://a.example.com:8443/x?y=1", 308}, {"evil.com", "", 421}, {"b.example.com", "", 200}} {
		r := httptest.NewRequest("GET", "/x?y=1", nil)
		r.Host = x.host
		w := httptest.NewRecorder()
		f.ServePlain(w, r)
		if w.Code != x.code || w.Header().Get("Location") != x.loc {
			t.Error(x, w.Code, w.Header())
		}
	}
	if _, err := f.certificate(&tls.ClientHelloInfo{ServerName: "a.example.com"}); err == nil {
		t.Error("沒有憑證時應拒絕")
	}
}

// TestWebSocket 確認經過 WAF 的網站仍可使用 WebSocket。
func TestWebSocket(t *testing.T) {
	f, _, up := newFilter(t, t.TempDir(), config.WebFilter{}, nil)
	if err := f.SetSites(0, []Site{{Name: "a", Enabled: true, Hosts: []string{"127.0.0.1"}, Upstream: up, Mode: ModeDetect, Paranoia: 1}}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, _, err := websocket.Dial(t.Context(), strings.Replace(srv.URL, "http", "ws", 1)+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	c.Write(t.Context(), websocket.MessageText, []byte("hi"))
	if _, b, err := c.Read(t.Context()); err != nil || string(b) != "hi" {
		t.Fatal(string(b), err)
	}
}

// TestLog 確認紀錄可跨重新啟動、會輪替，且權限不開放。
func TestLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	l, err := openLog(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := range logQueue + 5 {
		l.add(Entry{ID: string(rune('a' + i%26))})
	}
	if l.dropped.Load() != 5 {
		t.Fatal("佇列滿時應捨棄", l.dropped.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	l.run(ctx)
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	if l, err = openLog(p); err != nil || len(l.list()) != logKeep {
		t.Fatal(err, len(l.list()))
	}
	if got := maskQuery("/a?x=1&password=abc&token=z"); strings.Contains(got, "abc") || strings.Contains(got, "=z") || !strings.Contains(got, "x=1") {
		t.Fatal(got)
	}
}
