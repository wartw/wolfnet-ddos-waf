package edr

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"scrubd/internal/agent"
	"scrubd/internal/audit"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/edrproto"
	"scrubd/internal/platform"
	"scrubd/internal/scrub"
)

// fakeBackend 只提供封鎖用得到的功能。
type fakeBackend struct{ platform.Backend }

// UpdateBlocks 一律成功。
func (fakeBackend) UpdateBlocks(context.Context, []platform.Block, []netip.Prefix) error { return nil }

// SetFeed 一律成功。
func (fakeBackend) SetFeed(context.Context, []netip.Prefix) error { return nil }

// watcher 收集送出的事件。
type watcher struct {
	mu   sync.Mutex
	list []core.Incident
}

// OnEvent 不處理。
func (*watcher) OnEvent(core.Event) {}

// OnIncident 收集事件。
func (w *watcher) OnIncident(i core.Incident) {
	w.mu.Lock()
	w.list = append(w.list, i)
	w.mu.Unlock()
}

// rules 列出收到的規則名稱。
func (w *watcher) rules() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, i := range w.list {
		out = append(out, i.Rule)
	}
	return strings.Join(out, ",")
}

// newServer 建立測試用的伺服器與 HTTPS 服務。
func newServer(t *testing.T, dir string) (*Server, *httptest.Server, *watcher) {
	t.Helper()
	l, err := audit.Open(filepath.Join(t.TempDir(), "a"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ev, w := core.NewEvents(50), &watcher{}
	ev.Observe(w)
	g := scrub.NewGuard(scrub.GuardConfig{Duration: time.Hour, MaxDuration: time.Hour, MaxEntries: 1000}, fakeBackend{}, ev, l)
	s, err := New(config.EDR{Enabled: true, Listen: ":0", MaxAgents: 3, Packages: t.TempDir()}, dir, g, ev)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewUnstartedServer(s.routes())
	hs.TLS = s.ca.tlsConfig()
	hs.StartTLS()
	t.Cleanup(hs.Close)
	return s, hs, w
}

// join 註冊一個代理並回傳身分與已設定憑證的連線。
func join(t *testing.T, s *Server, hs *httptest.Server) (*agent.Identity, *http.Client) {
	t.Helper()
	tok, _, err := s.NewToken(time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	id, err := agent.Enroll(context.Background(), hs.Listener.Addr().String(), tok, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := x509.ParsePKCS8PrivateKey(id.Key)
	return id, clientWith(&tls.Certificate{Certificate: [][]byte{id.Cert}, PrivateKey: key})
}

// clientWith 建立使用指定憑證的連線；伺服器身分不是這些測試的重點。
func clientWith(c *tls.Certificate) *http.Client {
	conf := &tls.Config{InsecureSkipVerify: true}
	if c != nil {
		conf.Certificates = []tls.Certificate{*c}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: conf}, Timeout: 10 * time.Second}
}

// call 送出請求並回傳狀態碼與內容；連線被拒絕時狀態碼為 0。
func call(hc *http.Client, url string, in any) (int, string) {
	b, _ := json.Marshal(in)
	r, err := hc.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, err.Error()
	}
	defer r.Body.Close()
	out, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(out)
}

// TestEnroll 確認註冊碼只能使用指定次數、會過期、不存原文，且指紋不符時代理拒絕連線。
func TestEnroll(t *testing.T) {
	dir := t.TempDir()
	s, hs, _ := newServer(t, dir)
	addr, ctx := hs.Listener.Addr().String(), context.Background()
	tok, _, _ := s.NewToken(time.Hour, 1)
	secret, finger, _ := strings.Cut(tok, ".")
	if _, err := agent.Enroll(ctx, addr, secret+"."+strings.Repeat("0", 64), t.TempDir()); err == nil || !strings.Contains(err.Error(), "不符") {
		t.Fatal("指紋不符仍可註冊：", err)
	}
	if b, _ := os.ReadFile(s.path()); bytes.Contains(b, []byte(secret)) {
		t.Fatal("註冊碼原文被寫入磁碟")
	}
	if _, err := agent.Enroll(ctx, addr, tok, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Enroll(ctx, addr, tok, t.TempDir()); err == nil {
		t.Fatal("註冊碼可以重複使用")
	}
	tok, _, _ = s.NewToken(time.Hour, 1)
	s.tokens[len(s.tokens)-1].Expires = time.Now().Add(-time.Second)
	if _, err := agent.Enroll(ctx, addr, tok, t.TempDir()); err == nil {
		t.Fatal("過期的註冊碼仍可使用")
	}
	// 連續猜測會被鎖定，之後連正確的註冊碼也不接受。
	for range 12 {
		agent.Enroll(ctx, addr, strings.Repeat("0", 48)+"."+finger, t.TempDir())
	}
	tok, _, _ = s.NewToken(time.Hour, 1)
	if _, err := agent.Enroll(ctx, addr, tok, t.TempDir()); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatal("猜測註冊碼沒有被鎖定：", err)
	}
	// 重新載入後仍認得同一台主機，根憑證不變。
	s2, _, _ := newServer(t, dir)
	if len(s2.agents) != 1 || s2.ca.fingerprint() != finger {
		t.Fatal("重新載入後資料不同")
	}
}

// TestAuth 確認沒有憑證、別的機構核發的憑證、改用其他金鑰與已移除的主機都不能回報。
func TestAuth(t *testing.T) {
	s, hs, _ := newServer(t, t.TempDir())
	id, hc := join(t, s, hs)
	url := hs.URL + "/v1/report"
	if code, body := call(hc, url, edrproto.Report{Version: "1"}); code != 200 {
		t.Fatal(code, body)
	}
	if code, _ := call(clientWith(nil), url, edrproto.Report{}); code != 401 {
		t.Fatal("沒有憑證也能回報", code)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, err := createAuthority(filepath.Join(t.TempDir(), "c"), filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	der, _ := other.signAgent(id.ID, &key.PublicKey)
	if code, _ := call(clientWith(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}), url, edrproto.Report{}); code == 200 {
		t.Fatal("接受其他機構核發的憑證")
	}
	der, _ = s.ca.signAgent(id.ID, &key.PublicKey) // 本機構核發，但不是登記的金鑰
	if code, _ := call(clientWith(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}), url, edrproto.Report{}); code != 401 {
		t.Fatal("接受沒有登記的金鑰", code)
	}
	if code, body := call(hc, hs.URL+"/v1/renew", struct{}{}); code != 200 || !strings.Contains(body, id.ID) {
		t.Fatal("無法換發憑證", code, body)
	}
	if err := s.SetIsolated(id.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if s.Remove(id.ID) == nil {
		t.Fatal("隔離中的主機不應能移除")
	}
	s.SetIsolated(id.ID, false, "")
	if err := s.Remove(id.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(hc, url, edrproto.Report{}); code != 401 {
		t.Fatal("移除後仍可回報", code)
	}
}

// TestHostile 確認遭入侵的代理送來的異常內容不會造成危害。
func TestHostile(t *testing.T) {
	s, hs, w := newServer(t, t.TempDir())
	id, hc := join(t, s, hs)
	url := hs.URL + "/v1/report"
	huge := strings.Repeat("字", 5000)
	fs := []edrproto.Finding{
		{Kind: "block", Rule: "x", Severity: 1},
		{Kind: edrproto.KindProcess, Rule: "neg", Severity: -5},
		{Kind: edrproto.KindProcess, Rule: "", Severity: 1},
		{Kind: edrproto.KindProcess, Rule: "ok", Name: "a\r\nb\u202e", Severity: 2, Text: huge, Target: huge, PID: -9, Count: -3, Time: time.Now().Add(time.Hour)},
	}
	if code, body := call(hc, url, edrproto.Report{Version: "1", Findings: fs, Hostname: huge}); code != 200 {
		t.Fatal(code, body)
	}
	if got := w.rules(); got != "ok" {
		t.Fatal("收到不合格的發現：", got)
	}
	i := w.list[0]
	if strings.ContainsAny(i.RuleName, "\r\n\u202e") || len([]rune(i.Text)) > 1501 || len([]rune(i.Target)) > 301 || i.Time.After(time.Now().Add(time.Minute)) {
		t.Fatalf("內容沒有整理：%q %d %v", i.RuleName, len([]rune(i.Text)), i.Time)
	}
	// 一台代理誣陷大量位址時，最多只影響規定的數量；內部位址完全不受影響。
	for n := range 6 {
		fs = nil
		for k := range edrproto.MaxFindings {
			fs = append(fs, edrproto.Finding{Kind: edrproto.KindLogin, Rule: edrproto.RuleLoginFail, Severity: 4, Count: 1 << 30, Source: netip.AddrFrom4([4]byte{203, 0, byte(n / 3), byte(k)})})
		}
		fs[0].Source = netip.MustParseAddr("10.0.0.1")
		call(hc, url, edrproto.Report{Version: "1", Findings: fs})
	}
	if n := len(s.guard.List()); n == 0 || n > maxSignals {
		t.Fatal("封鎖數量不正確", n)
	}
	if s.guard.Denied(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("內部位址被自動封鎖")
	}
	if len(s.agents[id.ID].recent) != maxRecent {
		t.Fatal("沒有限制保留數", len(s.agents[id.ID].recent))
	}
	// 只能結束代理回報過的程序。
	if s.Kill(id.ID, 1, 0) == nil {
		t.Fatal("可以結束沒有回報過的程序")
	}
	if code, _ := call(hc, url, strings.Repeat("x", edrproto.MaxBody+10)); code == 200 {
		t.Fatal("接受過大的內容")
	}
}

// TestCommands 確認隔離、結束程序、惡意連線比對與離線偵測。
func TestCommands(t *testing.T) {
	s, hs, w := newServer(t, t.TempDir())
	id, hc := join(t, s, hs)
	url := hs.URL + "/v1/report"
	bad := netip.MustParseAddr("198.51.100.7")
	if _, err := s.guard.SetFeed(context.Background(), []netip.Prefix{netip.PrefixFrom(bad, 32)}); err != nil {
		t.Fatal(err)
	}
	f := edrproto.Finding{Kind: edrproto.KindProcess, Rule: "shell", Name: "n", Severity: 1, PID: 77, Start: 1<<63 + 1}
	r := edrproto.Report{Version: "1", Findings: []edrproto.Finding{f}, Remotes: []netip.Addr{bad, netip.MustParseAddr("198.51.100.8")}}
	call(hc, url, r)
	call(hc, url, edrproto.Report{Version: "1", Remotes: r.Remotes})
	if got := w.rules(); got != "shell,bad_remote" {
		t.Fatal("事件不正確：", got)
	}
	if err := s.Kill(id.ID, 77, 1<<63+1); err != nil {
		t.Fatal(err)
	}
	s.SetIsolated(id.ID, true, "測試")
	var out edrproto.Reply
	_, body := call(hc, url, edrproto.Report{Version: "1"})
	json.Unmarshal([]byte(body), &out)
	if !out.Isolate || len(out.Kill) != 1 || out.Kill[0].Start != 1<<63+1 {
		t.Fatal("指示不正確：", body)
	}
	_, body = call(hc, url, edrproto.Report{Version: "1", Isolated: true, Results: []edrproto.KillResult{{ID: out.Kill[0].ID}}})
	out = edrproto.Reply{}
	json.Unmarshal([]byte(body), &out)
	if len(out.Kill) != 0 {
		t.Fatal("已完成的要求仍重複下達")
	}
	s.tick(time.Now().Add(3 * time.Minute))
	s.tick(time.Now().Add(4 * time.Minute))
	if got := w.rules(); got != "shell,bad_remote,offline" {
		t.Fatal("離線偵測不正確：", got)
	}
	for _, e := range s.events.Recent() { // 事件頁連檢視者都能看
		if strings.Contains(e.Text, bad.String()) {
			t.Fatal("事件頁含有細節：", e.Text)
		}
	}
}

// TestDownload 確認只能下載代理程式。
func TestDownload(t *testing.T) {
	s, hs, _ := newServer(t, t.TempDir())
	os.WriteFile(filepath.Join(s.cfg.Packages, "scrubd-agent-linux-amd64"), []byte("bin"), 0o644)
	os.WriteFile(filepath.Join(s.cfg.Packages, "secret"), []byte("x"), 0o644)
	for path, want := range map[string]int{"scrubd-agent-linux-amd64": 200, "secret": 404, "..%2f..%2fetc%2fpasswd": 404, "scrubd-agent-windows-amd64.exe": 404} {
		r, err := clientWith(nil).Get(hs.URL + "/download/" + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != want {
			t.Errorf("%s：%d", path, r.StatusCode)
		}
	}
	if p := s.Packages(); len(p) != 1 || len(p[0].SHA256) != 64 {
		t.Fatal(p)
	}
}

// FuzzReport 確認任意內容都不會讓伺服器異常。
func FuzzReport(f *testing.F) {
	f.Add([]byte(`{"findings":[{"kind":"host_login","rule":"login_fail","severity":3,"source":"::ffff:1.2.3.4"}],"remotes":["1.1.1.1"]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var r edrproto.Report
		if json.Unmarshal(b, &r) != nil {
			return
		}
		for i := range r.Findings {
			x := r.Findings[i]
			if sanitize(&x, time.Now()) {
				incident("h", x, nil)
				if strings.ContainsAny(x.Name+x.Text+x.Target+x.User+x.Rule, "\r\n\x00") {
					t.Fatal("含有控制字元")
				}
			}
		}
	})
}
