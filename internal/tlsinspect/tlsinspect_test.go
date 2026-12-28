package tlsinspect

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scrubd/internal/appctl"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/policy"
)

// lab 是一組測試環境：真正的網站、解密代理與只信任代理根憑證的用戶端。
type lab struct {
	p    *Proxy
	site *httptest.Server
	addr string
	pool *x509.CertPool
	dst  atomic.Value // 模擬被導向前的目的位址
}

// newLab 建立測試環境。網站的憑證涵蓋 example.com。
func newLab(t *testing.T, apps policy.AppPolicy, ins policy.InspectPolicy, trustSite bool, site http.Handler) *lab {
	t.Helper()
	l := &lab{site: httptest.NewUnstartedServer(site), pool: x509.NewCertPool()}
	l.site.EnableHTTP2 = true
	l.site.StartTLS()
	t.Cleanup(l.site.Close)
	ev := core.NewEvents(100)
	e, err := appctl.NewEngine(ev)
	if err != nil {
		t.Fatal(err)
	}
	full := policy.Policy{Default: "accept", Apps: apps, Inspect: ins}
	full.Inspect.Enabled, full.Inspect.Src = true, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if err := full.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := appctl.Compile(full.Apps)
	if err != nil {
		t.Fatal(err)
	}
	e.SetRules(c)
	if l.p, err = New(config.TLSInspect{MaxConns: 100}, t.TempDir(), e, nil, ev); err != nil {
		t.Fatal(err)
	}
	if trustSite {
		l.p.roots.AddCert(l.site.Certificate())
	}
	x, err := Prepare(full.Inspect)
	if err != nil {
		t.Fatal(err)
	}
	l.p.SetPolicy(x)
	l.dst.Store(netip.MustParseAddrPort(l.site.Listener.Addr().String()))
	l.p.origin = func(*net.TCPConn) (netip.AddrPort, error) { return l.dst.Load().(netip.AddrPort), nil }
	l.pool.AppendCertsFromPEM(l.p.CertPEM())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- l.p.serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	})
	return l
}

// client 建立經過代理的 HTTP 用戶端。
func (l *lab) client(h2 bool, pool *x509.CertPool) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: h2, DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", l.addr)
		},
	}}
}

// url 組出網站網址；連接埠必須與真正的目的位址一致。
func (l *lab) url(host, path string) string {
	_, port, _ := net.SplitHostPort(l.site.Listener.Addr().String())
	return "https://" + host + ":" + port + path
}

// get 取得網頁，回傳狀態碼與內容。
func get(t *testing.T, c *http.Client, url string) (int, string, *http.Response) {
	t.Helper()
	r, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return r.StatusCode, string(b), r
}

// site 是測試用的網站內容。
var site = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Alt-Svc", `h3=":443"`)
	switch r.URL.Path {
	case "/tool.bin":
		w.Write(append([]byte("MZ"), make([]byte, 100000)...))
	case "/gz":
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		z.Write(append([]byte("MZ"), bytes.Repeat([]byte("abcdefg"), 5000)...))
		z.Close()
	case "/br":
		w.Header().Set("Content-Encoding", "br")
		w.Write([]byte("0123456789"))
	case "/setup.msi":
		w.Write([]byte("data"))
	case "/upgrade":
		fmt.Fprintf(w, "[%s][%s]", r.Header.Get("Upgrade"), r.Header.Get("Connection"))
	case "/empty":
		w.WriteHeader(http.StatusNoContent)
	case "/sse":
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	default:
		fmt.Fprintf(w, "%s %s %s xff=%q %s", r.Proto, r.Host, r.URL.RequestURI(), r.Header.Get("X-Forwarded-For"), r.Header.Get("Accept-Encoding"))
	}
})

// TestDecrypt 確認 HTTP/1.1 與 HTTP/2 都能解密轉送，並依路徑與檔案類型封鎖。
func TestDecrypt(t *testing.T) {
	l := newLab(t, policy.AppPolicy{Rules: []policy.AppRule{{Enabled: true, Action: "drop", Domains: []string{"example.com/secret"}}}},
		policy.InspectPolicy{BlockFiles: true}, true, site)
	for _, h2 := range []bool{false, true} {
		c := l.client(h2, l.pool)
		want := map[bool]string{false: "HTTP/1.1", true: "HTTP/2.0"}[h2]
		code, body, r := get(t, c, l.url("example.com", "/a?x=1;y=%zz"))
		if code != 200 || !strings.HasPrefix(body, want+" example.com:") || !strings.Contains(body, "/a?x=1;y=%zz") || !strings.Contains(body, `xff=""`) || r.Header.Get("Alt-Svc") != "" {
			t.Fatal(code, body, r.Header)
		}
		if n := r.TLS.PeerCertificates[0]; len(n.DNSNames) != 1 || n.DNSNames[0] != "example.com" {
			t.Fatal("憑證只能包含這個網站", n.DNSNames)
		}
		for p, code := range map[string]int{"/secret/x": 403, "/%73ecret": 403, "/tool.bin": 403, "/gz": 403, "/br": 403, "/setup.msi": 403, "/empty": 204, "/secrets": 200} {
			if got, body, _ := get(t, c, l.url("example.com", p)); got != code {
				t.Errorf("%s：%d，應為 %d，%.80s", p, got, code, body)
			}
		}
		// 串流必須立即送達，不能等內容結束。
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", l.url("example.com", "/sse"), nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "data: 1\n" {
			t.Fatal(line, err)
		}
		cancel()
		resp.Body.Close()
		if !h2 { // 只有 WebSocket 可以升級，其他協定會讓後續內容脫離檢查
			for up, want := range map[string]string{"h2c": "[][]", "websocket": "[websocket][Upgrade]"} {
				req, _ = http.NewRequest("GET", l.url("example.com", "/upgrade"), nil)
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", up)
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				if b, _ := io.ReadAll(resp.Body); string(b) != want {
					t.Errorf("升級 %s：%s", up, b)
				}
				resp.Body.Close()
			}
		}
		// 以允許的網站名稱掩護另一個網站。
		req, _ = http.NewRequest("GET", l.url("example.com", "/"), nil)
		req.Host = "hidden.example"
		if resp, err = c.Do(req); err != nil || resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatal(resp, err)
		}
		resp.Body.Close()
		c.CloseIdleConnections()
	}
	for range 100 { // 所有連線關閉後，計數必須歸零
		if l.p.active.Load() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("連線沒有正確清理", l.p.active.Load())
}

// TestBadUpstream 確認網站憑證無效時不會替它背書。
func TestBadUpstream(t *testing.T) {
	l := newLab(t, policy.AppPolicy{}, policy.InspectPolicy{ExemptDomains: []string{"exempt.example.com"}}, false, site)
	if code, body, _ := get(t, l.client(true, l.pool), l.url("example.com", "/")); code != 403 || !strings.Contains(body, "憑證無效") {
		t.Fatal(code, body)
	}
	if _, err := l.client(false, l.pool).Get(l.url("exempt.example.com", "/")); err == nil {
		t.Fatal("豁免網站的憑證無效時也應封鎖")
	}
	if s := l.p.Stats(); s.BadCert != 2 {
		t.Fatalf("%+v", s)
	}
}

// TestWrongName 確認有效憑證但名稱不符時會封鎖；這正是謊報網站名稱的情況。
func TestWrongName(t *testing.T) {
	l := newLab(t, policy.AppPolicy{}, policy.InspectPolicy{ExemptDomains: []string{"bank.example"}}, true, site)
	if code, _, _ := get(t, l.client(true, l.pool), l.url("other.example", "/")); code != 403 {
		t.Fatal(code)
	}
	if _, err := l.client(false, l.pool).Get(l.url("bank.example", "/")); err == nil {
		t.Fatal("不可用豁免網站的名稱連到其他網站")
	}
}

// TestExempt 確認豁免網站維持原本的憑證，且不解密。
func TestExempt(t *testing.T) {
	l := newLab(t, policy.AppPolicy{}, policy.InspectPolicy{ExemptDomains: []string{"example.com"}, BlockFiles: true}, true, site)
	pool := x509.NewCertPool()
	pool.AddCert(l.site.Certificate())
	c := l.client(true, pool)
	if code, _, r := get(t, c, l.url("example.com", "/tool.bin")); code != 200 || !r.TLS.PeerCertificates[0].Equal(l.site.Certificate()) {
		t.Fatal("豁免網站應直接連線", code)
	}
	if s := l.p.Stats(); s.Exempted != 1 || s.Decrypted != 0 {
		t.Fatalf("%+v", s)
	}
}

// TestBlockedAndRefused 確認被規則封鎖的網站顯示說明頁，並記錄不接受憑證的裝置。
func TestBlockedAndRefused(t *testing.T) {
	l := newLab(t, policy.AppPolicy{Rules: []policy.AppRule{{Name: "<b>影音", Enabled: true, Action: "drop", Apps: []string{"youtube"}}}},
		policy.InspectPolicy{}, true, site)
	for _, h2 := range []bool{false, true} {
		if code, body, _ := get(t, l.client(h2, l.pool), l.url("www.youtube.com", "/")); code != 403 || !strings.Contains(body, "&lt;b&gt;影音") {
			t.Fatal(code, body)
		}
	}
	if _, err := l.client(true, x509.NewCertPool()).Get(l.url("example.com", "/")); err == nil {
		t.Fatal("沒有安裝根憑證的裝置應拒絕連線")
	}
	for range 50 {
		if x := l.p.Pinned(); len(x) == 1 && x[0].Host == "example.com" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("應記錄不接受憑證的網站", l.p.Pinned())
}

// TestNotTLS 確認非 TLS 的內容會被拒絕。
func TestNotTLS(t *testing.T) {
	l := newLab(t, policy.AppPolicy{}, policy.InspectPolicy{}, true, site)
	c, err := net.Dial("tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "GET / HTTP/1.1\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Fatalf("%q", b)
	}
}

// TestRaw 確認解密後不是 HTTP 的內容仍能雙向轉送。
func TestRaw(t *testing.T) {
	l := newLab(t, policy.AppPolicy{}, policy.InspectPolicy{}, true, site)
	echo, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: l.site.TLS.Certificates, NextProtos: []string{"echo"}})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	l.dst.Store(netip.MustParseAddrPort(echo.Addr().String()))
	for _, alpn := range [][]string{nil, {"echo"}} {
		c, err := tls.Dial("tcp", l.addr, &tls.Config{RootCAs: l.pool, ServerName: "example.com", NextProtos: alpn})
		if err != nil {
			t.Fatal(err)
		}
		msg := bytes.Repeat([]byte("binary\x00data......"), 5000)
		go func() { c.Write(msg); c.CloseWrite() }()
		if b, err := io.ReadAll(c); err != nil || !bytes.Equal(b, msg) {
			t.Fatal(len(b), err)
		}
		c.Close()
	}
}

// TestAuthority 確認根憑證重啟後不變、限制用途，且私鑰外洩風險或檔案缺漏時拒絕啟動。
func TestAuthority(t *testing.T) {
	dir := t.TempDir()
	a, err := openAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openAuthority(dir)
	if err != nil || a.fingerprint() != b.fingerprint() {
		t.Fatal("根憑證應維持不變", err)
	}
	if !a.cert.IsCA || !a.cert.MaxPathLenZero || a.cert.KeyUsage&x509.KeyUsageDigitalSignature != 0 {
		t.Fatal("根憑證用途過寬")
	}
	if bytes.Contains(a.PEM(), []byte("PRIVATE")) {
		t.Fatal("下載的根憑證不可包含私鑰")
	}
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".example.com"
	for _, n := range []string{"example.com", "192.0.2.1", "2001:db8::1", long} {
		c, err := a.leafFor(n)
		if err != nil {
			t.Fatal(err)
		}
		x, _ := x509.ParseCertificate(c.Certificate[0])
		pool := x509.NewCertPool()
		pool.AddCert(a.cert)
		if _, err := x.Verify(x509.VerifyOptions{Roots: pool, DNSName: n}); err != nil || x.IsCA {
			t.Fatal(n, err)
		}
		if again, _ := a.leafFor(n); again != c {
			t.Fatal("應使用快取")
		}
	}
	key := filepath.Join(dir, caKeyName)
	os.Chmod(key, 0o644)
	if _, err := openAuthority(dir); err == nil {
		t.Fatal("私鑰權限過寬應拒絕")
	}
	os.Remove(key)
	if _, err := openAuthority(dir); err == nil {
		t.Fatal("私鑰遺失時不可默默換掉根憑證")
	}
}

// TestHiddenDNS 確認自行架設、不在任何名單內的加密 DNS，解密後仍會被強制 DNS 擋下。
func TestHiddenDNS(t *testing.T) {
	query := append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x07example\x03com\x00\x00\x01\x00\x01"...)
	l := newLab(t, policy.AppPolicy{}, policy.InspectPolicy{}, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/quiet" { // 請求沒有任何特徵，只能由回應判斷
			w.Header().Set("Content-Type", "application/dns-message")
		}
		io.WriteString(w, "ok")
	}))
	post := func(h2 bool, path, typ string) int {
		t.Helper()
		c := l.client(h2, l.pool)
		defer c.CloseIdleConnections()
		r, err := c.Post(l.url("example.com", path), typ, bytes.NewReader(query))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code := post(true, "/x", "application/dns-message"); code != 200 {
		t.Fatal("未啟用時不應封鎖", code)
	}
	l.p.engine.SetDNS(policy.DNSPolicy{Enabled: true, Src: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	for _, h2 := range []bool{false, true} {
		for _, c := range []struct {
			path, typ string
			code      int
		}{{"/x", "application/dns-message", 403}, {"/quiet", "text/plain", 403}, {"/x?dns=" + base64.RawURLEncoding.EncodeToString(query), "text/plain", 403}, {"/x", "text/plain", 200}} {
			if code := post(h2, c.path, c.typ); code != c.code {
				t.Errorf("%s %s：%d，應為 %d", c.path, c.typ, code, c.code)
			}
		}
	}
	// DNS over TLS 藏在 443 埠：一種表明協定，一種不表明。
	echo, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: l.site.TLS.Certificates, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	l.dst.Store(netip.MustParseAddrPort(echo.Addr().String()))
	for _, alpn := range [][]string{nil, {"dot"}} {
		c, err := tls.Dial("tcp", l.addr, &tls.Config{RootCAs: l.pool, ServerName: "example.com", NextProtos: alpn})
		if err != nil {
			continue // 交握時就被拒絕
		}
		c.Write(append([]byte{0, byte(len(query))}, query...))
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if b, _ := io.ReadAll(c); bytes.Contains(b, query) {
			t.Fatal("DNS over TLS 沒有被封鎖", alpn)
		}
		c.Close()
	}
}
