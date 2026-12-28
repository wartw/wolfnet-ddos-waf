package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"scrubd/internal/config"
	"scrubd/internal/core"
)

// testCert 產生測試用的自簽憑證。
func testCert(t *testing.T, host string, from, to time.Time) (*tls.Certificate, []byte, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(from.UnixNano()), Subject: pkix.Name{CommonName: "t"}, NotBefore: from, NotAfter: to,
		DNSNames: []string{host}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	cp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kp := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	x, err := tls.X509KeyPair(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	return &x, cp, kp
}

// newManager 建立測試用的模組，預設所有網域都已設定 DNS。
func newManager(t *testing.T, dir string, cfg config.ACME) *Manager {
	t.Helper()
	cfg.AgreeTOS = true
	m, err := New(cfg, dir, false, core.NewEvents(50))
	if err != nil {
		t.Fatal(err)
	}
	m.lookup = func(context.Context, string) error { return nil }
	return m
}

// TestDueTime 確認更換時間依有效期比例計算，且不會晚到沒有時間處理失敗。
func TestDueTime(t *testing.T) {
	cas := []issuer{{url: "a"}}
	from := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, days := range []int{6, 45, 64, 90} {
		life := time.Duration(days) * 24 * time.Hour
		c, _, _ := testCert(t, "a.example.com", from, from.Add(life))
		at := dueTime("a.example.com", c, record{CA: "a"}, cas).Sub(from)
		if at > life*2/3 || at < life*6/10 {
			t.Errorf("%d 天的憑證在 %v 更換", days, at)
		}
		rec := record{CA: "a", Serial: serial(c.Leaf), RenewAt: from.Add(life * 2)}
		if got := dueTime("a.example.com", c, rec, cas); got.After(from.Add(life * 5 / 6)) {
			t.Error("不可採用過晚的建議", got)
		}
		rec.RenewAt = from
		if got := dueTime("a.example.com", c, rec, cas); !got.Equal(from) {
			t.Error("應採用提前更換的建議", got)
		}
		if !dueTime("a.example.com", c, record{CA: "b"}, cas).IsZero() {
			t.Error("更換憑證機構後應重新申請")
		}
	}
}

// TestARIID 使用 RFC 9773 的範例確認識別碼。
func TestARIID(t *testing.T) {
	sn, _ := new(big.Int).SetString("87654321", 16)
	c := &x509.Certificate{AuthorityKeyId: []byte{0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4}, SerialNumber: sn}
	if got := ariID(c); got != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Fatal(got)
	}
}

// TestBackoff 確認失敗會逐次拉長間隔，重新啟動後仍然有效，並且會保護憑證機構的額度。
func TestBackoff(t *testing.T) {
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(400) }))
	defer srv.Close()
	dir, cfg := t.TempDir(), config.ACME{CAs: []config.CA{{URL: srv.URL}}}
	m := newManager(t, dir, cfg)
	m.client = srv.Client()
	m.SetHosts("網站", map[string]string{"a.example.com": "", "../x": "", "*.example.com": "", "10.0.0.1": ""})
	if s := m.Statuses(); len(s) != 1 || s[0].State != "pending" {
		t.Fatal("不合法的網域應被排除", s)
	}
	m.check(t.Context(), "a.example.com")
	s := m.Statuses()[0]
	if calls != 1 || s.State != "error" || time.Until(s.NextTry) < 14*time.Minute {
		t.Fatal(calls, s)
	}
	m = newManager(t, dir, cfg) // 重新啟動
	m.client = srv.Client()
	m.SetHosts("網站", map[string]string{"a.example.com": ""})
	m.check(t.Context(), "a.example.com")
	if calls != 1 {
		t.Fatal("重新啟動後不應立即重試")
	}
	if m.Retry("a.example.com") == nil || m.Retry("b.example.com") == nil {
		t.Fatal("手動重試太頻繁或網域不存在時應拒絕")
	}
	m.state["a.example.com"].Last = time.Now().Add(-time.Hour)
	if err := m.Retry("a.example.com"); err != nil {
		t.Fatal(err)
	}
	m.check(t.Context(), "a.example.com")
	if calls != 2 || time.Until(m.Statuses()[0].NextTry) < 29*time.Minute {
		t.Fatal("手動重試應立即執行，並把間隔加倍", calls)
	}
	m.lookup = func(context.Context, string) error { return &net.DNSError{IsNotFound: true} }
	m.state["a.example.com"].Next = time.Time{}
	m.check(t.Context(), "a.example.com")
	if calls != 2 {
		t.Fatal("沒有 DNS 紀錄時不應向憑證機構申請")
	}
}

// TestDomainFault 確認只有網域驗證失敗時才不改用備用機構。
func TestDomainFault(t *testing.T) {
	bad := &acme.AuthorizationError{Errors: []error{errors.New("urn:ietf:params:acme:error:connection")}}
	caa := &acme.AuthorizationError{Errors: []error{errors.New("urn:ietf:params:acme:error:caa")}}
	if !domainFault(fmt.Errorf("x: %w", bad)) || domainFault(caa) || domainFault(errors.New("timeout")) {
		t.Fatal("判斷不正確")
	}
	ue := &url.Error{Op: "Get", URL: "https://x", Err: errors.New("refused")}
	if !unreachable(fmt.Errorf("x: %w", ue)) || unreachable(errors.Join(ue, bad)) || unreachable(errors.Join(ue, &acme.Error{})) {
		t.Fatal("連線失敗的判斷不正確")
	}
}

// TestStateDamaged 確認狀態檔損壞時仍可啟動，且憑證不屬於該網域時不會採用。
func TestStateDamaged(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "acme", "certs"), 0o700)
	os.WriteFile(filepath.Join(dir, "acme", "state.json"), []byte(`{"x":`), 0o600)
	_, c, k := testCert(t, "other.example.com", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	os.WriteFile(filepath.Join(dir, "acme", "certs", "a.example.com.pem"), append(k, c...), 0o600)
	os.WriteFile(filepath.Join(dir, "acme", "certs", "other.example.com.pem"), append(k, c...), 0o600)
	m := newManager(t, dir, config.ACME{CAs: []config.CA{{URL: "https://x"}}})
	m.SetHosts("網站", map[string]string{"a.example.com": "", "other.example.com": ""})
	if m.Certificate(&tls.ClientHelloInfo{ServerName: "a.example.com"}) != nil {
		t.Fatal("不可使用其他網域的憑證")
	}
	if m.Certificate(&tls.ClientHelloInfo{ServerName: "OTHER.example.com."}) == nil {
		t.Fatal("應載入磁碟上的憑證")
	}
	m.SetHosts("網站", nil)
	if m.Certificate(&tls.ClientHelloInfo{ServerName: "other.example.com"}) != nil {
		t.Fatal("移除的網域不應再提供憑證")
	}
}

// freePort 取得可用的連接埠。
func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestPebble 以 Let's Encrypt 的測試伺服器走完整流程。
// 需要 SCRUBD_PEBBLE 指到放有 pebble 與 pebble-challtestsrv 的目錄。
func TestPebble(t *testing.T) {
	bin := os.Getenv("SCRUBD_PEBBLE")
	if bin == "" {
		t.Skip("未設定 SCRUBD_PEBBLE")
	}
	dir := t.TempDir()
	_, cp, kp := testCert(t, "localhost", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	os.WriteFile(dir+"/c.pem", cp, 0o600)
	os.WriteFile(dir+"/k.pem", kp, 0o600)
	os.WriteFile(dir+"/eab.key", []byte("zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W\n"), 0o600)
	api, mgmt, plain, secure, dns := freePort(t), freePort(t), freePort(t), freePort(t), freePort(t)
	conf, _ := json.Marshal(map[string]any{"pebble": map[string]any{
		"listenAddress": fmt.Sprintf("127.0.0.1:%d", api), "managementListenAddress": fmt.Sprintf("127.0.0.1:%d", mgmt),
		"certificate": dir + "/c.pem", "privateKey": dir + "/k.pem", "httpPort": plain, "tlsPort": secure,
		"externalAccountBindingRequired": true,
		"externalAccountMACKeys":         map[string]string{"kid-1": "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"},
		"profiles":                       map[string]any{"default": map[string]any{"description": "d", "validityPeriod": 7776000}}}})
	os.WriteFile(dir+"/p.json", conf, 0o600)
	for _, c := range []*exec.Cmd{
		exec.Command(bin+"/pebble-challtestsrv", "-defaultIPv6", "", "-defaultIPv4", "127.0.0.1", "-dnsserver", fmt.Sprintf("127.0.0.1:%d", dns), "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-management", fmt.Sprintf("127.0.0.1:%d", freePort(t))),
		exec.Command(bin+"/pebble", "-config", dir+"/p.json", "-strict", "-dnsserver", fmt.Sprintf("127.0.0.1:%d", dns)),
	} {
		c.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=5")
		if testing.Verbose() {
			c.Stdout, c.Stderr = os.Stderr, os.Stderr
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		defer c.Process.Kill()
	}
	time.Sleep(2 * time.Second)
	dirURL := fmt.Sprintf("https://127.0.0.1:%d/dir", api)
	cfg := config.ACME{HTTPListen: fmt.Sprintf("127.0.0.1:%d", plain), CAFile: dir + "/c.pem", Email: "a@example.com",
		CAs: []config.CA{{URL: fmt.Sprintf("https://127.0.0.1:%d/dead", freePort(t))}, {URL: dirURL, EABKeyID: "kid-1", EABKeyFile: dir + "/eab.key"}}}
	m := newManager(t, dir, cfg)
	m.alpn = true
	// 模擬網站服務：只提供憑證，供 TLS-ALPN-01 驗證。
	ln, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", secure), &tls.Config{NextProtos: []string{"h2", acme.ALPNProto}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := m.Challenge(h); c != nil {
			return c, nil
		}
		return nil, errors.New("沒有憑證")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	if err := m.SaveProfile(Profile{Name: "自訂", URL: dirURL, EABKid: "kid-1", EABKey: "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W", KeyType: keyRSA, Agree: true}); err != nil {
		t.Fatal(err)
	}
	m.SetHosts("網站", map[string]string{"http.example.com": "", "alpn.example.com": m.profiles[0].ID})
	m.state["alpn.example.com"].Method = 1
	go func() { done <- m.Run(ctx) }()
	for range 60 {
		time.Sleep(time.Second)
		if s := m.Statuses(); s[0].State == "valid" && s[1].State == "valid" {
			break
		}
	}
	for _, s := range m.Statuses() {
		if s.State != "valid" {
			t.Fatalf("%+v", s)
		}
	}
	if _, ok := (*m.certs.Load())["alpn.example.com"].Leaf.PublicKey.(*rsa.PublicKey); !ok {
		t.Fatal("應依設定使用 RSA 金鑰")
	}
	host := "http.example.com"
	c := (*m.certs.Load())[host]
	if m.state[host].CA != dirURL || c.Leaf.VerifyHostname(host) != nil {
		t.Fatal("應使用備用機構核發的憑證")
	}
	if fi, err := os.Stat(m.certPath(host)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("憑證檔權限不正確", err)
	}
	rec := *m.state[host]
	m.refreshARI(t.Context(), host, c.Leaf, &rec)
	if rec.RenewAt.IsZero() || rec.RenewAt.Before(time.Now()) || rec.RenewAt.After(c.Leaf.NotAfter) {
		t.Fatal("沒有取得續期建議", rec.RenewAt)
	}
	// 建議時間已過時，應重新申請並換上新憑證；同一個帳號可以再次使用。
	rec.RenewAt, rec.AskedAt, rec.Next = time.Now().Add(-time.Minute), time.Now(), time.Time{}
	m.save(host, rec)
	m.poke()
	for range 40 {
		time.Sleep(500 * time.Millisecond)
		if (*m.certs.Load())[host] != c {
			break
		}
	}
	if (*m.certs.Load())[host] == c {
		t.Fatal("沒有續期", m.Statuses())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
