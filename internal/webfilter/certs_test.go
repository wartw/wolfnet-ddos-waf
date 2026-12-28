package webfilter

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scrubd/internal/config"
)

// selfSigned 產生自簽憑證的 PEM。
func selfSigned(t *testing.T, hosts ...string) (string, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: hosts}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

// TestHostCerts 確認同一個網站的每個網址可使用不同憑證，且服務中途可由 HTTP 改用 HTTPS。
func TestHostCerts(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	f, _, up := newFilter(t, dir, config.WebFilter{Listen: addr}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	c1, k1 := selfSigned(t, "a.test")
	c2, k2 := selfSigned(t, "*.b.test")
	x1, err := f.PutFile("", "一", c1, k1)
	if err != nil {
		t.Fatal(err)
	}
	x2, err := f.PutFile("", "二", c2, k2)
	if err != nil {
		t.Fatal(err)
	}
	s := Site{Name: "a", Enabled: true, Hosts: []string{"a.test", "x.b.test", "none.test"}, Upstream: up, Mode: ModeOff, Paranoia: 1}
	if err := f.SetSites(0, []Site{s}); err != nil {
		t.Fatal(err)
	}
	get := func(host string) (*http.Response, error) {
		scheme := "http"
		if f.useTLS() {
			scheme = "https"
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host}, DisableKeepAlives: true} // 測試只比對憑證內容
		defer tr.CloseIdleConnections()
		r, _ := http.NewRequest("GET", scheme+"://"+addr+"/", nil)
		r.Host = host
		var resp *http.Response
		var err error
		for range 50 { // 等服務開始監聽
			if resp, err = tr.RoundTrip(r); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return resp, nil
			}
			if host == "none.test" && f.useTLS() {
				return nil, err
			}
			time.Sleep(50 * time.Millisecond)
		}
		return nil, err
	}
	if r, err := get("a.test"); err != nil || r.StatusCode != 200 || r.TLS != nil {
		t.Fatal("沒有憑證時應維持 HTTP", err)
	}
	for name, bad := range map[string]map[string]CertRef{
		"不涵蓋":  {"a.test": {SourceFile, x2.ID}},
		"不存在":  {"a.test": {SourceFile, "aaaaaaaaaaaa"}},
		"沒有啟用": {"a.test": {SourceACME, ""}},
	} {
		s.Certs = bad
		if f.SetSites(1, []Site{s}) == nil {
			t.Errorf("%s 應拒絕", name)
		}
	}
	s.Certs = map[string]CertRef{"a.test": {SourceFile, x1.ID}, "x.b.test": {SourceFile, x2.ID}}
	if err := f.SetSites(1, []Site{s}); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"a.test": "a.test", "x.b.test": "*.b.test"} {
		r, err := get(host)
		if err != nil || r.StatusCode != 200 || r.TLS == nil || r.TLS.PeerCertificates[0].DNSNames[0] != want {
			t.Fatal(host, err)
		}
	}
	for _, host := range []string{"none.test", "other.test"} {
		if _, err := f.certificate(&tls.ClientHelloInfo{ServerName: host}); err == nil {
			t.Error("沒有憑證的網址不可使用其他網址的憑證", host)
		}
	}
	if f.DeleteFile(x1.ID) == nil {
		t.Error("使用中的憑證不可刪除")
	}
	if _, err := f.PutFile(x1.ID, "一", c2, k2); err == nil {
		t.Error("更換後不涵蓋使用中網址應拒絕")
	}
	c3, k3 := selfSigned(t, "a.test", "new.test")
	if _, err := f.PutFile(x1.ID, "一", c3, k3); err != nil {
		t.Fatal(err)
	}
	if r, err := get("a.test"); err != nil || len(r.TLS.PeerCertificates[0].DNSNames) != 2 {
		t.Fatal("更換後應立即生效", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// 憑證檔遺失時仍要能啟動，其他網址不受影響。
	os.Remove(filepath.Join(dir, "certs", x1.ID+".json"))
	f, _, _ = newFilter(t, dir, config.WebFilter{Listen: addr}, nil)
	if !f.useTLS() {
		t.Error("重新啟動後應使用 HTTPS")
	}
	if _, err := f.certificate(&tls.ClientHelloInfo{ServerName: "a.test"}); err == nil {
		t.Error("遺失的憑證不應有替代品")
	}
	if _, err := f.certificate(&tls.ClientHelloInfo{ServerName: "X.b.test."}); err != nil {
		t.Error(err)
	}
}

// TestUpgradeSites 確認 0.6.0 的整站自動憑證會轉成逐一網址設定，並可各自選擇 ACME 設定。
func TestUpgradeSites(t *testing.T) {
	dir := t.TempDir()
	b, _ := json.Marshal(map[string]any{"rev": 4, "sites": []any{map[string]any{"name": "a", "enabled": true, "hosts": []string{"a.example.com", "b.example.com"},
		"upstream": "http://10.0.0.5", "mode": "off", "paranoia": 1, "acme": true, "force_https": true}}})
	os.WriteFile(filepath.Join(dir, "web.json"), b, 0o600)
	c := &fakeCerts{}
	f, _, _ := newFilter(t, dir, config.WebFilter{Listen: ":8443"}, c)
	rev, sites := f.Sites()
	if rev != 4 || len(c.hosts) != 2 || sites[0].ACME || sites[0].Certs["b.example.com"].Source != SourceACME {
		t.Fatal(rev, c.hosts, sites)
	}
	next := sites[0]
	next.Certs = map[string]CertRef{"a.example.com": {SourceACME, "p"}, "b.example.com": {SourceACME, ""}}
	if err := f.SetSites(4, []Site{next}); err != nil || c.hosts["a.example.com"] != "p" {
		t.Fatal(err, c.hosts)
	}
	if f.DeleteProfile("p") == nil {
		t.Error("使用中的 ACME 設定不可刪除")
	}
	next.Certs = map[string]CertRef{"a.example.com": {SourceACME, "gone"}}
	if f.SetSites(5, []Site{next}) == nil {
		t.Error("不存在的 ACME 設定應拒絕")
	}
}
