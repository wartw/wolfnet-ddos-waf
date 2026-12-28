package certstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrubd/internal/core"
)

// issued 是測試用的憑證與私鑰。
type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
	pem  string
	kpem string
}

// make 產生憑證；parent 為 nil 時自簽。
func mk(t *testing.T, name string, parent *issued, key crypto.Signer, change func(*x509.Certificate)) *issued {
	t.Helper()
	if key == nil {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	c := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), BasicConstraintsValid: true}
	if change == nil {
		c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign
	} else {
		c.DNSNames = []string{name}
		change(c)
	}
	p, pk := c, key
	if parent != nil {
		p, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, p, key.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := x509.ParseCertificate(der)
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	return &issued{x, key, string(encode(x)), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))}
}

func same(*x509.Certificate) {}

// TestParse 確認憑證鏈會自動排序，並拒絕不可用或不安全的內容。
func TestParse(t *testing.T) {
	root := mk(t, "root", nil, nil, nil)
	mid := mk(t, "mid", root, nil, nil)
	leaf := mk(t, "a.example.com", mid, nil, same)
	other := mk(t, "b.example.com", mid, nil, same)
	chain, key, err := Parse(root.pem+other.pem+mid.pem+leaf.pem+leaf.pem, leaf.kpem)
	if err != nil || chain != leaf.pem+mid.pem || key != leaf.kpem {
		t.Fatal("應以網站憑證開頭，去除重複、無關與根憑證", err, strings.Count(chain, "BEGIN"))
	}
	if chain, _, err = Parse("說明文字\r\n"+strings.ReplaceAll(leaf.kpem+leaf.pem, "\n", "\r\n"), ""); err != nil || chain != leaf.pem {
		t.Fatal("應接受合併成一份的內容與 Windows 換行", err)
	}
	weak := func() crypto.Signer {
		t.Setenv("GODEBUG", "rsa1024min=0")
		k, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}()
	enc := "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
	expired := mk(t, "a.example.com", mid, nil, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	future := mk(t, "a.example.com", mid, nil, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) })
	nosan := mk(t, "a.example.com", mid, nil, func(c *x509.Certificate) { c.DNSNames = nil })
	client := mk(t, "a.example.com", mid, nil, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	small := mk(t, "a.example.com", mid, weak, same)
	for name, x := range map[string][2]string{
		"不成對": {leaf.pem, other.kpem}, "沒有私鑰": {leaf.pem, ""}, "沒有憑證": {"", leaf.kpem}, "加密私鑰": {leaf.pem, enc}, "兩把私鑰": {leaf.pem, leaf.kpem + other.kpem},
		"過期": {expired.pem, expired.kpem}, "尚未生效": {future.pem, future.kpem}, "沒有網域": {nosan.pem, nosan.kpem}, "用途不符": {client.pem, client.kpem},
		"金鑰太短": {small.pem, small.kpem}, "過大": {leaf.pem + strings.Repeat("x", maxPEM), leaf.kpem},
	} {
		_, _, err := Parse(x[0], x[1])
		if err == nil {
			t.Errorf("%s 應拒絕", name)
		} else {
			t.Log(name, err)
		}
	}
}

// TestStore 確認保存、更換、權限、私鑰不外洩與到期提醒。
func TestStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	ev := core.NewEvents(50)
	s, err := Open(dir, ev)
	if err != nil {
		t.Fatal(err)
	}
	a, b := mk(t, "a.example.com", nil, nil, same), mk(t, "b.example.com", nil, nil, same)
	i, err := s.Put("", "甲", a.pem, a.kpem, nil)
	if err != nil || i.Trusted {
		t.Fatal(err, i)
	}
	if fi, err := os.Stat(s.path(i.ID)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("憑證檔權限不正確", err)
	}
	if j, _ := json.Marshal(s.List()); strings.Contains(string(j), "PRIVATE") || strings.Contains(string(j), "key") {
		t.Fatal("清單不可包含私鑰", string(j))
	}
	if _, err := s.Put("", "甲", b.pem, b.kpem, nil); err == nil {
		t.Error("名稱重複應拒絕")
	}
	if _, err := s.Put(i.ID, "甲", b.pem, b.kpem, []string{"a.example.com"}); err == nil || !s.Get(i.ID).Leaf.Equal(a.cert) {
		t.Error("更換後不涵蓋使用中的網域應拒絕，並保留原本的憑證")
	}
	if _, err := s.Put("../../etc/x", "乙", b.pem, b.kpem, nil); err == nil {
		t.Error("不存在的編號應拒絕")
	}
	a2 := mk(t, "a.example.com", nil, nil, same)
	if _, err := s.Put(i.ID, "甲", a2.pem, a2.kpem, []string{"a.example.com"}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "aaaaaaaaaaaa.json"), []byte("{"), 0o600)
	if s, err = Open(dir, ev); err != nil || len(s.List()) != 1 || !s.Get(i.ID).Leaf.Equal(a2.cert) {
		t.Fatal("重新啟動後應載入，損壞的檔案不影響其他憑證", err)
	}
	s.events = core.NewEvents(50)
	used, end := map[string]bool{i.ID: true}, a2.cert.NotAfter
	s.Remind(nil, end)
	count := func() int { return len(s.events.Recent()) }
	if count() != 0 {
		t.Error("沒有使用的憑證不必提醒")
	}
	n := 0
	for _, days := range []int{40, 29, 28, 13, 6, 5, 0, -1, -2} {
		s.Remind(used, end.Add(-time.Duration(days)*24*time.Hour-time.Minute))
		s.Remind(used, end.Add(-time.Duration(days)*24*time.Hour-time.Minute))
		if days == 29 || days == 13 || days == 6 || days == 0 || days == -1 {
			n++
		}
		if count() != n {
			t.Errorf("剩 %d 天時應有 %d 則提醒，實際 %d", days, n, count())
		}
	}
	if err := s.Delete(i.ID); err != nil || s.Get(i.ID) != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.path(i.ID)); !os.IsNotExist(err) {
		t.Fatal("刪除後檔案不應存在")
	}
}
