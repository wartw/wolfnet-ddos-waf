// Package tlsinspect 是 SSL 解密檢查：以本機根憑證代為簽發網站憑證，
// 在加密連線的中間檢查內容，再以重新驗證過的加密連線送到真正的網站。
package tlsinspect

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"scrubd/internal/config"
	"scrubd/internal/policy"
)

const (
	caYears     = 5
	leafLife    = 7 * 24 * time.Hour
	leafRenew   = 24 * time.Hour // 剩餘時間少於此值就重新簽發
	maxLeafs    = 5000
	caCertName  = "inspect-ca.crt"
	caKeyName   = "inspect-ca.key"
	clockLeeway = 24 * time.Hour // 容許用戶端時鐘較慢
)

// leaf 是快取的網站憑證。
type leaf struct {
	name    string
	cert    *tls.Certificate
	expires time.Time
}

// authority 是本機根憑證，負責簽發網站憑證。
type authority struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	leafKey *ecdsa.PrivateKey // 所有網站憑證共用，只存在記憶體

	mu    sync.Mutex
	cache map[string]*list.Element
	order *list.List // 最近使用的在前
}

// serial 產生隨機序號。
func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// openAuthority 載入根憑證；第一次使用時自動產生，因此每台主機的根憑證都不同。
// 只有其中一個檔案存在時視為損壞並停止，避免默默換掉已經發給裝置的根憑證。
func openAuthority(dir string) (*authority, error) {
	certFile, keyFile := filepath.Join(dir, caCertName), filepath.Join(dir, caKeyName)
	_, err1 := os.Stat(certFile)
	_, err2 := os.Stat(keyFile)
	if errors.Is(err1, os.ErrNotExist) && errors.Is(err2, os.ErrNotExist) {
		if err := createAuthority(certFile, keyFile); err != nil {
			return nil, err
		}
	}
	if err := config.CheckSecretFile(keyFile); err != nil {
		return nil, fmt.Errorf("根憑證私鑰：%w", err)
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("根憑證無法讀取：%w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !cert.IsCA {
		return nil, errors.New("根憑證必須是 ECDSA 的 CA 憑證")
	}
	if time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("根憑證已於 %s 到期，請移除 %s 與 %s 後重新產生，並重新安裝到裝置", cert.NotAfter.Format(time.DateOnly), certFile, keyFile)
	}
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key, leafKey: lk, cache: map[string]*list.Element{}, order: list.New()}, nil
}

// createAuthority 產生根憑證。限制只能直接簽發網站憑證，不能再產生下層 CA。
func createAuthority(certFile, keyFile string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sn, err := serial()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: fmt.Sprintf("scrubd SSL Inspection %s %s", host, now.Format(time.DateOnly))},
		NotBefore: now.Add(-clockLeeway), NotAfter: now.AddDate(caYears, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err1 := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	kb, err2 := x509.MarshalPKCS8PrivateKey(key)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	return errors.Join(
		policy.WriteFileAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})),
		policy.WriteFileAtomic(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

// PEM 回傳可以安裝到裝置的根憑證，不含私鑰。
func (a *authority) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
}

// fingerprint 回傳根憑證的 SHA-256 指紋。
func (a *authority) fingerprint() string { return fmt.Sprintf("%X", sha256.Sum256(a.cert.Raw)) }

// leafFor 取得指定網站的憑證，沒有快取時立即簽發。憑證只含這一個名稱，
// 瀏覽器就不會把其他網站的請求併到同一條連線。
func (a *authority) leafFor(name string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.cache[name]; ok {
		l := e.Value.(*leaf)
		if time.Until(l.expires) > leafRenew {
			a.order.MoveToFront(e)
			return l.cert, nil
		}
		a.order.Remove(e)
		delete(a.cache, name)
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	expires := now.Add(leafLife)
	if expires.After(a.cert.NotAfter) {
		expires = a.cert.NotAfter
	}
	t := &x509.Certificate{
		SerialNumber: sn, NotBefore: now.Add(-clockLeeway), NotAfter: expires,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(name); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{name}
	}
	if len(name) <= 64 { // 憑證規格限制 CN 長度；較長的名稱只寫在 SAN
		t.Subject = pkix.Name{CommonName: name}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, a.cert, &a.leafKey.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: a.leafKey}
	a.cache[name] = a.order.PushFront(&leaf{name, c, expires})
	if a.order.Len() > maxLeafs {
		old := a.order.Back()
		delete(a.cache, old.Value.(*leaf).name)
		a.order.Remove(old)
	}
	return c, nil
}
