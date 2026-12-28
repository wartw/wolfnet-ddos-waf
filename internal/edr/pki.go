package edr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"scrubd/internal/edrproto"
	"scrubd/internal/policy"
)

const (
	agentCertLife  = 365 * 24 * time.Hour
	agentRenewLeft = 120 * 24 * time.Hour // 剩餘時間少於此值就要求換發
	serverCertLife = 90 * 24 * time.Hour
)

// authority 是只用於主機代理的憑證機構，與網站憑證、SSL 解密的根憑證完全分開。
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey

	mu     sync.Mutex
	server *tls.Certificate // 伺服器憑證只存在記憶體，到期前自動換新
}

// openAuthority 載入憑證機構；第一次使用時建立。
func openAuthority(dir string) (*authority, error) {
	certPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	cb, cerr := os.ReadFile(certPath)
	kb, kerr := os.ReadFile(keyPath)
	if errors.Is(cerr, fs.ErrNotExist) && errors.Is(kerr, fs.ErrNotExist) {
		return createAuthority(certPath, keyPath)
	}
	if err := errors.Join(cerr, kerr); err != nil {
		// 不可自動重建：根憑證一換，所有代理都會失去連線。
		return nil, fmt.Errorf("代理根憑證不完整，請從備份還原：%w", err)
	}
	cert, err := x509.ParseCertificate(cb)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("代理根憑證與私鑰不符，請從備份還原")
	}
	return &authority{cert: cert, key: key}, nil
}

// serial 產生隨機的憑證序號。
func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // 系統亂數失效時不可繼續
	}
	return n
}

// createAuthority 建立有效 20 年的根憑證。先寫私鑰再寫憑證，中途失敗會在下次啟動時被發現。
func createAuthority(certPath, keyPath string) (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "scrubd 主機代理根憑證"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(20, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(policy.WriteFileAtomic(keyPath, kb), policy.WriteFileAtomic(certPath, der)); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &authority{cert: cert, key: key}, err
}

// fingerprint 是根憑證的 SHA-256 指紋，放進註冊碼讓代理確認身分。
func (a *authority) fingerprint() string {
	s := sha256.Sum256(a.cert.Raw)
	return hex.EncodeToString(s[:])
}

// signAgent 核發代理憑證，名稱固定為代理編號，不採用對方在申請中填寫的任何內容。
func (a *authority) signAgent(id string, pub any) ([]byte, error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("代理金鑰類型不正確")
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: id}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(agentCertLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	return x509.CreateCertificate(rand.Reader, t, a.cert, k, a.key)
}

// serverCert 回傳伺服器憑證，連同根憑證一起送出，供註冊時核對指紋。
func (a *authority) serverCert(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.server != nil && time.Until(a.server.Leaf.NotAfter) > serverCertLife/3 {
		return a.server, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: edrproto.ServerName}, DNSNames: []string{edrproto.ServerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(serverCertLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, t, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	a.server = &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key, Leaf: leaf}
	return a.server, nil
}

// tlsConfig 要求 TLS 1.3。註冊時還沒有代理憑證，因此憑證為選填，但各 API 會自行檢查；
// 有提供憑證時一定要由本機構核發，否則連線直接中斷。
func (a *authority) tlsConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: a.serverCert, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, NextProtos: []string{"http/1.1"}}
}

// keyHash 是代理公鑰的雜湊，登記後用來辨識代理。
func keyHash(pub any) string {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
