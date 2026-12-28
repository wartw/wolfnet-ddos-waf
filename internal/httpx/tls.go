package httpx

import (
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
	"time"

	"scrubd/internal/policy"
)

// LoadCert 載入設定的憑證；沒有設定時在 dataDir 自動產生名為 name 的自簽憑證。
// 回傳憑證的 SHA-256 指紋，供使用者核對瀏覽器看到的是同一張。
func LoadCert(certFile, keyFile, dataDir, name, listen string) (tls.Certificate, string, error) {
	if certFile == "" {
		certFile, keyFile = filepath.Join(dataDir, name+".crt"), filepath.Join(dataDir, name+".key")
		if needNewCert(certFile) {
			if err := selfSign(certFile, keyFile, listen); err != nil {
				return tls.Certificate{}, "", err
			}
		}
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return c, "", err
	}
	return c, fmt.Sprintf("%X", sha256.Sum256(c.Certificate[0])), nil
}

// needNewCert 判斷自簽憑證是否不存在、損壞或即將到期。
func needNewCert(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return true
	}
	c, err := x509.ParseCertificate(p.Bytes)
	return err != nil || time.Until(c.NotAfter) < 30*24*time.Hour
}

// selfSign 產生有效一年的自簽憑證。
func selfSign(certFile, keyFile, listen string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	t := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "scrubd"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if host, _, err := net.SplitHostPort(listen); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
			t.IPAddresses = append(t.IPAddresses, ip)
		}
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
