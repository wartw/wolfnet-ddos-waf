package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"scrubd/internal/edrproto"
	"scrubd/internal/policy"
)

// Identity 是代理的身分，註冊後寫入狀態目錄。內含私鑰，只有系統管理者可以讀取。
type Identity struct {
	Server string `json:"server"` // scrubd 的位址，主機:連接埠
	ID     string `json:"id"`
	CA     []byte `json:"ca"`   // scrubd 的代理根憑證（DER）
	Cert   []byte `json:"cert"` // 代理憑證（DER）
	Key    []byte `json:"key"`  // 代理私鑰（PKCS #8 DER）
}

// errRevoked 代表 scrubd 已不承認這個代理。
var errRevoked = errors.New("scrubd 不承認這個代理，可能已在管理介面移除；需要重新註冊")

// identityPath 是身分檔的位置。
func identityPath(dir string) string { return filepath.Join(dir, "identity.json") }

// LoadIdentity 讀取身分檔。
func LoadIdentity(dir string) (*Identity, error) {
	b, err := os.ReadFile(identityPath(dir))
	if err != nil {
		return nil, err
	}
	id := &Identity{}
	return id, json.Unmarshal(b, id)
}

// save 寫入身分檔。
func (id *Identity) save(dir string) error {
	b, err := json.Marshal(id)
	if err != nil {
		return err
	}
	return policy.WriteFileAtomic(identityPath(dir), b)
}

// Enroll 以註冊碼向 scrubd 申請憑證。註冊碼的後半是根憑證的指紋，
// 因此第一次連線就能確認對方真的是 scrubd，不會被中間人冒充。
func Enroll(ctx context.Context, server, token, dir string) (*Identity, error) {
	if _, _, err := net.SplitHostPort(server); err != nil {
		return nil, errors.New("-server 必須是 主機:連接埠，例如 192.0.2.10:9444")
	}
	secret, finger, ok := strings.Cut(strings.TrimSpace(token), ".")
	want, err := hex.DecodeString(finger)
	if !ok || err != nil || len(want) != sha256.Size {
		return nil, errors.New("註冊碼格式不正確，請從管理介面完整複製")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	var ca []byte
	conf := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: edrproto.ServerName, InsecureSkipVerify: true, // 改由下方以指紋驗證
		VerifyConnection: func(s tls.ConnectionState) error {
			for _, c := range s.PeerCertificates[1:] {
				if sha256.Sum256(c.Raw) == [32]byte(want) {
					ca = c.Raw
					return verifyServer(s, c)
				}
			}
			return errors.New("伺服器憑證與註冊碼不符，連到的可能不是你的 scrubd")
		}}
	host, _ := os.Hostname()
	var out edrproto.EnrollReply
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: conf}, CheckRedirect: noRedirect}
	defer hc.CloseIdleConnections()
	if err := post(ctx, hc, "https://"+server+"/v1/enroll", edrproto.EnrollRequest{Secret: secret, Hostname: host, OS: runtime.GOOS, CSR: csr}, &out); err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	id := &Identity{Server: server, ID: out.ID, CA: ca, Cert: out.Cert, Key: der}
	if _, err := id.tlsConfig(); err != nil {
		return nil, fmt.Errorf("收到的憑證無法使用：%w", err)
	}
	return id, id.save(dir)
}

// verifyServer 以根憑證驗證伺服器憑證。
func verifyServer(s tls.ConnectionState, ca *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: edrproto.ServerName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// noRedirect 拒絕轉址，代理只和註冊時的伺服器通訊。
func noRedirect(*http.Request, []*http.Request) error { return errors.New("伺服器不應轉址") }

// tlsConfig 建立雙向驗證的連線設定。
func (id *Identity) tlsConfig() (*tls.Config, error) {
	ca, err := x509.ParseCertificate(id.CA)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(id.Key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(id.Cert)
	if err != nil {
		return nil, err
	}
	if k, ok := key.(*ecdsa.PrivateKey); !ok || !k.PublicKey.Equal(leaf.PublicKey) {
		return nil, errors.New("憑證與私鑰不符")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: edrproto.ServerName, RootCAs: roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{id.Cert}, PrivateKey: key, Leaf: leaf}}}, nil
}

// client 是與 scrubd 通訊的連線。
type client struct {
	base string
	http *http.Client
	peer atomic.Pointer[netip.AddrPort] // 最近一次成功連線的實際位址，隔離時只放行它
	pin  atomic.Pointer[netip.AddrPort] // 隔離期間固定連到這個位址，因為 DNS 已經無法使用
}

// newClient 依身分建立連線。
func newClient(id *Identity) (*client, error) {
	conf, err := id.tlsConfig()
	if err != nil {
		return nil, err
	}
	c := &client{base: "https://" + id.Server}
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{TLSClientConfig: conf, MaxIdleConns: 2, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second, ForceAttemptHTTP2: false,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p := c.pin.Load(); p != nil {
				addr = p.String()
			}
			conn, err := d.DialContext(ctx, network, addr)
			if err == nil {
				if ap, perr := netip.ParseAddrPort(conn.RemoteAddr().String()); perr == nil {
					ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
					c.peer.Store(&ap)
				}
			}
			return conn, err
		}}
	c.http = &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: noRedirect}
	return c, nil
}

// post 送出 JSON 並解析回應。
func post(ctx context.Context, hc *http.Client, url string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, edrproto.MaxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized && !strings.HasSuffix(url, "/enroll") {
		return errRevoked
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &e)
		return httpError{resp.StatusCode, e.Error}
	}
	return json.Unmarshal(body, out)
}

// httpError 是伺服器明確拒絕的回應，與連不上伺服器不同。
type httpError struct {
	code int
	msg  string
}

// Error 實作 error 介面。
func (e httpError) Error() string { return fmt.Sprintf("scrubd 回應 %d：%s", e.code, e.msg) }
