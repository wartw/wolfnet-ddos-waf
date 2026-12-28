package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"scrubd/internal/config"
	"scrubd/internal/policy"
)

// readEAB 讀取綁定帳號用的金鑰；檔案權限過寬時拒絕。
func readEAB(ca config.CA) (*acme.ExternalAccountBinding, error) {
	if ca.EABKeyFile == "" {
		return nil, nil
	}
	if err := config.CheckSecretFile(ca.EABKeyFile); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(ca.EABKeyFile)
	if err != nil {
		return nil, err
	}
	eab, err := decodeEAB(ca.EABKeyID, string(b))
	if err != nil {
		return nil, fmt.Errorf("%s 的內容不是正確的 EAB 金鑰", ca.EABKeyFile)
	}
	return eab, nil
}

// decodeEAB 解析 base64url 格式的 EAB 金鑰。錯誤訊息不包含金鑰內容。
func decodeEAB(kid, s string) (*acme.ExternalAccountBinding, error) {
	// 有些機構提供一般 base64，統一轉成 base64url。
	s = strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(strings.TrimSpace(s), "="))
	key, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(key) == 0 {
		return nil, errors.New("EAB 金鑰格式不正確")
	}
	return &acme.ExternalAccountBinding{KID: kid, Key: key}, nil
}

// accountKey 讀取或建立某個憑證機構的帳號金鑰。每個機構與帳號使用不同的金鑰。
func (m *Manager) accountKey(name string) (crypto.Signer, error) {
	path := filepath.Join(m.dir, "accounts", name+".key")
	b, err := os.ReadFile(path)
	if err == nil {
		p, _ := pem.Decode(b)
		if p == nil {
			return nil, fmt.Errorf("%s 內容損壞", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
		if err != nil {
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("%s 不是可簽章的金鑰", path)
		}
		return s, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, policy.WriteFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// obtain 依序向各憑證機構申請，回傳憑證與核發的機構。
// 網域本身驗證失敗時，換一家也會失敗，因此不再嘗試下一家。
func (m *Manager) obtain(ctx context.Context, host string, from []issuer, method int) (*tls.Certificate, string, error) {
	if len(from) == 0 {
		return nil, "", errors.New("這個網址選擇的 ACME 設定已不存在，請重新選擇")
	}
	var errs []error
	for i, ca := range from {
		c, err := m.issue(ctx, ca, host, method)
		if err == nil {
			if i > 0 {
				m.events.Add("warn", "acme", "%s 的主要憑證機構無法使用，已改用備用機構：%v", host, shorten(errors.Join(errs...).Error()))
			}
			return c, ca.url, nil
		}
		name := ca.url
		if u, perr := url.Parse(ca.url); perr == nil {
			name = u.Host
		}
		errs = append(errs, fmt.Errorf("%s：%w", name, err))
		if ctx.Err() != nil || domainFault(err) {
			break
		}
	}
	return nil, "", errors.Join(errs...)
}

// domainFault 判斷失敗是否出在網域驗證。CAA 只禁止特定機構核發，換一家仍可能成功。
func domainFault(err error) bool {
	var ae *acme.AuthorizationError
	return errors.As(err, &ae) && !strings.Contains(err.Error(), "acme:error:caa")
}

// retryBackoff 限制單一請求的重試；額度用完時立即放棄，改由外層安排時間。
func retryBackoff(n int, _ *http.Request, resp *http.Response) time.Duration {
	if n > 3 || (resp != nil && resp.StatusCode == http.StatusTooManyRequests) {
		return -1
	}
	return time.Duration(n) * 2 * time.Second
}

// issue 向單一憑證機構申請一張憑證，寫入磁碟後回傳。
func (m *Manager) issue(ctx context.Context, ca issuer, host string, method int) (*tls.Certificate, error) {
	key, err := m.accountKey(ca.account)
	if err != nil {
		return nil, err
	}
	cl := &acme.Client{Key: key, DirectoryURL: ca.url, HTTPClient: m.client, UserAgent: "scrubd", RetryBackoff: retryBackoff}
	if err := m.register(ctx, cl, ca); err != nil {
		return nil, fmt.Errorf("註冊帳號：%w", err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return nil, fmt.Errorf("建立申請：%w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := m.authorize(ctx, cl, u, host, method); err != nil {
			return nil, fmt.Errorf("驗證網域：%w", err)
		}
	}
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("等待核可：%w", err)
	}
	// 每次都使用新的私鑰，舊私鑰即使外洩也不影響新憑證。
	priv, err := newKey(ca.keyType)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{host}}, priv)
	if err != nil {
		return nil, err
	}
	chain, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("取得憑證：%w", err)
	}
	return m.store(host, priv, chain)
}

// newKey 依設定產生憑證的私鑰。
func newKey(kind string) (crypto.Signer, error) {
	if kind == keyRSA {
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// store 檢查收到的憑證，再把私鑰與憑證寫成同一個檔案，不會出現兩者不成對的情況。
func (m *Manager) store(host string, priv crypto.Signer, chain [][]byte) (*tls.Certificate, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, c := range chain {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	c, err := tls.X509KeyPair(b, b)
	if err != nil {
		return nil, fmt.Errorf("收到的憑證不正確：%w", err)
	}
	if err := c.Leaf.VerifyHostname(host); err != nil {
		return nil, fmt.Errorf("收到的憑證不正確：%w", err)
	}
	if time.Now().After(c.Leaf.NotAfter) {
		return nil, errors.New("收到的憑證已過期，請確認系統時間")
	}
	return &c, policy.WriteFileAtomic(m.certPath(host), b)
}

// register 確認帳號存在，沒有時建立。
func (m *Manager) register(ctx context.Context, cl *acme.Client, ca issuer) error {
	_, err := cl.GetReg(ctx, "")
	if !errors.Is(err, acme.ErrNoAccount) {
		return err
	}
	acct := &acme.Account{}
	if ca.email != "" {
		acct.Contact = []string{"mailto:" + ca.email}
	}
	if acct.ExternalAccountBinding, err = ca.eab(); err != nil {
		return err
	}
	// 是否同意條款由設定檔或 ACME 設定的 agree_tos 決定。
	_, err = cl.Register(ctx, acct, func(string) bool { return ca.agree })
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil
	}
	return err
}

// authorize 完成一項網域驗證；method 決定優先使用哪一種驗證方式。
func (m *Manager) authorize(ctx context.Context, cl *acme.Client, authzURL, host string, method int) error {
	az, err := cl.GetAuthorization(ctx, authzURL)
	if err != nil {
		return err
	}
	if az.Status == acme.StatusValid {
		return nil
	}
	types := []string{"http-01"}
	if m.alpn {
		types = append(types, "tls-alpn-01")
		if method%2 == 1 {
			slices.Reverse(types)
		}
	}
	var ch *acme.Challenge
	for _, t := range types {
		if i := slices.IndexFunc(az.Challenges, func(c *acme.Challenge) bool { return c.Type == t }); i >= 0 {
			ch = az.Challenges[i]
			break
		}
	}
	if ch == nil {
		return errors.New("憑證機構沒有提供可用的驗證方式")
	}
	switch ch.Type {
	case "http-01":
		body, err := cl.HTTP01ChallengeResponse(ch.Token)
		if err != nil {
			return err
		}
		path := cl.HTTP01ChallengePath(ch.Token)
		m.tokens.Store(path, body)
		defer m.tokens.Delete(path)
	case "tls-alpn-01":
		c, err := cl.TLSALPN01ChallengeCert(ch.Token, host)
		if err != nil {
			return err
		}
		m.alpns.Store(host, &c)
		defer m.alpns.Delete(host)
	}
	if _, err := cl.Accept(ctx, ch); err != nil {
		return err
	}
	_, err = cl.WaitAuthorization(ctx, az.URI)
	return err
}

// ariDirectory 是 ACME directory 中的續期建議網址；標準函式庫尚未提供。
type ariDirectory struct {
	RenewalInfo string `json:"renewalInfo"`
}

// ariWindow 是憑證機構建議的更換時段。
type ariWindow struct {
	Window struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	} `json:"suggestedWindow"`
}

const ariEvery = 6 * time.Hour // 詢問續期建議的間隔

// refreshARI 詢問憑證機構建議的更換時間。大規模撤銷時，機構會用這個方式要求提前更換。
// 失敗時沿用原本的時間，不影響一般續期。
func (m *Manager) refreshARI(ctx context.Context, host string, leaf *x509.Certificate, rec *record) {
	same := rec.Serial == serial(leaf)
	if same && time.Since(rec.AskedAt) < ariEvery || rec.CA == "" || len(leaf.AuthorityKeyId) == 0 {
		return
	}
	if !same {
		rec.Serial, rec.RenewAt = serial(leaf), time.Time{}
	}
	rec.AskedAt = time.Now()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var dir ariDirectory
	if err := m.getJSON(ctx, rec.CA, &dir); err != nil || dir.RenewalInfo == "" {
		return
	}
	if u, err := url.Parse(dir.RenewalInfo); err != nil || u.Scheme != "https" {
		return
	}
	var w ariWindow
	if err := m.getJSON(ctx, strings.TrimSuffix(dir.RenewalInfo, "/")+"/"+ariID(leaf), &w); err != nil {
		return
	}
	start, end := w.Window.Start, w.Window.End
	if start.IsZero() || !end.After(start) {
		return
	}
	// 時段沒有變動時沿用已選好的時間，否則每次詢問都會重新抽籤。
	if !rec.RenewAt.IsZero() && !rec.RenewAt.Before(start) && !rec.RenewAt.After(end) {
		return
	}
	rec.RenewAt = start.Add(time.Duration(mrand.Int64N(int64(end.Sub(start)))))
	if rec.RenewAt.Before(time.Now()) {
		m.events.Add("warn", "acme", "憑證機構要求提前更換 %s 的憑證", host)
	}
}

// ariID 是 RFC 9773 定義的憑證識別碼。
func ariID(c *x509.Certificate) string {
	sn := c.SerialNumber.Bytes()
	if len(sn) == 0 || sn[0]&0x80 != 0 {
		sn = append([]byte{0}, sn...) // 與 DER 編碼一致，最高位元為 1 時補零
	}
	e := base64.RawURLEncoding
	return e.EncodeToString(c.AuthorityKeyId) + "." + e.EncodeToString(sn)
}

// getJSON 下載並解析小型 JSON。
func (m *Manager) getJSON(ctx context.Context, u string, v any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	r.Header.Set("User-Agent", "scrubd")
	resp, err := m.client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("伺服器回應 %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(v)
}
