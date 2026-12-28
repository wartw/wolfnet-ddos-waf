// Package certstore 保存管理者手動上傳的 HTTPS 憑證。
//
// 每張憑證與它的私鑰、名稱寫在同一個檔案，不會出現不成對的情況。私鑰只會寫入磁碟，
// 沒有任何函式會把它回傳給介面。
package certstore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/policy"
)

const (
	maxCerts = 500
	maxPEM   = 256 << 10
	maxChain = 10
)

// idRE 是憑證編號的格式；編號會用在檔名，因此必須嚴格檢查。
var idRE = regexp.MustCompile(`^[a-z0-9]{12}$`)

// file 是寫入磁碟的內容。
type file struct {
	Name     string    `json:"name"`
	Uploaded time.Time `json:"uploaded"`
	Chain    string    `json:"chain"`
	Key      string    `json:"key"`
}

// entry 是載入後的憑證。
type entry struct {
	file
	cert    *tls.Certificate
	trusted bool
	warned  int // 已提醒過的剩餘天數門檻，避免重複提醒
}

// Info 是提供給介面的憑證資訊，不包含私鑰。
type Info struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Hosts       []string  `json:"hosts"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Uploaded    time.Time `json:"uploaded"`
	Fingerprint string    `json:"fingerprint"` // SHA-256
	Trusted     bool      `json:"trusted"`     // 系統的根憑證能否驗證；內部憑證機構核發的會是 false
}

// Store 是手動上傳憑證的保存區。
type Store struct {
	dir    string
	events *core.Events
	mu     sync.RWMutex
	certs  map[string]*entry
}

// Open 建立保存區並載入已有的憑證。單一檔案損壞只提出警示，不影響其他網站。
func Open(dir string, ev *core.Events) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, events: ev, certs: map[string]*entry{}}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		id, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok || !idRE.MatchString(id) {
			continue
		}
		e, err := load(filepath.Join(dir, f.Name()))
		if err != nil {
			ev.Add("alert", "cert", "上傳的憑證 %s 無法讀取，請重新上傳：%v", id, err)
			continue
		}
		s.certs[id] = e
	}
	return s, nil
}

// load 讀取一個憑證檔。過期的憑證仍會載入，由到期提醒處理。
func load(path string) (*entry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair([]byte(f.Chain), []byte(f.Key))
	if err != nil {
		return nil, err
	}
	return &entry{file: f, cert: &c, trusted: trusted(&c)}, nil
}

// Parse 檢查上傳的內容，回傳整理過的憑證鏈與私鑰。私鑰可以放在 keyPEM，也可以和憑證放在同一份內容。
func Parse(certPEM, keyPEM string) (chain, key string, err error) {
	if len(certPEM)+len(keyPEM) > maxPEM {
		return "", "", errors.New("憑證內容過大")
	}
	var certs []*x509.Certificate
	var keyBlock *pem.Block
	for rest := []byte(certPEM + "\n" + keyPEM); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		switch {
		case b.Type == "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return "", "", errors.New("憑證內容損壞，無法解析")
			}
			if !slices.ContainsFunc(certs, c.Equal) {
				certs = append(certs, c)
			}
		case b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["DEK-Info"] != "":
			return "", "", errors.New("私鑰有密碼保護，請先用 openssl pkey 解除密碼再上傳")
		case strings.HasSuffix(b.Type, "PRIVATE KEY"):
			if keyBlock != nil && !bytes.Equal(keyBlock.Bytes, b.Bytes) {
				return "", "", errors.New("內容包含一把以上的私鑰")
			}
			keyBlock = b
		}
	}
	if len(certs) == 0 {
		return "", "", errors.New("沒有找到憑證，請上傳 PEM 格式（開頭為 -----BEGIN CERTIFICATE-----）")
	}
	if keyBlock == nil {
		return "", "", errors.New("沒有找到私鑰，請上傳 PEM 格式（開頭為 -----BEGIN PRIVATE KEY-----）")
	}
	key = string(pem.EncodeToMemory(&pem.Block{Type: keyBlock.Type, Bytes: keyBlock.Bytes}))
	// 憑證的排列順序不一定正確，因此找出與私鑰成對的那一張當作網站憑證。
	var leaf *x509.Certificate
	for _, c := range certs {
		if _, err := tls.X509KeyPair(encode(c), []byte(key)); err == nil {
			leaf = c
			break
		}
	}
	if leaf == nil {
		return "", "", errors.New("私鑰與憑證不成對，或私鑰格式不支援")
	}
	if err := checkLeaf(leaf); err != nil {
		return "", "", err
	}
	return string(encode(order(leaf, certs)...)), key, nil
}

// checkLeaf 確認憑證可以用於網站。
func checkLeaf(c *x509.Certificate) error {
	now := time.Now()
	switch {
	case now.After(c.NotAfter):
		return fmt.Errorf("憑證已在 %s 過期", c.NotAfter.Local().Format("2006-01-02"))
	case now.Before(c.NotBefore):
		return fmt.Errorf("憑證要到 %s 才生效，請確認系統時間", c.NotBefore.Local().Format("2006-01-02 15:04"))
	case len(c.DNSNames)+len(c.IPAddresses) == 0:
		return errors.New("憑證沒有網域（SAN），瀏覽器不會接受")
	case len(c.ExtKeyUsage) > 0 && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny):
		return errors.New("這張憑證的用途不是網站伺服器")
	}
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return errors.New("憑證使用不安全的 SHA-1 或 MD5 簽章，請重新申請")
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return errors.New("RSA 金鑰少於 2048 位元，不安全")
		}
	case *ecdsa.PublicKey:
	default:
		return errors.New("瀏覽器不支援這種金鑰，請使用 RSA 或 ECDSA")
	}
	return nil
}

// order 由網站憑證開始，依核發關係排出憑證鏈；無關的憑證與根憑證不必送給訪客。
func order(leaf *x509.Certificate, all []*x509.Certificate) []*x509.Certificate {
	out := []*x509.Certificate{leaf}
	for len(out) < maxChain {
		cur := out[len(out)-1]
		i := slices.IndexFunc(all, func(c *x509.Certificate) bool {
			return !slices.Contains(out, c) && !bytes.Equal(c.RawSubject, c.RawIssuer) && bytes.Equal(c.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(c) == nil
		})
		if i < 0 {
			break
		}
		out = append(out, all[i])
	}
	return out
}

// encode 轉成 PEM。
func encode(cs ...*x509.Certificate) []byte {
	var b []byte
	for _, c := range cs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return b
}

// trusted 判斷憑證鏈能否由系統的根憑證驗證。
func trusted(c *tls.Certificate) bool {
	pool := x509.NewCertPool()
	for _, der := range c.Certificate[1:] {
		if x, err := x509.ParseCertificate(der); err == nil {
			pool.AddCert(x)
		}
	}
	_, err := c.Leaf.Verify(x509.VerifyOptions{Intermediates: pool, CurrentTime: c.Leaf.NotBefore.Add(time.Minute)})
	return err == nil
}

// Put 新增憑證；id 不是空白時取代原本的內容，使用它的網址立即換上新憑證。
// hosts 是正在使用這張憑證的網域，新憑證必須全部涵蓋。
func (s *Store) Put(id, name, certPEM, keyPEM string, hosts []string) (Info, error) {
	name = strings.TrimSpace(name)
	if n := len([]rune(name)); n < 1 || n > 60 || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
		return Info{}, errors.New("名稱必須為 1 到 60 個字")
	}
	chain, key, err := Parse(certPEM, keyPEM)
	if err != nil {
		return Info{}, err
	}
	c, err := tls.X509KeyPair([]byte(chain), []byte(key))
	if err != nil {
		return Info{}, errors.New("私鑰與憑證不成對")
	}
	for _, h := range hosts {
		if c.Leaf.VerifyHostname(h) != nil {
			return Info{}, fmt.Errorf("%s 正在使用這張憑證，但新憑證不包含這個網域", h)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" {
		if len(s.certs) >= maxCerts {
			return Info{}, fmt.Errorf("憑證最多 %d 張", maxCerts)
		}
		id = strings.ToLower(rand.Text()[:12])
	} else if s.certs[id] == nil {
		return Info{}, errors.New("這張憑證已被刪除")
	}
	for other, e := range s.certs {
		if other != id && e.Name == name {
			return Info{}, fmt.Errorf("名稱「%s」已經使用", name)
		}
	}
	e := &entry{file: file{Name: name, Uploaded: time.Now(), Chain: chain, Key: key}, cert: &c, trusted: trusted(&c)}
	b, err := json.Marshal(e.file)
	if err == nil {
		err = policy.WriteFileAtomic(s.path(id), b)
	}
	if err != nil {
		return Info{}, err
	}
	s.certs[id] = e
	return e.info(id), nil
}

// path 是憑證檔的位置。
func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".json") }

// Delete 刪除憑證與私鑰。呼叫者必須先確認沒有網址使用。
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.certs[id] == nil {
		return errors.New("沒有這張憑證")
	}
	if err := os.Remove(s.path(id)); err != nil {
		return err
	}
	delete(s.certs, id)
	return nil
}

// Get 取得憑證；不存在時回傳 nil。
func (s *Store) Get(id string) *tls.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if e := s.certs[id]; e != nil {
		return e.cert
	}
	return nil
}

// info 整理成介面使用的資訊。
func (e *entry) info(id string) Info {
	c := e.cert.Leaf
	sum := sha256.Sum256(c.Raw)
	i := Info{ID: id, Name: e.Name, Hosts: slices.Clone(c.DNSNames), Issuer: strings.Join(c.Issuer.Organization, " "), NotBefore: c.NotBefore,
		NotAfter: c.NotAfter, Uploaded: e.Uploaded, Fingerprint: hex.EncodeToString(sum[:]), Trusted: e.trusted}
	for _, ip := range c.IPAddresses {
		i.Hosts = append(i.Hosts, ip.String())
	}
	if i.Issuer == "" {
		i.Issuer = c.Issuer.CommonName
	}
	return i
}

// List 依名稱列出所有憑證。
func (s *Store) List() []Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Info{}
	for id, e := range s.certs {
		out = append(out, e.info(id))
	}
	slices.SortFunc(out, func(a, b Info) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Remind 對使用中且即將到期的憑證提出提醒；每個門檻只提醒一次。
func (s *Store) Remind(used map[string]bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, e := range s.certs {
		if !used[id] {
			continue
		}
		left := e.cert.Leaf.NotAfter.Sub(now)
		for _, days := range []int{0, 1, 7, 14, 30} {
			if left > time.Duration(days)*24*time.Hour {
				continue
			}
			if e.warned == 0 || days < e.warned-1 {
				e.warned = days + 1
				if days == 0 {
					s.events.Add("alert", "cert", "上傳的憑證「%s」已過期，瀏覽器會拒絕連線，請立即上傳新憑證", e.Name)
				} else {
					level := "warn"
					if days <= 7 {
						level = "alert"
					}
					s.events.Add(level, "cert", "上傳的憑證「%s」將在 %s 到期，手動上傳的憑證不會自動續期", e.Name, e.cert.Leaf.NotAfter.Local().Format("2006-01-02"))
				}
			}
			break
		}
	}
}
