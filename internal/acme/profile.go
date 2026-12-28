package acme

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/acme"

	"scrubd/internal/config"
	"scrubd/internal/policy"
)

const (
	maxProfiles = 50
	keyRSA      = "rsa2048" // 供不支援 ECDSA 的舊裝置連線
	keyECDSA    = "ecdsa"
)

// Profile 是管理者在介面建立的 ACME 設定；每個網址可以各自選擇一份。
type Profile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"` // ACME directory 網址
	Email   string `json:"email"`
	EABKid  string `json:"eab_kid"`
	EABKey  string `json:"eab_key,omitempty"` // 只寫入磁碟，不會回傳給介面
	KeyType string `json:"key_type"`
	Backup  bool   `json:"backup"`    // 失敗時改用設定檔的預設憑證機構
	Agree   bool   `json:"agree_tos"` // 管理者同意這個憑證機構的服務條款
}

// issuer 是實際用來申請憑證的一個憑證機構與帳號。
type issuer struct {
	url, email, keyType string
	account             string // 帳號金鑰的檔名
	agree               bool
	eab                 func() (*acme.ExternalAccountBinding, error)
}

// validate 檢查並整理一份設定。
func (p *Profile) validate() error {
	p.Name, p.URL, p.Email = strings.TrimSpace(p.Name), strings.TrimSpace(p.URL), strings.TrimSpace(p.Email)
	p.EABKid, p.EABKey = strings.TrimSpace(p.EABKid), strings.TrimSpace(p.EABKey)
	p.KeyType = cmp.Or(p.KeyType, keyECDSA)
	if n := len([]rune(p.Name)); n < 1 || n > 60 || strings.ContainsFunc(p.Name, func(r rune) bool { return r < ' ' }) {
		return errors.New("名稱必須為 1 到 60 個字")
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(p.URL) > 500 {
		return errors.New("ACME 網址必須是 https 網址")
	}
	if p.Email != "" {
		if a, err := mail.ParseAddress(p.Email); err != nil || a.Address != p.Email || len(p.Email) > 200 {
			return errors.New("聯絡信箱格式不正確")
		}
	}
	if p.KeyType != keyECDSA && p.KeyType != keyRSA {
		return errors.New("金鑰類型不正確")
	}
	if (p.EABKid == "") != (p.EABKey == "") {
		return errors.New("EAB 的 Key ID 與 HMAC Key 必須同時填寫")
	}
	if len(p.EABKid) > 500 || len(p.EABKey) > 2000 {
		return errors.New("EAB 資料過長")
	}
	if p.EABKey != "" {
		if _, err := decodeEAB(p.EABKid, p.EABKey); err != nil {
			return errors.New("EAB 的 HMAC Key 格式不正確")
		}
	}
	if !p.Agree {
		return errors.New("必須同意憑證機構的服務條款才能申請憑證")
	}
	return nil
}

// issuer 轉成申請時使用的資料。信箱或 EAB 不同時使用不同帳號，因為帳號建立後就固定綁定。
func (p Profile) issuer() issuer {
	sum := sha256.Sum256([]byte(strings.Join([]string{p.URL, p.ID, p.Email, p.EABKid}, "\n")))
	return issuer{url: p.URL, email: p.Email, keyType: p.KeyType, account: hex.EncodeToString(sum[:8]), agree: p.Agree,
		eab: func() (*acme.ExternalAccountBinding, error) {
			if p.EABKid == "" {
				return nil, nil
			}
			return decodeEAB(p.EABKid, p.EABKey)
		}}
}

// defaultIssuers 把設定檔的憑證機構轉成申請時使用的資料。
func defaultIssuers(cfg config.ACME) []issuer {
	var out []issuer
	for _, ca := range cfg.CAs {
		sum := sha256.Sum256([]byte(ca.URL)) // 與 0.6.0 相同，升級後沿用原本的帳號
		out = append(out, issuer{url: ca.URL, email: cfg.Email, keyType: keyECDSA, account: hex.EncodeToString(sum[:8]), agree: cfg.AgreeTOS,
			eab: func() (*acme.ExternalAccountBinding, error) { return readEAB(ca) }})
	}
	return out
}

// profilesPath 是 ACME 設定的檔案位置；內含 EAB 金鑰，只有服務帳號可以讀取。
func (m *Manager) profilesPath() string { return filepath.Join(m.dir, "profiles.json") }

// loadProfiles 讀取介面建立的 ACME 設定。
func (m *Manager) loadProfiles() error {
	b, err := os.ReadFile(m.profilesPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &m.profiles); err != nil {
		return fmt.Errorf("%s 內容損壞：%w", m.profilesPath(), err)
	}
	return nil
}

// Profiles 列出 ACME 設定，不包含 EAB 金鑰。
func (m *Manager) Profiles() []Profile {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.profiles)
	for i := range out {
		out[i].EABKey = ""
	}
	if out == nil {
		out = []Profile{}
	}
	return out
}

// HasProfile 判斷 ACME 設定是否存在；空白代表設定檔的預設值。
func (m *Manager) HasProfile(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return id == "" || m.profileLocked(id) != nil
}

// profileLocked 依編號找出設定。呼叫者必須持有鎖。
func (m *Manager) profileLocked(id string) *Profile {
	i := slices.IndexFunc(m.profiles, func(p Profile) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	return &m.profiles[i]
}

// SaveProfile 新增或修改一份設定；ID 空白代表新增。修改時 EAB 金鑰留空代表沿用原本的。
func (m *Manager) SaveProfile(p Profile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := slices.Clone(m.profiles)
	i := slices.IndexFunc(next, func(x Profile) bool { return x.ID == p.ID })
	if p.ID == "" {
		if len(next) >= maxProfiles {
			return fmt.Errorf("ACME 設定最多 %d 份", maxProfiles)
		}
		p.ID, i = strings.ToLower(rand.Text()[:12]), len(next)
		next = append(next, Profile{})
	} else if i < 0 {
		return errors.New("這份 ACME 設定已被刪除")
	} else if old := next[i]; p.EABKey == "" && p.EABKid != "" && strings.TrimSpace(p.EABKid) == old.EABKid {
		p.EABKey = old.EABKey
	}
	if err := p.validate(); err != nil {
		return err
	}
	if slices.ContainsFunc(next, func(x Profile) bool { return x.ID != p.ID && x.Name == p.Name }) {
		return fmt.Errorf("名稱「%s」已經使用", p.Name)
	}
	old := next[i]
	next[i] = p
	if err := m.writeProfiles(next); err != nil {
		return err
	}
	if old != p {
		// 設定修正後不必等原本的重試時間，例如剛填錯 EAB。
		for h, id := range m.hostsLocked() {
			if st := m.state[h]; id == p.ID && st != nil && st.Error != "" {
				m.resetLocked(h, id)
			}
		}
		m.poke()
	}
	return nil
}

// DeleteProfile 刪除一份設定。呼叫者必須先確認沒有網站使用。
func (m *Manager) DeleteProfile(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.profileLocked(id) == nil {
		return errors.New("沒有這份 ACME 設定")
	}
	return m.writeProfiles(slices.DeleteFunc(slices.Clone(m.profiles), func(p Profile) bool { return p.ID == id }))
}

// writeProfiles 寫入磁碟，成功後才換上新內容。呼叫者必須持有鎖。
func (m *Manager) writeProfiles(next []Profile) error {
	b, err := json.MarshalIndent(next, "", " ")
	if err == nil {
		err = policy.WriteFileAtomic(m.profilesPath(), b)
	}
	if err != nil {
		return err
	}
	m.profiles = next
	return nil
}

// issuersLocked 列出某份設定要依序嘗試的憑證機構。呼叫者必須持有鎖。
// 設定不存在時回傳空清單，不會擅自改用其他機構。
func (m *Manager) issuersLocked(id string) []issuer {
	if id == "" {
		return m.defaults
	}
	p := m.profileLocked(id)
	if p == nil {
		return nil
	}
	out := []issuer{p.issuer()}
	if p.Backup {
		for _, d := range m.defaults {
			if d.url != p.URL {
				out = append(out, d)
			}
		}
	}
	return out
}

// resetLocked 清除某網域的失敗紀錄，並記住使用的設定；距離上次申請仍至少間隔一分鐘。
func (m *Manager) resetLocked(host, profile string) {
	st := m.state[host]
	if st == nil {
		st = &record{}
	}
	next := *st
	next.Profile, next.Fails, next.Error, next.Alerted = profile, 0, "", false
	next.Next = st.Last.Add(manualGap)
	if st.Last.IsZero() {
		next.Next = st.Last
	}
	m.state[host] = &next
}
