package webfilter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"scrubd/internal/config"
	"scrubd/internal/policy"
)

// 網站的防護模式。
const (
	ModeOff    = "off"    // 只轉送，不檢查內容
	ModeDetect = "detect" // 檢查並記錄，不阻擋
	ModeBlock  = "block"  // 檢查並阻擋
)

// Site 是一個受保護的網站，在管理介面編輯。
type Site struct {
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Hosts      []string `json:"hosts"`
	Upstream   string   `json:"upstream"`
	SkipVerify bool     `json:"skip_verify"` // 不驗證後端的 HTTPS 憑證，只適合內部網路
	Mode       string   `json:"mode"`
	Paranoia   int      `json:"paranoia"`    // 1 到 4，越高越嚴格，誤判也越多
	MaxBodyMB  int      `json:"max_body_mb"` // 0 代表使用設定檔的上限
	// Certs 是每個網址各自使用的憑證；沒有列出的網址使用設定檔的憑證。
	Certs      map[string]CertRef `json:"certs"`
	ACME       bool               `json:"acme,omitempty"` // 0.6.0 的格式，讀取時轉成 Certs
	ForceHTTPS bool               `json:"force_https"`
	HSTS       bool               `json:"hsts"`
	RatePerSec float64            `json:"rate_per_sec"` // 0 代表使用設定檔的上限
	Limits     []PathLimit        `json:"limits"`
	Access     []Access           `json:"access"`
	Exceptions []Exception        `json:"exceptions"`
	Bot        Bot                `json:"bot"`
}

// CertRef 指定一個網址的憑證來源。
type CertRef struct {
	Source string `json:"source"` // acme：自動申請；file：手動上傳
	ID     string `json:"id"`     // acme 為 ACME 設定編號，空白代表預設；file 為上傳的憑證編號
}

// 憑證來源。
const (
	SourceACME = "acme"
	SourceFile = "file"
)

// upgrade 把 0.6.0 的整站自動憑證轉成逐一網址設定，並為 0.23.0 以前的網站補上機器人驗證的預設值（關閉）。
func (s Site) upgrade() Site {
	if s.ACME && len(s.Certs) == 0 {
		s.Certs = map[string]CertRef{}
		for _, h := range s.Hosts {
			s.Certs[h] = CertRef{Source: SourceACME}
		}
	}
	s.ACME = false
	if s.Bot.Mode == "" {
		s.Bot = botDefaults
	}
	return s
}

// PathLimit 限制單一來源對某個路徑的請求頻率，適合登入、搜尋等高成本頁面。
type PathLimit struct {
	Path      string `json:"path"`
	PerMinute int    `json:"per_minute"`
}

// Access 限制某個路徑只有指定來源可以存取，適合後台。
type Access struct {
	Path  string         `json:"path"`
	Allow []netip.Prefix `json:"allow"`
}

// Exception 讓某個路徑略過造成誤判的規則。
type Exception struct {
	Path   string `json:"path"`
	Rules  []int  `json:"rules"`
	Target string `json:"target"` // 例如 ARGS:content；空白代表整條規則都略過
	Note   string `json:"note"`
}

const (
	maxSites      = 200
	maxHosts      = 50
	maxPerSite    = 100 // 每個網站的存取限制與例外各自的上限
	maxLimits     = 20  // 每條路徑限速都要記住各來源的次數，因此數量較少
	maxSiteBodyMB = 1024
)

var (
	// hostRE 允許底線與單一主機名稱，因為內部網站可能使用。
	hostRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$`)
	// 例外的路徑與對象會寫進 WAF 規則，因此只允許不具特殊意義的字元。
	pathRE   = regexp.MustCompile(`^/[A-Za-z0-9/_.~-]{0,199}$`)
	targetRE = regexp.MustCompile(`^(ARGS|REQUEST_COOKIES|REQUEST_HEADERS):[A-Za-z0-9_.-]{1,100}$`)
)

// ruleAllowed 判斷規則能不能被例外略過。初始化與計分規則不行，略過它們等於關掉整個 WAF。
func ruleAllowed(id int) bool {
	return id >= 911_000 && id < 949_000 || id >= 1_000_000 && id < 2_000_000
}

// validate 檢查單一網站。
func (s Site) validate() error {
	if n := len([]rune(s.Name)); n < 1 || n > 60 || strings.ContainsFunc(s.Name, func(r rune) bool { return r < ' ' }) {
		return errors.New("名稱必須為 1 到 60 個字")
	}
	if len(s.Hosts) == 0 || len(s.Hosts) > maxHosts {
		return fmt.Errorf("網域必須為 1 到 %d 個", maxHosts)
	}
	for _, h := range s.Hosts {
		if !hostRE.MatchString(h) || strings.Contains(h, "..") {
			return fmt.Errorf("網域 %q 不合法，請用小寫、不含連接埠", h)
		}
	}
	u, err := url.Parse(s.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("後端必須是 http 或 https 網址，例如 http://10.0.0.5:8080")
	}
	if s.Mode != ModeOff && s.Mode != ModeDetect && s.Mode != ModeBlock {
		return errors.New("模式不正確")
	}
	if s.Paranoia < 1 || s.Paranoia > 4 {
		return errors.New("嚴格程度必須介於 1 與 4")
	}
	if s.MaxBodyMB < 0 || s.MaxBodyMB > maxSiteBodyMB {
		return fmt.Errorf("上傳上限不可超過 %d MB", maxSiteBodyMB)
	}
	if s.RatePerSec < 0 || s.RatePerSec > 1e6 {
		return errors.New("每秒請求上限不合理")
	}
	for h, c := range s.Certs {
		if !slices.Contains(s.Hosts, h) {
			return fmt.Errorf("憑證設定裡的 %q 不在這個網站的網域內", h)
		}
		if c.Source != SourceACME && (c.Source != SourceFile || c.ID == "") {
			return fmt.Errorf("%s 的憑證來源不正確", h)
		}
		if c.Source == SourceACME && !config.IsDNSName(h) {
			return fmt.Errorf("%q 不是完整的公開網域，無法自動申請憑證", h)
		}
	}
	if s.HSTS && !s.ForceHTTPS {
		return errors.New("要啟用 HSTS，必須先啟用「自動轉到 HTTPS」")
	}
	if len(s.Limits) > maxLimits || len(s.Access) > maxPerSite || len(s.Exceptions) > maxPerSite {
		return fmt.Errorf("路徑限速最多 %d 條，存取限制與例外各自最多 %d 條", maxLimits, maxPerSite)
	}
	for _, l := range s.Limits {
		if !pathRE.MatchString(l.Path) || l.PerMinute < 1 || l.PerMinute > 1e6 {
			return fmt.Errorf("路徑限速 %q 的路徑或次數不合法", l.Path)
		}
	}
	for _, a := range s.Access {
		if !pathRE.MatchString(a.Path) || len(a.Allow) == 0 || len(a.Allow) > 1000 {
			return fmt.Errorf("存取限制 %q 的路徑不合法，或沒有填寫允許的來源", a.Path)
		}
		if slices.ContainsFunc(a.Allow, func(p netip.Prefix) bool { return !p.IsValid() }) {
			return fmt.Errorf("存取限制 %q 的來源不合法", a.Path)
		}
	}
	for _, e := range s.Exceptions {
		if err := e.validate(); err != nil {
			return err
		}
	}
	return s.Bot.validate()
}

// validate 檢查例外；內容會寫進 WAF 規則，所以格式必須嚴格限制。
func (e Exception) validate() error {
	if !pathRE.MatchString(e.Path) {
		return fmt.Errorf("例外的路徑 %q 不合法，只能使用英數字與 / _ . ~ -", e.Path)
	}
	if len(e.Rules) == 0 || len(e.Rules) > 50 {
		return errors.New("例外必須指定 1 到 50 個規則編號")
	}
	for _, id := range e.Rules {
		if !ruleAllowed(id) {
			return fmt.Errorf("規則 %d 不可略過", id)
		}
	}
	if e.Target != "" && !targetRE.MatchString(e.Target) {
		return fmt.Errorf("例外的欄位 %q 不合法，格式為 ARGS:名稱", e.Target)
	}
	if len([]rune(e.Note)) > 200 {
		return errors.New("例外的說明過長")
	}
	return nil
}

// validateSites 檢查整份網站清單。
func validateSites(sites []Site) error {
	if len(sites) > maxSites {
		return fmt.Errorf("網站最多 %d 個", maxSites)
	}
	hosts, names := map[string]string{}, map[string]bool{}
	for _, s := range sites {
		if err := s.validate(); err != nil {
			return fmt.Errorf("網站「%s」：%w", s.Name, err)
		}
		if names[s.Name] {
			return fmt.Errorf("網站名稱「%s」重複", s.Name)
		}
		names[s.Name] = true
		for _, h := range s.Hosts {
			if other, dup := hosts[h]; dup {
				return fmt.Errorf("網域 %s 同時出現在「%s」與「%s」", h, other, s.Name)
			}
			hosts[h] = s.Name
		}
	}
	return nil
}

// saved 是寫入磁碟的網站設定。
type saved struct {
	Rev   int    `json:"rev"` // 每次儲存加一，用來發現兩個人同時編輯
	Sites []Site `json:"sites"`
}

// loadSites 讀取網站設定；第一次啟動時匯入設定檔的 sites。
func loadSites(file string, cfg config.WebFilter) (saved, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		x := saved{Sites: importSites(cfg)}
		return x, writeSites(file, x)
	}
	if err != nil {
		return saved{}, err
	}
	var x saved
	if err := json.Unmarshal(b, &x); err != nil {
		return saved{}, fmt.Errorf("%s 內容損壞：%w", file, err)
	}
	for i := range x.Sites {
		x.Sites[i] = x.Sites[i].upgrade()
	}
	// 憑證不存在或 acme 被關閉時仍要能啟動，改由畫面提示，不可讓整個網站停止服務。
	return x, validateSites(x.Sites)
}

// writeSites 儲存網站設定。
func writeSites(file string, x saved) error {
	b, err := json.MarshalIndent(x, "", " ")
	if err != nil {
		return err
	}
	return policy.WriteFileAtomic(file, b)
}

// importSites 把設定檔的 sites 轉成可在介面編輯的內容，行為與舊版相同。
func importSites(cfg config.WebFilter) []Site {
	out := []Site{}
	for _, s := range cfg.Sites {
		out = append(out, Site{Name: s.Hosts[0], Enabled: true, Hosts: s.Hosts, Upstream: s.Upstream, Mode: cfg.Mode, Paranoia: cfg.Paranoia, Bot: botDefaults})
	}
	return out
}

// pathForms 列出一個請求路徑可能被後端解讀成的寫法，全部轉成小寫。
// 存取限制用它來比對，避免以重複編碼、反斜線或 ;參數 等寫法繞過。
func pathForms(p string) []string {
	out := []string{}
	add := func(s string) {
		s = strings.ReplaceAll(s, `\`, "/")
		segs := strings.Split(s, "/")
		for i, x := range segs {
			segs[i], _, _ = strings.Cut(x, ";")
		}
		s = strings.ToLower(path.Clean("/" + strings.Join(segs, "/")))
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(p)
	for range 2 {
		q, err := url.PathUnescape(p)
		if err != nil || q == p {
			break
		}
		p = q
		add(p)
	}
	return out
}

// underPath 判斷任一寫法是否以 prefix 開頭。
func underPath(forms []string, prefix string) bool {
	prefix = strings.ToLower(prefix)
	bare := strings.TrimSuffix(prefix, "/") // 規則寫 /admin/ 時，/admin 也算
	return slices.ContainsFunc(forms, func(f string) bool { return strings.HasPrefix(f, prefix) || f == bare })
}
