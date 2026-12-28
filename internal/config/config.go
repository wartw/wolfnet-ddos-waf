// Package config 負責讀取、補預設值與驗證設定檔。
//
// 原則：設定有任何看不懂或不安全的地方就拒絕啟動，不猜測、不略過。
package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"scrubd/internal/authn"
)

// Config 是整份設定檔的根節點。
type Config struct {
	Node      Node      `yaml:"node"`
	Scrub     Scrub     `yaml:"scrub"`
	Firewall  Firewall  `yaml:"firewall"`
	AutoOpen  AutoOpen  `yaml:"auto_open"`
	Accel     Accel     `yaml:"accel"`
	Feeds     Feeds     `yaml:"feeds"`
	Suricata  Suricata  `yaml:"suricata"`
	Syslog    Syslog    `yaml:"syslog"`
	Analysis  Analysis  `yaml:"analysis"`
	VulnScan  VulnScan  `yaml:"vuln_scan"`
	DNSFilter DNSFilter `yaml:"dns_filter"`
	WebFilter WebFilter `yaml:"web_filter"`
	ACME      ACME      `yaml:"acme"`

	AppControl AppControl `yaml:"app_control"`
	TLSInspect TLSInspect `yaml:"tls_inspect"`

	EDR     EDR     `yaml:"edr"`
	Bastion Bastion `yaml:"bastion"`
	Admin   Admin   `yaml:"admin"`
}

// AutoOpen 決定啟用功能時，是否自動在主機防火牆放行所需的連接埠。
type AutoOpen struct {
	Enabled *bool `yaml:"enabled"` // 未填視為 true
}

// Syslog 是接收其他設備日誌的設定。
type Syslog struct {
	Enabled  bool           `yaml:"enabled"`
	UDP      string         `yaml:"udp"` // 監聽位址；空白代表不使用
	TCP      string         `yaml:"tcp"`
	TLS      string         `yaml:"tls"`
	TLSCert  string         `yaml:"tls_cert"` // 留空時自動產生自簽憑證
	TLSKey   string         `yaml:"tls_key"`
	ClientCA string         `yaml:"client_ca"` // 填入後，設備必須出示由它簽發的憑證
	Allow    []netip.Prefix `yaml:"allow"`     // 可以送日誌的來源
	QuotaMB  int            `yaml:"quota_mb"`
	Score    *bool          `yaml:"score"`            // 是否用日誌中的攻擊紀錄自動封鎖
	ADSync   []string       `yaml:"ad_sync_accounts"` // 合法複寫目錄的帳號，不視為 DCSync 攻擊
	TrustUDP bool           `yaml:"trust_udp"`        // UDP 送來的日誌是否也能用於自動封鎖
}

// Analysis 是日誌自動分析與報表的設定。
type Analysis struct {
	Enabled       *bool    `yaml:"enabled"`
	RetentionDays int      `yaml:"retention_days"` // 每小時統計的保存天數；報表另外保存
	Reports       []string `yaml:"reports"`        // daily、weekly、monthly；沒寫時全部產生
}

// VulnScan 是弱點掃描的設定。能掃描的範圍只能在設定檔登記，管理介面無法擴大，
// 因此介面帳號外洩時也不能把本系統當成掃描別人的工具。
type VulnScan struct {
	Enabled    bool           `yaml:"enabled"`
	Authorized bool           `yaml:"authorized"` // 管理者聲明有權掃描 targets
	Targets    []netip.Prefix `yaml:"targets"`
	Exclude    []netip.Prefix `yaml:"exclude"`             // 不可掃描的設備，例如容易當機的舊設備
	Rate       int            `yaml:"rate"`                // 每秒最多建立幾個連線
	SNMPFile   string         `yaml:"snmp_community_file"` // 選填：每行一個社群名稱，用來讀取設備的系統版本
	DB         VulnDB         `yaml:"db"`
}

// VulnDB 是漏洞資料的來源；網址中的 {name} 會換成年份或 modified。
type VulnDB struct {
	URL     string   `yaml:"url"`
	Backups []string `yaml:"backups"`
}

// defaultVulnURL 是美國 NIST 的國家漏洞資料庫（NVD）。
const defaultVulnURL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{name}.json.gz"

// Node 描述本機節點。
type Node struct {
	Name    string `yaml:"name"`
	DataDir string `yaml:"data_dir"` // 稽核、錄影、金鑰、名單快取都放這裡
}

// Scrub 是流量清洗模組的設定。
type Scrub struct {
	Enabled   bool           `yaml:"enabled"`
	Mode      string         `yaml:"mode"`    // host：只看送到本機的流量；gateway：連轉送流量一起看
	DryRun    bool           `yaml:"dry_run"` // true 時只記錄、不阻擋
	Interval  time.Duration  `yaml:"interval"`
	Allowlist []netip.Prefix `yaml:"allowlist"`
	PerSource SourceLimits   `yaml:"per_source"`
	TotalPPS  uint64         `yaml:"total_pps"` // 整體封包率告警門檻，0 為停用
	Strikes   int            `yaml:"strikes"`   // 連續超標幾次才封鎖
	Block     BlockPolicy    `yaml:"block"`
}

// Firewall 是防火牆、轉發與封包留樣的設定；規則本身在管理介面編輯。
type Firewall struct {
	Enabled       bool `yaml:"enabled"`
	Sampling      bool `yaml:"sampling"`
	SampleQuotaMB int  `yaml:"sample_quota_mb"`
	// 以下只用於閘道模式。沒有填寫視為關閉，從舊版升級的主機才不會改變行為；全新安裝的範本會開啟。
	WANIfaces  []string `yaml:"wan_ifaces"`  // 對外介面；空白時自動採用預設路由與多線路設定的介面
	WANProtect bool     `yaml:"wan_protect"` // 拒絕從對外介面主動連入、又沒有被允許的連線
	WANShare   bool     `yaml:"wan_share"`   // 讓內部網路共用對外介面的位址上網（來源 NAT）
}

// Accel 是大量運算的設定。
type Accel struct {
	GPU string `yaml:"gpu"` // auto：實測比 CPU 快才使用；prefer：可用就使用；off：停用
}

// Suricata 是封包規則引擎的告警來源；留空代表不使用。
type Suricata struct {
	EveFile string `yaml:"eve_file"`
}

// DNSFilter 是 AdGuard Home 的連線設定。DNS 查詢由 AdGuard Home 處理，本系統負責監看與操作。
type DNSFilter struct {
	Enabled      bool          `yaml:"enabled"`
	URL          string        `yaml:"url"` // AdGuard Home 的管理位址，必須在本機
	User         string        `yaml:"user"`
	PasswordFile string        `yaml:"password_file"`
	Interval     time.Duration `yaml:"interval"`
	DNSPort      int           `yaml:"dns_port"` // AdGuard Home 回答 DNS 查詢的連接埠，強制 DNS 會導向這裡
}

// AppControl 是應用程式控制的設定；規則在管理介面編輯，只作用在轉送流量。
type AppControl struct {
	Enabled  bool          `yaml:"enabled"`
	FailOpen bool          `yaml:"fail_open"` // 來不及判定時放行；預設捨棄封包，由用戶端重送
	URL      string        `yaml:"url"`       // 應用特徵的更新來源；留空則只用內附的資料
	Backups  []string      `yaml:"backups"`
	Interval time.Duration `yaml:"interval"`
}

// TLSInspect 是 SSL 解密檢查的設定；範圍與豁免在管理介面編輯。
type TLSInspect struct {
	Enabled     bool   `yaml:"enabled"`
	ListenPort  int    `yaml:"listen_port"`
	MaxConns    int    `yaml:"max_conns"`
	ExtraCAFile string `yaml:"extra_ca_file"` // 額外信任的內部根憑證（PEM）
}

// SourceLimits 是單一來源的上限；0 代表不檢查該項。IPv6 以 /64 為一個來源。
type SourceLimits struct {
	PPS   uint64 `yaml:"pps"`
	SYN   uint64 `yaml:"syn_per_sec"`
	Mbps  uint64 `yaml:"mbps"`
	Conns int    `yaml:"conns"`
}

// BlockPolicy 決定封鎖多久、最多封幾筆。
type BlockPolicy struct {
	Duration    time.Duration `yaml:"duration"`
	MaxDuration time.Duration `yaml:"max_duration"`
	MaxEntries  int           `yaml:"max_entries"`
}

// Feeds 是動態名單的設定。
type Feeds struct {
	Enabled    bool       `yaml:"enabled"`
	IPLists    []IPList   `yaml:"ip_lists"`
	MaxEntries int        `yaml:"max_entries"`
	KEV        KEV        `yaml:"kev"`
	Geo        Geo        `yaml:"geo"`
	Resolvers  Resolvers  `yaml:"resolvers"`
	Rules      RuleSource `yaml:"rules"`
}

// Resolvers 是外部加密 DNS 伺服器的名單，供強制 DNS 封鎖；啟用 dns_filter 時才會下載。
type Resolvers struct {
	IPv4    GeoSource `yaml:"ipv4"`
	IPv6    GeoSource `yaml:"ipv6"`
	Domains GeoSource `yaml:"domains"`
}

// Geo 是國家與 ASN 資料的來源，供防火牆規則使用。
type Geo struct {
	Enabled *bool     `yaml:"enabled"` // 未填寫時，防火牆啟用就會下載
	Country GeoSource `yaml:"country"`
	ASN     GeoSource `yaml:"asn"`
}

// GeoSource 是一份對照資料或名單的來源。
type GeoSource struct {
	URL      string        `yaml:"url"`
	Backups  []string      `yaml:"backups"`
	Interval time.Duration `yaml:"interval"`
}

const (
	defaultCountryURL = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.csv"
	defaultASNURL     = "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.csv"
	ipToASN           = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
	maxBackups        = 5

	dohLists   = "https://raw.githubusercontent.com/dibdot/DoH-IP-blocklists/master/"
	dohListsCD = "https://cdn.jsdelivr.net/gh/dibdot/DoH-IP-blocklists@master/"
)

// knownBackups 是常用來源的備用網址。設定檔沒有填寫 backups 時自動採用，
// 舊版設定檔不必修改也能得到備援；填寫空清單 [] 可停用。
var knownBackups = map[string][]string{
	defaultCountryURL: {ipToASN},
	defaultASNURL:     {ipToASN},
	// FireHOL 的鏡像可能晚數天；IPv6 名單沒有找到持續更新的公開鏡像。
	"https://www.spamhaus.org/drop/drop_v4.json":                           {"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/spamhaus_drop.netset"},
	"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt": {"https://cdn.jsdelivr.net/gh/stamparm/ipsum@master/levels/3.txt"},
	// hagezi 是不同的名單，只有 IPv4。
	dohLists + "doh-ipv4.txt":    {dohListsCD + "doh-ipv4.txt", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt"},
	dohLists + "doh-ipv6.txt":    {dohListsCD + "doh-ipv6.txt"},
	dohLists + "doh-domains.txt": {dohListsCD + "doh-domains.txt"},
	// cisagov 是 CISA 自己的帳號。
	"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": {
		"https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"},
	// Fraunhofer FKIE 每日由 NVD 同步，內容相同。
	defaultVulnURL: {"https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{name}.json.xz"},
	"https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat_plain.yml": {
		"https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@release/dlc.dat_plain.yml",
		"https://raw.githubusercontent.com/v2fly/domain-list-community/release/dlc.dat_plain.yml"},
}

// defBackups 在沒有填寫備用網址時補上已知的備用來源。
func defBackups(dst *[]string, url string) {
	if *dst == nil {
		*dst = slices.Clone(knownBackups[url])
	}
}

// checkBackups 檢查備用網址。
func checkBackups(bad func(string, ...any), name, url string, backups []string) {
	if len(backups) > maxBackups {
		bad("%s.backups 最多 %d 個", name, maxBackups)
	}
	if url == "" && len(backups) > 0 {
		bad("%s 有備用網址時，也必須填寫 url", name)
	}
	for _, b := range backups {
		if err := checkHTTPS(b); err != nil {
			bad("%s.backups %v", name, err)
		}
	}
}

// IPList 是一份惡意 IP 名單來源。
type IPList struct {
	Name     string        `yaml:"name"`
	URL      string        `yaml:"url"`
	Backups  []string      `yaml:"backups"` // 主要網址失敗時依序改用
	Interval time.Duration `yaml:"interval"`
}

// KEV 是「已遭利用漏洞」清單的來源與要比對的資產。
type KEV struct {
	URL       string        `yaml:"url"`
	Backups   []string      `yaml:"backups"`
	Interval  time.Duration `yaml:"interval"`
	Inventory []Asset       `yaml:"inventory"`
}

// Asset 是一項自家使用中的產品，用來比對哪些 CVE 與自己有關。
type Asset struct {
	Vendor  string `yaml:"vendor"`
	Product string `yaml:"product"`
}

// RuleSource 是 CVE 過濾規則包的來源。遠端規則包一定要有簽章。
type RuleSource struct {
	URL       string        `yaml:"url"` // 簽章固定在同網址加上 .sig
	Backups   []string      `yaml:"backups"`
	PublicKey string        `yaml:"public_key"`
	Interval  time.Duration `yaml:"interval"`
	LocalFile string        `yaml:"local_file"`
}

// ACME 是自動申請與續期憑證的設定。要申請哪些網域由網站設定與各服務的 acme_host 決定。
type ACME struct {
	Enabled    bool   `yaml:"enabled"`
	AgreeTOS   bool   `yaml:"agree_tos"` // 必須由管理者明確同意憑證機構的服務條款
	Email      string `yaml:"email"`     // 選填，提供給憑證機構的聯絡信箱
	HTTPListen string `yaml:"http_listen"`
	Staging    bool   `yaml:"staging"` // 使用 Let's Encrypt 測試環境，憑證不受瀏覽器信任
	CAs        []CA   `yaml:"cas"`     // 依序嘗試；留空使用 Let's Encrypt
	CAFile     string `yaml:"ca_file"` // 使用內部憑證機構時，用來驗證其網站的根憑證（PEM）
}

// CA 是一個支援 ACME 的憑證機構。
type CA struct {
	URL        string `yaml:"url"`     // ACME directory 網址
	EABKeyID   string `yaml:"eab_kid"` // 部分機構（例如 ZeroSSL）要求綁定既有帳號
	EABKeyFile string `yaml:"eab_key_file"`
}

const (
	letsEncryptURL     = "https://acme-v02.api.letsencrypt.org/directory"
	letsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	maxCAs             = 4
)

// WebFilter 是網站過濾（反向代理加 WAF）的設定。
type WebFilter struct {
	Enabled        bool           `yaml:"enabled"`
	Listen         string         `yaml:"listen"`
	HTTPListen     string         `yaml:"http_listen"` // 沒有啟用 acme 時，把訪客轉到 HTTPS 的 HTTP 位址；空白代表不使用
	TLSCert        string         `yaml:"tls_cert"`
	TLSKey         string         `yaml:"tls_key"`
	Mode           string         `yaml:"mode"` // detect：只記錄；block：直接擋
	Paranoia       int            `yaml:"paranoia"`
	MaxBodyMB      int            `yaml:"max_body_mb"`
	MaxConns       int            `yaml:"max_conns"`
	RatePerSec     float64        `yaml:"rate_per_sec"`
	RateBurst      float64        `yaml:"rate_burst"`
	TrustedProxies []netip.Prefix `yaml:"trusted_proxies"`
	Sites          []Site         `yaml:"sites"`
}

// Site 把一組網域對應到一個後端。只在第一次啟動時匯入，之後在管理介面編輯。
type Site struct {
	Hosts    []string `yaml:"hosts"`
	Upstream string   `yaml:"upstream"`
}

// Bastion 是堡壘機的設定。
type Bastion struct {
	Enabled       bool          `yaml:"enabled"`
	Listen        string        `yaml:"listen"`
	RequireTOTP   *bool         `yaml:"require_totp"` // 未填視為 true
	MaxSessions   int           `yaml:"max_sessions"`
	IdleTimeout   time.Duration `yaml:"idle_timeout"`
	MaxFailures   int           `yaml:"max_failures"`
	FailureWindow time.Duration `yaml:"failure_window"`
	RecordKeys    *bool         `yaml:"record_keys"` // 是否記錄鍵盤輸入；未填視為 true
	Web           BastionWeb    `yaml:"web"`
	Users         []BastionUser `yaml:"users"`
	Targets       []Target      `yaml:"targets"`
}

// BastionWeb 是 RDP 網頁入口的設定，一律使用 HTTPS。
type BastionWeb struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
	// ACMEHost 是瀏覽器連入時使用的網域；填寫後自動申請憑證。
	ACMEHost string `yaml:"acme_host"`
	Guacd    string `yaml:"guacd"` // Apache Guacamole 的 guacd，必須在本機
}

// BastionUser 是可登入堡壘機的人員。
type BastionUser struct {
	Name           string   `yaml:"name"`
	AuthorizedKeys []string `yaml:"authorized_keys"`
	PasswordHash   string   `yaml:"password_hash"` // 填寫後才能使用 RDP 網頁入口
	TOTPSecret     string   `yaml:"totp_secret"`
	Targets        []string `yaml:"targets"` // 可使用的目標名稱；"*" 代表全部
}

// Target 是堡壘機後面的一台主機。
type Target struct {
	Name         string `yaml:"name"`
	Address      string `yaml:"address"`
	Protocol     string `yaml:"protocol"` // ssh、rdp：代登並錄影；tcp：只做加密轉送
	User         string `yaml:"user"`
	KeyFile      string `yaml:"key_file"`
	HostKey      string `yaml:"host_key"`
	AllowForward bool   `yaml:"allow_forward"` // ssh 與 rdp 預設不可轉送，避免繞過錄影

	// 以下只用於 rdp
	Domain          string `yaml:"domain"`
	PasswordFile    string `yaml:"password_file"`    // 留空時由使用者連線當下輸入帳密
	CertFingerprint string `yaml:"cert_fingerprint"` // 目標憑證的 SHA-256 指紋
	Security        string `yaml:"security"`         // nla（預設）或 tls
	AllowClipboard  bool   `yaml:"allow_clipboard"`
}

// Admin 是 WEB 管理介面的設定，一律使用 HTTPS。
type Admin struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
	// ACMEHost 是瀏覽器連入時使用的網域；填寫後自動申請憑證。
	ACMEHost string      `yaml:"acme_host"`
	Users    []AdminUser `yaml:"users"`
}

// AdminUser 是可登入管理介面的人員。
type AdminUser struct {
	Name         string `yaml:"name"`
	PasswordHash string `yaml:"password_hash"`
	TOTPSecret   string `yaml:"totp_secret"`
	Role         string `yaml:"role"` // admin 可操作；analyst 只處理事件案件與主機；viewer 只能看
}

// ifaceRE 是網路介面名稱；內容會寫進核心規則，因此只接受安全的字元。
var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,14}$`)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// DefaultPath 是預設設定檔位置，DefaultDataDir 是預設資料目錄。
const (
	DefaultPath    = "/etc/scrubd/scrubd.yaml"
	DefaultDataDir = "/var/lib/scrubd"
)

// Load 讀取並驗證設定檔；檔案權限過寬時拒絕載入。
func Load(path string) (*Config, error) {
	if err := CheckSecretFile(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// CheckSecretFile 確認機密檔案沒有開放給其他帳號。
func CheckSecretFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s 不是一般檔案", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s 權限過寬（%o），請改為 600", path, fi.Mode().Perm())
	}
	return nil
}

// Parse 解析 YAML 內容、補上預設值並驗證。未知欄位視為錯誤，避免打錯字卻以為有生效。
func Parse(b []byte) (*Config, error) {
	c := &Config{}
	c.Scrub.DryRun = true // 沒寫就先觀察，不直接阻擋
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("設定檔格式錯誤：%w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("設定檔只能有一份 YAML 文件")
	}
	c.applyDefaults()
	return c, c.Validate()
}

// def 在值為零值時填入預設值。
func def[T comparable](p *T, v T) {
	var zero T
	if *p == zero {
		*p = v
	}
}

// applyDefaults 補上沒有填寫的欄位。
func (c *Config) applyDefaults() {
	host, _ := os.Hostname()
	def(&c.Node.Name, host)
	def(&c.Node.DataDir, DefaultDataDir)

	s := &c.Scrub
	def(&s.Mode, "host")
	def(&s.Interval, 2*time.Second)
	def(&s.Strikes, 3)
	def(&s.Block.Duration, 10*time.Minute)
	def(&s.Block.MaxDuration, 24*time.Hour)
	def(&s.Block.MaxEntries, 10000)

	def(&c.Firewall.SampleQuotaMB, 500)
	def(&c.Accel.GPU, "auto")
	def(&c.DNSFilter.URL, "http://127.0.0.1:3000")
	def(&c.DNSFilter.Interval, 15*time.Second)
	def(&c.DNSFilter.DNSPort, 53)
	def(&c.AutoOpen.Enabled, new(true))

	f := &c.Feeds
	def(&f.MaxEntries, 100000)
	for i := range f.IPLists {
		def(&f.IPLists[i].Interval, 24*time.Hour)
		defBackups(&f.IPLists[i].Backups, f.IPLists[i].URL)
	}
	defBackups(&f.KEV.Backups, f.KEV.URL)
	defBackups(&c.AppControl.Backups, c.AppControl.URL)
	if f.Geo.Enabled == nil {
		on := f.Enabled && c.Firewall.Enabled
		f.Geo.Enabled = &on
	}
	def(&f.Geo.Country.URL, defaultCountryURL)
	def(&f.Geo.ASN.URL, defaultASNURL)
	for _, g := range []*GeoSource{&f.Geo.Country, &f.Geo.ASN} {
		def(&g.Interval, 24*time.Hour)
		defBackups(&g.Backups, g.URL)
	}
	r := &f.Resolvers
	def(&r.IPv4.URL, dohLists+"doh-ipv4.txt")
	def(&r.IPv6.URL, dohLists+"doh-ipv6.txt")
	def(&r.Domains.URL, dohLists+"doh-domains.txt")
	for _, g := range []*GeoSource{&r.IPv4, &r.IPv6, &r.Domains} {
		def(&g.Interval, 24*time.Hour)
		defBackups(&g.Backups, g.URL)
	}
	def(&f.KEV.Interval, 6*time.Hour)
	def(&f.Rules.Interval, time.Hour)

	w := &c.WebFilter
	def(&w.Listen, ":8443")
	def(&w.Mode, "detect")
	def(&w.Paranoia, 1)
	def(&w.MaxBodyMB, 10)
	def(&w.MaxConns, 10000)
	def(&w.RatePerSec, 50)
	def(&w.RateBurst, 200)

	a := &c.ACME
	def(&a.HTTPListen, ":80")
	if len(a.CAs) == 0 {
		a.CAs = []CA{{URL: letsEncryptURL}}
		if a.Staging {
			a.CAs[0].URL = letsEncryptStaging
		}
	}

	def(&c.AppControl.Interval, 7*24*time.Hour)
	def(&c.TLSInspect.ListenPort, 8445)
	def(&c.TLSInspect.MaxConns, 8192)

	b := &c.Bastion
	def(&b.Listen, ":2222")
	if b.RequireTOTP == nil {
		yes := true
		b.RequireTOTP = &yes
	}
	if b.RecordKeys == nil {
		yes := true
		b.RecordKeys = &yes
	}
	def(&b.Web.Listen, ":8444")
	def(&b.Web.Guacd, "127.0.0.1:4822")
	for i := range b.Targets {
		if t := &b.Targets[i]; t.Protocol == "rdp" {
			def(&t.Security, "nla")
			t.CertFingerprint = strings.ToLower(t.CertFingerprint)
		}
	}
	def(&b.MaxSessions, 100)
	def(&b.IdleTimeout, 15*time.Minute)
	def(&b.MaxFailures, 5)
	def(&b.FailureWindow, 5*time.Minute)

	c.applyXDRDefaults()
	def(&c.Admin.Listen, "127.0.0.1:9443")

	def(&c.VulnScan.Rate, 300)
	def(&c.VulnScan.DB.URL, defaultVulnURL)
	defBackups(&c.VulnScan.DB.Backups, c.VulnScan.DB.URL)

	yes := true
	y := &c.Syslog
	if y.UDP == "" && y.TCP == "" && y.TLS == "" {
		y.UDP, y.TCP = ":514", ":514"
	}
	def(&y.QuotaMB, 1000)
	if y.Score == nil {
		y.Score = &yes
	}
	n := &c.Analysis
	if n.Enabled == nil {
		n.Enabled = &yes
	}
	def(&n.RetentionDays, 180)
	if n.Reports == nil {
		n.Reports = []string{"daily", "weekly", "monthly"}
	}
}

// Validate 檢查所有設定，並一次列出全部問題。
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if d := c.Node.DataDir; !filepath.IsAbs(d) || filepath.Dir(filepath.Clean(d)) == filepath.Clean(d) {
		bad("node.data_dir 必須是絕對路徑，且不可為根目錄")
	}
	if c.Firewall.SampleQuotaMB < 20 || c.Firewall.SampleQuotaMB > 1_000_000 {
		bad("firewall.sample_quota_mb 必須介於 20 與 1000000")
	}
	if len(c.Firewall.WANIfaces) > 64 || slices.ContainsFunc(c.Firewall.WANIfaces, func(n string) bool { return !ifaceRE.MatchString(n) }) {
		bad("firewall.wan_ifaces 含有不合法的介面名稱")
	}
	if !slices.Contains([]string{"auto", "prefer", "off"}, c.Accel.GPU) {
		bad("accel.gpu 必須是 auto、prefer 或 off")
	}
	if c.Suricata.EveFile != "" && !filepath.IsAbs(c.Suricata.EveFile) {
		bad("suricata.eve_file 必須是絕對路徑")
	}
	c.validateDNSFilter(bad)
	c.validateLogs(bad)
	c.validateVulnScan(bad)
	c.validateApps(bad)
	c.validateScrub(bad)
	c.validateFeeds(bad)
	c.validateWebFilter(bad)
	c.validateACME(bad)
	c.validateEDR(bad)
	c.validateBastion(bad)
	c.validateAdmin(bad)
	return errors.Join(errs...)
}

// validateLogs 檢查 Syslog 接收與日誌分析設定。
func (c *Config) validateLogs(bad func(string, ...any)) {
	n := c.Analysis
	if n.RetentionDays < 7 || n.RetentionDays > 3650 {
		bad("analysis.retention_days 必須介於 7 與 3650")
	}
	for _, r := range n.Reports {
		if r != "daily" && r != "weekly" && r != "monthly" {
			bad("analysis.reports 只能是 daily、weekly、monthly，不可為 %q", r)
		}
	}
	y := c.Syslog
	if !y.Enabled {
		return
	}
	for _, l := range [][2]string{{"syslog.udp", y.UDP}, {"syslog.tcp", y.TCP}, {"syslog.tls", y.TLS}} {
		if l[1] != "" {
			checkListen(l[0], l[1], bad)
		}
	}
	if len(y.Allow) == 0 {
		bad("syslog.allow 必須填入可以送日誌的設備，例如 [\"10.0.0.0/24\"]")
	}
	for _, p := range y.Allow {
		if p.Bits() == 0 {
			bad("syslog.allow 不可允許所有位址，否則任何人都能送入假日誌")
		}
	}
	if (y.TLSCert == "") != (y.TLSKey == "") {
		bad("syslog.tls_cert 與 tls_key 必須同時填寫")
	}
	if y.ClientCA != "" && (y.TLS == "" || !filepath.IsAbs(y.ClientCA)) {
		bad("syslog.client_ca 必須是絕對路徑，且要同時設定 syslog.tls")
	}
	if y.QuotaMB < 50 || y.QuotaMB > 10_000_000 {
		bad("syslog.quota_mb 必須介於 50 與 10000000")
	}
}

// validateVulnScan 檢查弱點掃描設定。
func (c *Config) validateVulnScan(bad func(string, ...any)) {
	v := c.VulnScan
	if !v.Enabled {
		return
	}
	if !v.Authorized {
		bad("vuln_scan.authorized 必須為 true，代表你擁有 targets 的設備，或已取得書面同意")
	}
	if len(v.Targets) == 0 || len(v.Targets) > 256 {
		bad("vuln_scan.targets 必須填入 1 到 256 個自家網段，例如 [\"10.0.0.0/24\"]")
	}
	for _, p := range v.Targets {
		a := p.Addr()
		if !p.IsValid() || (a.Is4() && p.Bits() < 16) || (a.Is6() && p.Bits() < 112) || a.Is4In6() || a.IsMulticast() || a.IsUnspecified() {
			bad("vuln_scan.targets 的 %s 不合法或過大，IPv4 最大 /16、IPv6 最大 /112", p)
		}
	}
	if v.Rate < 10 || v.Rate > 5000 {
		bad("vuln_scan.rate 必須介於 10 與 5000")
	}
	if v.SNMPFile != "" && !filepath.IsAbs(v.SNMPFile) {
		bad("vuln_scan.snmp_community_file 必須是絕對路徑")
	}
	for _, u := range append([]string{v.DB.URL}, v.DB.Backups...) {
		if !strings.Contains(u, "{name}") {
			bad("vuln_scan.db 的網址 %q 必須包含 {name}", u)
		}
	}
	if err := checkHTTPS(v.DB.URL); err != nil {
		bad("vuln_scan.db.url %v", err)
	}
	checkBackups(bad, "vuln_scan.db", v.DB.URL, v.DB.Backups)
}

// isLoopback 判斷 host:port 是否指向本機。只接受 IP，避免名稱解析遭竄改後把密碼送到別處。
func isLoopback(hostport string) bool {
	ap, err := netip.ParseAddrPort(hostport)
	return err == nil && ap.Addr().IsLoopback() && ap.Port() != 0
}

// validateDNSFilter 檢查 AdGuard Home 連線設定。
func (c *Config) validateDNSFilter(bad func(string, ...any)) {
	d := c.DNSFilter
	if !d.Enabled {
		return
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Scheme != "http" || !isLoopback(u.Host) || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
		bad("dns_filter.url 必須是本機位址，例如 http://127.0.0.1:3000（連線未加密，不可指向其他主機）")
	}
	if d.User == "" || d.PasswordFile == "" {
		bad("dns_filter 必須填 user 與 password_file")
	}
	if d.Interval < 5*time.Second || d.Interval > time.Hour {
		bad("dns_filter.interval 必須介於 5s 與 1h")
	}
	if d.DNSPort < 1 || d.DNSPort > 65535 {
		bad("dns_filter.dns_port 必須介於 1 與 65535")
	}
}

// validateApps 檢查應用程式控制與 SSL 解密檢查的設定。
func (c *Config) validateApps(bad func(string, ...any)) {
	a, t := c.AppControl, c.TLSInspect
	for name, on := range map[string]bool{"app_control": a.Enabled, "tls_inspect": t.Enabled} {
		if on && (c.Scrub.Mode != "gateway" || !c.Firewall.Enabled) {
			bad("%s 只作用在轉送流量，需要 scrub.mode: gateway 與 firewall.enabled: true", name)
		}
	}
	if a.URL != "" {
		if err := checkHTTPS(a.URL); err != nil {
			bad("app_control.url %v", err)
		}
	}
	checkBackups(bad, "app_control", a.URL, a.Backups)
	if a.Interval < 24*time.Hour {
		bad("app_control.interval 不可少於 24h")
	}
	if t.ListenPort < 1 || t.ListenPort > 65535 || t.MaxConns < 1 || t.MaxConns > 1_000_000 {
		bad("tls_inspect 的連接埠或連線上限不合理")
	}
	if t.ExtraCAFile != "" && !filepath.IsAbs(t.ExtraCAFile) {
		bad("tls_inspect.extra_ca_file 必須是絕對路徑")
	}
}

// fingerprintRE 是以冒號分隔的 SHA-256 指紋。
var fingerprintRE = regexp.MustCompile(`^([0-9a-f]{2}:){31}[0-9a-f]{2}$`)

// validateScrub 檢查清洗設定。
func (c *Config) validateScrub(bad func(string, ...any)) {
	s := c.Scrub
	if s.Mode != "host" && s.Mode != "gateway" {
		bad("scrub.mode 只能是 host 或 gateway")
	}
	if s.Interval < 500*time.Millisecond || s.Interval > time.Minute {
		bad("scrub.interval 必須介於 500ms 與 1m")
	}
	if s.Strikes < 1 {
		bad("scrub.strikes 必須大於 0")
	}
	if s.PerSource.Conns < 0 {
		bad("scrub.per_source.conns 不可為負")
	}
	// nftables 的 limit 運算式上限遠高於此；設界線是為了擋掉單位寫錯。
	if s.PerSource.PPS > 100_000_000 || s.PerSource.SYN > 100_000_000 || s.PerSource.Mbps > 1_000_000 {
		bad("scrub.per_source 數值過大，請確認單位")
	}
	if s.Block.Duration < time.Second || s.Block.MaxDuration < s.Block.Duration {
		bad("scrub.block 時間設定不合理")
	}
	if s.Block.MaxEntries < 1 || s.Block.MaxEntries > 1_000_000 {
		bad("scrub.block.max_entries 必須介於 1 與 1000000")
	}
	for _, p := range s.Allowlist {
		if !p.IsValid() || p.Bits() == 0 {
			bad("scrub.allowlist 不可包含空值或整個網際網路")
		}
	}
}

// checkHTTPS 確認網址是帶主機名稱的 https。
func checkHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("必須是 https 網址，且不可內含帳密")
	}
	return nil
}

// validateFeeds 檢查動態名單設定。
func (c *Config) validateFeeds(bad func(string, ...any)) {
	f := c.Feeds
	if f.MaxEntries < 1 || f.MaxEntries > 1_000_000 {
		bad("feeds.max_entries 必須介於 1 與 1000000")
	}
	seen := map[string]bool{}
	for _, l := range f.IPLists {
		if !nameRE.MatchString(l.Name) || seen[l.Name] {
			bad("feeds.ip_lists 名稱 %q 不合法或重複", l.Name)
		}
		seen[l.Name] = true
		if err := checkHTTPS(l.URL); err != nil {
			bad("feeds.ip_lists[%s].url %v", l.Name, err)
		}
		checkBackups(bad, "feeds.ip_lists["+l.Name+"]", l.URL, l.Backups)
		if l.Interval < time.Hour {
			bad("feeds.ip_lists[%s].interval 不可少於 1h", l.Name)
		}
	}
	if f.KEV.URL != "" {
		if err := checkHTTPS(f.KEV.URL); err != nil {
			bad("feeds.kev.url %v", err)
		}
	}
	checkBackups(bad, "feeds.kev", f.KEV.URL, f.KEV.Backups)
	checkBackups(bad, "feeds.rules", f.Rules.URL, f.Rules.Backups)
	if *f.Geo.Enabled && (!f.Enabled || !c.Firewall.Enabled) {
		bad("feeds.geo 需要同時啟用 feeds 與 firewall")
	}
	for name, g := range map[string]GeoSource{"feeds.geo.country": f.Geo.Country, "feeds.geo.asn": f.Geo.ASN,
		"feeds.resolvers.ipv4": f.Resolvers.IPv4, "feeds.resolvers.ipv6": f.Resolvers.IPv6, "feeds.resolvers.domains": f.Resolvers.Domains} {
		if err := checkHTTPS(g.URL); err != nil {
			bad("%s.url %v", name, err)
		}
		checkBackups(bad, name, g.URL, g.Backups)
		if g.Interval < time.Hour {
			bad("%s.interval 不可少於 1h", name)
		}
	}
	if f.KEV.Interval < time.Hour {
		bad("feeds.kev.interval 不可少於 1h")
	}
	for _, a := range f.KEV.Inventory {
		if strings.TrimSpace(a.Product) == "" {
			bad("feeds.kev.inventory 的 product 不可空白")
		}
	}
	if f.Rules.URL != "" {
		if err := checkHTTPS(f.Rules.URL); err != nil {
			bad("feeds.rules.url %v", err)
		}
		if _, err := ParseRuleKey(f.Rules.PublicKey); err != nil {
			bad("feeds.rules.public_key %v", err)
		}
	}
	if f.Rules.Interval < 5*time.Minute {
		bad("feeds.rules.interval 不可少於 5m")
	}
}

// ParseRuleKey 解析規則包簽章用的 ed25519 公鑰（base64）。
func ParseRuleKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("必須是 base64 編碼的 ed25519 公鑰")
	}
	return b, nil
}

// validateWebFilter 檢查網站過濾設定。
func (c *Config) validateWebFilter(bad func(string, ...any)) {
	w := c.WebFilter
	if !w.Enabled {
		return
	}
	checkListen("web_filter.listen", w.Listen, bad)
	if w.HTTPListen != "" {
		checkListen("web_filter.http_listen", w.HTTPListen, bad)
		if w.HTTPListen == w.Listen {
			bad("web_filter.http_listen 與 web_filter.listen 不可相同")
		}
	}
	if w.Mode != "detect" && w.Mode != "block" {
		bad("web_filter.mode 只能是 detect 或 block")
	}
	if w.Paranoia < 1 || w.Paranoia > 4 {
		bad("web_filter.paranoia 必須介於 1 與 4")
	}
	if w.MaxBodyMB < 1 || w.MaxBodyMB > 1024 || w.MaxConns < 1 || w.RatePerSec <= 0 || w.RateBurst < 1 {
		bad("web_filter 的上限設定不合理")
	}
	if (w.TLSCert == "") != (w.TLSKey == "") {
		bad("web_filter.tls_cert 與 tls_key 必須同時填寫")
	}
	for _, p := range w.TrustedProxies {
		if !p.IsValid() || p.Bits() == 0 {
			bad("web_filter.trusted_proxies 不可包含空值或整個網際網路")
		}
	}
	seen := map[string]bool{}
	for _, s := range w.Sites {
		if len(s.Hosts) == 0 {
			bad("web_filter.sites 的 hosts 不可空白")
		}
		for _, h := range s.Hosts {
			if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, "/: ") || seen[h] {
				bad("web_filter.sites 網域 %q 不合法或重複（請用小寫、不含連接埠）", h)
			}
			seen[h] = true
		}
		u, err := url.Parse(s.Upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			bad("web_filter.sites 的 upstream %q 必須是 http 或 https 網址", s.Upstream)
		}
	}
}

// dnsNameRE 是可以申請公開憑證的完整網域名稱。
var dnsNameRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// IsDNSName 判斷是否為完整的小寫網域名稱；IP、萬用字元與單一主機名稱都不算。
func IsDNSName(h string) bool { return len(h) <= 253 && dnsNameRE.MatchString(h) }

// emailRE 只做基本檢查，真正的判斷由憑證機構負責。
var emailRE = regexp.MustCompile(`^[^\s@:?,]+@[^\s@:?,]+\.[^\s@:?,]+$`)

// validateACME 檢查自動憑證的設定。
func (c *Config) validateACME(bad func(string, ...any)) {
	a := c.ACME
	for name, h := range map[string]string{"admin.acme_host": c.Admin.ACMEHost, "bastion.web.acme_host": c.Bastion.Web.ACMEHost} {
		if h == "" {
			continue
		}
		if !a.Enabled {
			bad("%s 需要先啟用 acme", name)
		}
		if !IsDNSName(h) {
			bad("%s %q 必須是完整的小寫網域名稱", name, h)
		}
	}
	if !a.Enabled {
		return
	}
	if !a.AgreeTOS {
		bad("acme.agree_tos 必須為 true，代表你同意憑證機構的服務條款")
	}
	if a.Email != "" && !emailRE.MatchString(a.Email) {
		bad("acme.email %q 格式不正確", a.Email)
	}
	checkListen("acme.http_listen", a.HTTPListen, bad)
	if len(a.CAs) > maxCAs {
		bad("acme.cas 最多 %d 個", maxCAs)
	}
	if a.Staging && a.CAs[0].URL != letsEncryptStaging {
		bad("acme.staging 不可和 acme.cas 同時使用")
	}
	seen := map[string]bool{}
	for _, x := range a.CAs {
		if err := checkHTTPS(x.URL); err != nil || seen[x.URL] {
			bad("acme.cas 的 url %q 必須是 https 網址，且不可重複", x.URL)
		}
		seen[x.URL] = true
		if (x.EABKeyID == "") != (x.EABKeyFile == "") {
			bad("acme.cas 的 eab_kid 與 eab_key_file 必須同時填寫")
		}
		if x.EABKeyFile != "" && !filepath.IsAbs(x.EABKeyFile) {
			bad("acme.cas 的 eab_key_file 必須是絕對路徑")
		}
	}
	if a.CAFile != "" && !filepath.IsAbs(a.CAFile) {
		bad("acme.ca_file 必須是絕對路徑")
	}
	if c.WebFilter.Enabled && a.HTTPListen == c.WebFilter.Listen {
		bad("acme.http_listen 與 web_filter.listen 不可相同")
	}
}

// checkListen 檢查監聽位址格式。
func checkListen(field, addr string, bad func(string, ...any)) {
	if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
		bad("%s %q 格式應為 位址:連接埠", field, addr)
	}
}

// validateBastion 檢查堡壘機設定。
func (c *Config) validateBastion(bad func(string, ...any)) {
	b := c.Bastion
	if !b.Enabled {
		return
	}
	checkListen("bastion.listen", b.Listen, bad)
	if b.MaxSessions < 1 || b.MaxFailures < 1 || b.IdleTimeout < time.Second || b.FailureWindow < time.Second {
		bad("bastion 的上限設定不合理")
	}
	if len(b.Users) == 0 || len(b.Targets) == 0 {
		bad("bastion 至少要有一位使用者與一個目標")
	}
	if b.Web.Enabled {
		checkListen("bastion.web.listen", b.Web.Listen, bad)
		if (b.Web.TLSCert == "") != (b.Web.TLSKey == "") {
			bad("bastion.web.tls_cert 與 tls_key 必須同時填寫")
		}
		if !isLoopback(b.Web.Guacd) {
			bad("bastion.web.guacd 必須是本機位址，例如 127.0.0.1:4822（內容未加密且含密碼）")
		}
	}
	targets := map[string]bool{}
	for _, t := range b.Targets {
		if !nameRE.MatchString(t.Name) || targets[t.Name] {
			bad("bastion.targets 名稱 %q 不合法或重複", t.Name)
		}
		targets[t.Name] = true
		checkListen("bastion.targets["+t.Name+"].address", t.Address, bad)
		switch t.Protocol {
		case "ssh":
			if t.User == "" || t.KeyFile == "" {
				bad("bastion.targets[%s] 使用 ssh 時必須填 user 與 key_file", t.Name)
			}
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey)); err != nil {
				bad("bastion.targets[%s].host_key 必填，請填目標主機的公鑰以防中間人攻擊", t.Name)
			}
		case "rdp":
			if !fingerprintRE.MatchString(t.CertFingerprint) && !(t.AllowForward && !b.Web.Enabled) {
				bad("bastion.targets[%s].cert_fingerprint 必填，請填目標憑證的 SHA-256 指紋以防中間人攻擊", t.Name)
			}
			if t.Security != "nla" && t.Security != "tls" {
				bad("bastion.targets[%s].security 只能是 nla 或 tls", t.Name)
			}
			if t.PasswordFile != "" && t.User == "" {
				bad("bastion.targets[%s] 填了 password_file 時也必須填 user", t.Name)
			}
			if !b.Web.Enabled && !t.AllowForward {
				bad("bastion.targets[%s] 是 RDP 主機，必須啟用 bastion.web", t.Name)
			}
		case "tcp":
		default:
			bad("bastion.targets[%s].protocol 只能是 ssh、rdp 或 tcp", t.Name)
		}
	}
	users := map[string]bool{}
	for _, u := range b.Users {
		if !nameRE.MatchString(u.Name) || users[u.Name] {
			bad("bastion.users 名稱 %q 不合法或重複", u.Name)
		}
		users[u.Name] = true
		if len(u.AuthorizedKeys) == 0 && u.PasswordHash == "" {
			bad("bastion.users[%s] 必須有公鑰（SSH）或 password_hash（RDP 網頁入口）", u.Name)
		}
		if u.PasswordHash != "" {
			if err := authn.CheckHashFormat(u.PasswordHash); err != nil {
				bad("bastion.users[%s].password_hash %v", u.Name, err)
			}
			if u.TOTPSecret == "" {
				bad("bastion.users[%s] 使用網頁入口時必須填 totp_secret", u.Name)
			}
		}
		for _, k := range u.AuthorizedKeys {
			if _, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(k)); err != nil || len(opts) > 0 {
				bad("bastion.users[%s] 的公鑰無法解析，或帶有不支援的選項", u.Name)
			}
		}
		if u.TOTPSecret != "" || *b.RequireTOTP {
			if _, err := authn.DecodeTOTPSecret(u.TOTPSecret); err != nil {
				bad("bastion.users[%s].totp_secret %v", u.Name, err)
			}
		}
		for _, t := range u.Targets {
			if t != "*" && !targets[t] {
				bad("bastion.users[%s] 指到不存在的目標 %q", u.Name, t)
			}
		}
	}
}

// validateAdmin 檢查管理介面設定。
func (c *Config) validateAdmin(bad func(string, ...any)) {
	a := c.Admin
	if !a.Enabled {
		return
	}
	checkListen("admin.listen", a.Listen, bad)
	if (a.TLSCert == "") != (a.TLSKey == "") {
		bad("admin.tls_cert 與 tls_key 必須同時填寫")
	}
	if len(a.Users) == 0 {
		bad("admin.users 至少要有一位使用者")
	}
	seen := map[string]bool{}
	for _, u := range a.Users {
		if !nameRE.MatchString(u.Name) || seen[u.Name] {
			bad("admin.users 名稱 %q 不合法或重複", u.Name)
		}
		seen[u.Name] = true
		if err := authn.CheckHashFormat(u.PasswordHash); err != nil {
			bad("admin.users[%s].password_hash %v", u.Name, err)
		}
		if _, err := authn.DecodeTOTPSecret(u.TOTPSecret); err != nil {
			bad("admin.users[%s].totp_secret %v", u.Name, err)
		}
		if u.Role != "admin" && u.Role != "analyst" && u.Role != "viewer" {
			bad("admin.users[%s].role 只能是 admin、analyst 或 viewer", u.Name)
		}
	}
}
