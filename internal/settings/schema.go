package settings

// 欄位的種類。介面依種類決定輸入方式，伺服器依種類檢查與轉換內容。
const (
	Bool     = "bool"
	Int      = "int"
	Text     = "text"
	Duration = "duration"
	Select   = "select"
	Multi    = "multi"    // 可複選的固定選項
	List     = "list"     // 文字清單
	Ifaces   = "ifaces"   // 從本機的網路介面中挑選
	Nets     = "nets"     // IP 或網段清單
	Objects  = "objects"  // 多筆資料，每筆有多個欄位
	Cert     = "cert"     // 憑證與私鑰，一次更換兩個檔案
	File     = "file"     // 公開內容的檔案，例如內部根憑證
	Secret   = "secret"   // 機密內容的檔案，例如金鑰與密碼
	Password = "password" // 登入密碼，只保存雜湊
	TOTP     = "totp"     // 動態驗證碼密鑰，由系統產生
)

// Option 是一個選項。
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Field 是一個可以在介面修改的設定。
type Field struct {
	Key     string   `json:"key"` // 在設定檔中的位置；Objects 內則是單一鍵名
	Label   string   `json:"label"`
	Type    string   `json:"type"`
	Help    string   `json:"help,omitempty"`
	Options []Option `json:"options,omitempty"`
	Min     int      `json:"min,omitempty"`
	Max     int      `json:"max,omitempty"`
	Item    []Field  `json:"item,omitempty"`  // Objects 每筆的欄位；第一個欄位是名稱，不可重複
	KeyFile string   `json:"-"`               // Cert 的私鑰位置
	More    bool     `json:"more,omitempty"`  // 很少需要調整，預設收合
	Guard   bool     `json:"guard,omitempty"` // 改錯可能讓管理者連不進來，套用後必須確認
	Lines   bool     `json:"lines,omitempty"` // Secret 的內容有多行
	Only    string   `json:"only,omitempty"`  // Objects 內只在這些連線方式出現，以逗號分隔
	Check   string   `json:"-"`               // 上傳內容的檢查方式：ca、bundle 或 sshkey
}

// Section 是設定頁的一個區塊。
type Section struct {
	ID     string  `json:"id"`
	Title  string  `json:"title"`
	Help   string  `json:"help,omitempty"`
	Switch string  `json:"switch,omitempty"` // 啟用開關的欄位；關閉時收合其餘內容
	Reauth bool    `json:"reauth,omitempty"` // 修改前必須再輸入一次密碼
	Idle   bool    `json:"-"`                // 功能關閉時，修改其他欄位沒有作用，不需要重新啟動
	Fields []Field `json:"fields"`
}

// source 產生一份線上資料來源的共同欄位。
func source(key, label string) []Field {
	return []Field{
		{Key: key + ".url", Label: label + "：網址", Type: Text, More: true},
		{Key: key + ".backups", Label: label + "：備用網址", Type: List, Help: "每行一個，主要來源失敗時依序改用", More: true},
		{Key: key + ".interval", Label: label + "：更新間隔", Type: Duration, More: true},
	}
}

// join 合併多組欄位。
func join(groups ...[]Field) []Field {
	var out []Field
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// Schema 是所有可在介面修改的設定，順序就是畫面的順序。
//
// 設定檔新增欄位時必須加到這裡，或加到 Hidden 並寫明原因；TestSchemaComplete 會檢查，
// 避免又出現只能登入主機才能修改的設定。
var Schema = []Section{
	{ID: "scrub", Title: "流量清洗", Help: "偵測並封鎖流量異常的來源。", Fields: []Field{
		{Key: "scrub.enabled", Label: "啟用流量偵測", Type: Bool, Guard: true},
		{Key: "scrub.dry_run", Label: "觀察模式：只記錄，不阻擋", Type: Bool, Help: "確認沒有誤判後關閉，防護才會真的生效", Guard: true},
		{Key: "scrub.mode", Label: "防護範圍", Type: Select, Options: []Option{{"host", "只保護這台主機"}, {"gateway", "閘道：取代路由器，保護經過的流量"}}, Help: "NAT、應用程式控制、SSL 解密與 QoS 需要閘道模式", Guard: true},
		{Key: "scrub.allowlist", Label: "永遠不封鎖的來源", Type: Nets, Help: "每行一個。請包含管理用 IP、DNS 伺服器、上游閘道與重要夥伴；攻擊者可能冒用它們的位址誘使系統封鎖", Guard: true},
		{Key: "scrub.per_source.pps", Label: "單一來源：每秒封包數", Type: Int, Max: 100_000_000, Help: "0 代表不檢查", Guard: true},
		{Key: "scrub.per_source.syn_per_sec", Label: "單一來源：每秒新連線", Type: Int, Max: 100_000_000, Help: "0 代表不檢查", Guard: true},
		{Key: "scrub.per_source.mbps", Label: "單一來源：Mbps", Type: Int, Max: 1_000_000, Help: "0 代表不檢查", Guard: true},
		{Key: "scrub.per_source.conns", Label: "單一來源：同時連線數", Type: Int, Max: 10_000_000, Help: "0 代表不檢查", Guard: true},
		{Key: "scrub.total_pps", Label: "整體封包率告警門檻", Type: Int, Max: 2_000_000_000, Help: "0 代表不告警"},
		{Key: "scrub.strikes", Label: "連續超標幾次才封鎖", Type: Int, Min: 1, Max: 1000},
		{Key: "scrub.block.duration", Label: "封鎖時間", Type: Duration, Help: "再犯時每次加倍"},
		{Key: "scrub.block.max_duration", Label: "封鎖時間上限", Type: Duration},
		{Key: "scrub.interval", Label: "偵測間隔", Type: Duration, More: true},
		{Key: "scrub.block.max_entries", Label: "最多封鎖幾筆", Type: Int, Min: 1, Max: 1_000_000, More: true},
	}},
	{ID: "firewall", Title: "防火牆與封包留樣", Help: "規則在「防火牆規則」與「轉發與 NAT」編輯，這裡決定是否啟用。", Fields: []Field{
		{Key: "firewall.enabled", Label: "啟用防火牆、NAT 與規則管理", Type: Bool, Guard: true},
		{Key: "firewall.wan_ifaces", Label: "對外介面", Type: Ifaces, Help: "都不選時，自動採用連往網際網路的介面與多線路設定的線路；其餘介面視為內部", Guard: true},
		{Key: "firewall.wan_protect", Label: "拒絕外部主動連入", Type: Bool, Help: "閘道模式適用。只放行防火牆規則、連接埠轉發、永遠不封鎖的來源，以及已啟用功能需要的連接埠", Guard: true},
		{Key: "firewall.wan_share", Label: "讓內部網路共用對外位址上網（NAT）", Type: Bool, Help: "閘道模式適用。已在多線路設定的線路，以線路自己的 NAT 設定為準", Guard: true},
		{Key: "firewall.sampling", Label: "保留攻擊封包樣本", Type: Bool},
		{Key: "firewall.sample_quota_mb", Label: "樣本空間上限（MB）", Type: Int, Min: 20, Max: 1_000_000},
		{Key: "auto_open.enabled", Label: "啟用功能時自動放行需要的連接埠", Type: Bool},
		{Key: "accel.gpu", Label: "使用 GPU 掃描樣本", Type: Select, Options: []Option{{"auto", "自動：比 CPU 快才使用"}, {"prefer", "優先使用 GPU"}, {"off", "不使用"}}},
	}},
	{ID: "feeds", Title: "動態名單與 CVE", Help: "自動下載惡意 IP、國家與 ASN 資料，以及已遭利用的漏洞清單。", Switch: "feeds.enabled", Fields: join([]Field{
		{Key: "feeds.enabled", Label: "啟用動態名單", Type: Bool},
		{Key: "feeds.geo.enabled", Label: "下載國家與 ASN 資料（每天約 65 MB）", Type: Bool},
		{Key: "feeds.ip_lists", Label: "惡意 IP 名單", Type: Objects, Item: []Field{
			{Key: "name", Label: "名稱", Type: Text, Help: "小寫英文、數字與連字號"},
			{Key: "url", Label: "網址", Type: Text},
			{Key: "backups", Label: "備用網址", Type: List, Help: "每行一個"},
			{Key: "interval", Label: "更新間隔", Type: Duration},
		}},
		{Key: "feeds.kev.inventory", Label: "使用中的產品", Type: Objects, Help: "用來比對哪些 CVE 與你有關", Item: []Field{
			{Key: "product", Label: "產品", Type: Text, Help: "例如 FortiOS"},
			{Key: "vendor", Label: "廠商", Type: Text, Help: "例如 Fortinet"},
		}},
		{Key: "feeds.max_entries", Label: "名單筆數上限", Type: Int, Min: 1, Max: 1_000_000, More: true},
	}, source("feeds.kev", "CVE 清單"), source("feeds.geo.country", "國家資料"), source("feeds.geo.asn", "ASN 資料"),
		source("feeds.resolvers.ipv4", "加密 DNS 名單（IPv4）"), source("feeds.resolvers.ipv6", "加密 DNS 名單（IPv6）"), source("feeds.resolvers.domains", "加密 DNS 名單（網域）"),
		source("feeds.rules", "自訂 CVE 規則"), []Field{
			{Key: "feeds.rules.public_key", Label: "自訂 CVE 規則：簽章公鑰", Type: Text, Help: "使用網址時必填，內容經驗證才會採用", More: true},
			{Key: "feeds.rules.local_file", Check: "bundle", Label: "自訂 CVE 規則：上傳規則包", Type: File, More: true},
		})},
	{ID: "suricata", Title: "封包規則偵測（Suricata）", Fields: []Field{
		{Key: "suricata.eve_file", Label: "Suricata 告警檔的位置", Type: Text, Help: "安裝時會自動填入，通常是 /var/log/suricata/eve.json；留空代表不使用"},
	}},
	{ID: "syslog", Title: "Syslog 接收", Help: "接收防火牆、路由器、Linux、Windows 與 AD 的日誌，用於分析、報表與自動封鎖。", Switch: "syslog.enabled", Fields: []Field{
		{Key: "syslog.enabled", Label: "啟用 Syslog 接收", Type: Bool},
		{Key: "syslog.allow", Label: "可以送日誌的設備", Type: Nets, Help: "必填，每行一個 IP 或網段"},
		{Key: "syslog.udp", Label: "UDP 監聽位址", Type: Text, Help: "例如 :514；三個都留空時使用 UDP 與 TCP 514"},
		{Key: "syslog.tcp", Label: "TCP 監聽位址", Type: Text, Help: "例如 :514"},
		{Key: "syslog.tls", Label: "TLS 監聽位址", Type: Text, Help: "例如 :6514；跨越不信任的網路時請使用"},
		{Key: "syslog.quota_mb", Label: "原始日誌空間上限（MB）", Type: Int, Min: 50, Max: 10_000_000, Help: "超過時刪除最舊的"},
		{Key: "syslog.score", Label: "依日誌中的登入失敗與入侵告警自動封鎖來源", Type: Bool},
		{Key: "syslog.trust_udp", Label: "也採信 UDP 日誌", Type: Bool, Help: "UDP 來源可以偽造，只有設備在受保護的內網時才開啟"},
		{Key: "syslog.ad_sync_accounts", Label: "AD 目錄同步帳號", Type: List, Help: "例如 Entra Connect 的 MSOL_ 帳號；沒列出的會視為竊取密碼"},
		{Key: "syslog.tls_cert", KeyFile: "syslog.tls_key", Label: "TLS 憑證", Type: Cert, Help: "沒有上傳時使用自動產生的憑證", More: true},
		{Key: "syslog.client_ca", Check: "ca", Label: "設備憑證的簽發機構（CA）", Type: File, Help: "上傳後，設備必須出示由它簽發的憑證，僅限 TLS", More: true},
	}},
	{ID: "analysis", Title: "日誌分析與報表", Switch: "analysis.enabled", Fields: []Field{
		{Key: "analysis.enabled", Label: "啟用自動分析", Type: Bool},
		{Key: "analysis.retention_days", Label: "統計保存天數", Type: Int, Min: 7, Max: 3650},
		{Key: "analysis.reports", Label: "自動產生的報表", Type: Multi, Options: []Option{{"daily", "日報"}, {"weekly", "週報"}, {"monthly", "月報"}}},
	}},
	{ID: "vuln_scan", Title: "弱點掃描", Help: "找出自家設備的已知漏洞與危險設定。掃描可能讓老舊設備不穩，請先排除。", Switch: "vuln_scan.enabled", Reauth: true, Fields: join([]Field{
		{Key: "vuln_scan.enabled", Label: "啟用弱點掃描", Type: Bool},
		{Key: "vuln_scan.authorized", Label: "我擁有下列網段的設備，或已取得書面同意", Type: Bool},
		{Key: "vuln_scan.targets", Label: "可以掃描的網段", Type: Nets, Help: "每行一個，IPv4 最大 /16"},
		{Key: "vuln_scan.exclude", Label: "不可掃描的設備", Type: Nets, Help: "每行一個"},
		{Key: "vuln_scan.rate", Label: "每秒最多建立幾個連線", Type: Int, Min: 10, Max: 5000},
		{Key: "vuln_scan.snmp_community_file", Label: "SNMP 社群名稱", Type: Secret, Lines: true, Help: "選填，每行一個，用來讀取設備的系統版本"},
		{Key: "vuln_scan.db.url", Label: "漏洞資料：網址", Type: Text, Help: "{name} 會換成年份", More: true},
		{Key: "vuln_scan.db.backups", Label: "漏洞資料：備用網址", Type: List, More: true},
	})},
	{ID: "edr", Title: "主機偵測（XDR）", Help: "在 Linux 與 Windows 主機安裝代理，偵測入侵跡象並可隔離主機。", Switch: "edr.enabled", Idle: true, Fields: []Field{
		{Key: "edr.enabled", Label: "啟用主機偵測", Type: Bool},
		{Key: "edr.listen", Label: "代理連入的位址", Type: Text, Help: "例如 :9444，受保護的主機必須連得到"},
		{Key: "edr.max_agents", Label: "主機數量上限", Type: Int, Min: 1, Max: 10000, More: true},
	}},
	{ID: "app_control", Title: "應用程式控制", Help: "需要閘道模式。規則在「應用程式控制」頁編輯。", Switch: "app_control.enabled", Fields: join([]Field{
		{Key: "app_control.enabled", Label: "啟用應用程式控制", Type: Bool},
		{Key: "app_control.fail_open", Label: "來不及判定時直接放行", Type: Bool, Help: "預設會捨棄封包，由用戶端重送"},
	}, source("app_control", "應用特徵"))},
	{ID: "tls_inspect", Title: "SSL 解密檢查", Help: "需要閘道模式。範圍與豁免在「SSL 解密檢查」頁編輯。", Switch: "tls_inspect.enabled", Idle: true, Fields: []Field{
		{Key: "tls_inspect.enabled", Label: "啟用 SSL 解密檢查", Type: Bool},
		{Key: "tls_inspect.extra_ca_file", Check: "ca", Label: "內部網站使用的根憑證（CA）", Type: File},
		{Key: "tls_inspect.listen_port", Label: "內部使用的連接埠", Type: Int, Min: 1, Max: 65535, More: true},
		{Key: "tls_inspect.max_conns", Label: "同時連線上限", Type: Int, Min: 1, Max: 1_000_000, More: true},
	}},
	{ID: "web_filter", Title: "網站防護（WAF）", Help: "網站與防護模式在「網站與 WAF」頁編輯。", Switch: "web_filter.enabled", Idle: true, Fields: []Field{
		{Key: "web_filter.enabled", Label: "啟用網站防護", Type: Bool},
		{Key: "web_filter.listen", Label: "HTTPS 監聽位址", Type: Text, Help: "例如 :443"},
		{Key: "web_filter.http_listen", Label: "HTTP 監聽位址", Type: Text, Help: "把訪客轉到 HTTPS，例如 :80；啟用自動憑證時由它負責"},
		{Key: "web_filter.trusted_proxies", Label: "前方的 CDN 或負載平衡器", Type: Nets, Help: "每行一個網段。填入後才會採用它們提供的訪客位址"},
		{Key: "web_filter.rate_per_sec", Label: "單一來源每秒請求上限", Type: Int, Min: 1, Max: 1_000_000},
		{Key: "web_filter.rate_burst", Label: "瞬間請求上限", Type: Int, Min: 1, Max: 10_000_000},
		{Key: "web_filter.max_body_mb", Label: "上傳上限（MB）", Type: Int, Min: 1, Max: 1024},
		{Key: "web_filter.tls_cert", KeyFile: "web_filter.tls_key", Label: "共用憑證", Type: Cert, Help: "選填，沒有個別指定憑證的網址使用這一張", More: true},
		{Key: "web_filter.max_conns", Label: "同時連線上限", Type: Int, Min: 1, Max: 10_000_000, More: true},
	}},
	{ID: "acme", Title: "自動憑證（ACME）", Help: "自動申請與續期 HTTPS 憑證。網域必須指向這台主機，且外部能連到 80 埠。", Switch: "acme.enabled", Idle: true, Fields: []Field{
		{Key: "acme.enabled", Label: "啟用自動憑證", Type: Bool},
		{Key: "acme.agree_tos", Label: "我同意憑證機構的服務條款（https://letsencrypt.org/repository/）", Type: Bool},
		{Key: "acme.email", Label: "聯絡信箱", Type: Text, Help: "選填"},
		{Key: "acme.staging", Label: "使用測試環境", Type: Bool, Help: "憑證不受瀏覽器信任，只用來確認流程；不可與自訂的憑證機構同時使用"},
		{Key: "acme.cas", Label: "憑證機構", Type: Objects, Help: "依序嘗試；沒有填寫時使用 Let's Encrypt", More: true, Item: []Field{
			{Key: "url", Label: "ACME 網址", Type: Text},
			{Key: "eab_kid", Label: "EAB 帳號（Key ID）", Type: Text, Help: "ZeroSSL 等機構需要"},
			{Key: "eab_key_file", Label: "EAB 金鑰", Type: Secret},
		}},
		{Key: "acme.http_listen", Label: "驗證用的 HTTP 監聽位址", Type: Text, More: true},
		{Key: "acme.ca_file", Check: "ca", Label: "內部憑證機構的根憑證", Type: File, Help: "使用公司自己的 ACME 伺服器時才需要", More: true},
	}},
	{ID: "bastion", Title: "堡壘機", Help: "集中管理 SSH 與 RDP 登入，並留下操作記錄。啟用時至少要有一位人員與一個目標。", Switch: "bastion.enabled", Idle: true, Reauth: true, Fields: []Field{
		{Key: "bastion.enabled", Label: "啟用堡壘機", Type: Bool},
		{Key: "bastion.targets", Label: "目標主機", Type: Objects, Item: []Field{
			{Key: "name", Label: "名稱", Type: Text, Help: "小寫英文、數字與連字號"},
			{Key: "protocol", Label: "連線方式", Type: Select, Options: []Option{{"ssh", "SSH"}, {"rdp", "RDP"}, {"tcp", "只做加密轉送"}}},
			{Key: "address", Label: "位址與連接埠", Type: Text, Help: "例如 10.0.0.11:22"},
			{Key: "user", Label: "登入目標的帳號", Type: Text, Only: "ssh,rdp"},
			{Key: "key_file", Check: "sshkey", Label: "登入目標的 SSH 私鑰", Type: Secret, Lines: true, Only: "ssh", Help: "不可有密碼保護"},
			{Key: "host_key", Label: "目標的 SSH 主機公鑰", Type: Text, Only: "ssh", Help: "防止連到假的主機"},
			{Key: "cert_fingerprint", Label: "目標的 RDP 憑證指紋", Type: Text, Only: "rdp", Help: "防止連到假的主機"},
			{Key: "password_file", Label: "登入目標的密碼", Type: Secret, Only: "rdp", Help: "沒有填寫時由使用者自行輸入"},
			{Key: "domain", Label: "Windows 網域", Type: Text, Only: "rdp"},
			{Key: "security", Label: "RDP 安全模式", Type: Select, Only: "rdp", Options: []Option{{"nla", "NLA（建議）"}, {"tls", "TLS"}}},
			{Key: "allow_clipboard", Label: "允許剪貼簿", Type: Bool, Only: "rdp"},
			{Key: "allow_forward", Label: "允許連接埠轉送", Type: Bool, Only: "ssh,rdp", Help: "轉送的內容不會錄影"},
		}},
		{Key: "bastion.users", Label: "人員", Type: Objects, Item: []Field{
			{Key: "name", Label: "帳號", Type: Text, Help: "小寫英文、數字與連字號"},
			{Key: "authorized_keys", Label: "SSH 公鑰", Type: List, Help: "每行一把，用於 SSH 登入"},
			{Key: "password_hash", Label: "密碼", Type: Password, Help: "用於 RDP 網頁入口"},
			{Key: "totp_secret", Label: "動態驗證碼", Type: TOTP},
			{Key: "targets", Label: "可以使用的目標", Type: List, Help: "每行一個目標名稱；* 代表全部"},
		}},
		{Key: "bastion.listen", Label: "SSH 監聽位址", Type: Text, Help: "例如 :2222"},
		{Key: "bastion.web.enabled", Label: "啟用 RDP 網頁入口", Type: Bool},
		{Key: "bastion.web.listen", Label: "RDP 入口的監聽位址", Type: Text, Help: "例如 :8444"},
		{Key: "bastion.web.acme_host", Label: "RDP 入口的網域", Type: Text, Help: "選填，填寫後自動申請憑證；需要啟用自動憑證"},
		{Key: "bastion.require_totp", Label: "SSH 登入也要動態驗證碼", Type: Bool},
		{Key: "bastion.record_keys", Label: "記錄鍵盤輸入", Type: Bool, Help: "其中會包含使用者輸入的密碼"},
		{Key: "bastion.idle_timeout", Label: "閒置多久自動中斷", Type: Duration},
		{Key: "bastion.max_sessions", Label: "同時連線上限", Type: Int, Min: 1, Max: 100_000, More: true},
		{Key: "bastion.max_failures", Label: "失敗幾次就鎖定", Type: Int, Min: 1, Max: 1000, More: true},
		{Key: "bastion.failure_window", Label: "計算失敗次數的時間", Type: Duration, More: true},
		{Key: "bastion.web.tls_cert", KeyFile: "bastion.web.tls_key", Label: "RDP 入口的憑證", Type: Cert, Help: "沒有上傳時使用自動產生的憑證", More: true},
		{Key: "bastion.web.guacd", Label: "guacd 的位址", Type: Text, Help: "必須在本機，安裝時自動設定", More: true},
	}},
	{ID: "admin", Title: "管理介面", Help: "帳號在「管理帳號」頁修改，可以登入的來源在「登入限制」頁修改。", Reauth: true, Fields: []Field{
		{Key: "node.name", Label: "顯示名稱", Type: Text, Help: "出現在畫面、報表與通知"},
		{Key: "admin.listen", Label: "監聽位址", Type: Text, Help: "例如 :9443 代表所有介面。改變後請用新的位址重新登入並確認", Guard: true},
		{Key: "admin.acme_host", Label: "管理介面的網域", Type: Text, Help: "選填，填寫後自動申請憑證；需要啟用自動憑證", Guard: true},
		{Key: "admin.tls_cert", KeyFile: "admin.tls_key", Label: "憑證", Type: Cert, Help: "沒有上傳時使用自動產生的憑證", Guard: true},
	}},
}

// Hidden 是不在設定頁出現的設定與原因。結尾有點的代表整個區段。
var Hidden = map[string]string{
	"node.data_dir":       "搬移資料需要停止服務，由安裝程式決定",
	"dns_filter.":         "在 DNS 過濾頁設定",
	"web_filter.mode":     "舊版欄位，只在第一次啟動時匯入；在網站與 WAF 頁設定",
	"web_filter.paranoia": "舊版欄位，同上",
	"web_filter.sites":    "舊版欄位，同上",
	"edr.packages":        "代理安裝檔的位置，由安裝程式決定",
	"admin.enabled":       "關閉後就無法再從介面開啟",
	"admin.users":         "在管理帳號頁設定",
}
