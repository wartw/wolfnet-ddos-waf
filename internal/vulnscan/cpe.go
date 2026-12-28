package vulnscan

import (
	"cmp"
	"slices"
	"strings"
)

// 產品代號。Service.Product 使用這些值，對應到 NVD 的名稱見 products。
const (
	pOpenSSH = "openssh"
	pIOS     = "cisco-ios"
)

// product 是一項可以比對漏洞的產品。
type product struct {
	Name string   // 顯示名稱
	CPE  []string // NVD 使用的「廠商:產品」；同一產品可能換過名稱
}

// products 是掃描器認得、而且會保留漏洞資料的產品。
// 只保留這些產品的漏洞，資料庫才能維持在數 MB，不必保存 NVD 全部的數十萬筆。
var products = map[string]product{
	pOpenSSH:        {"OpenSSH", []string{"openbsd:openssh"}},
	"dropbear":      {"Dropbear SSH", []string{"dropbear_ssh_project:dropbear_ssh", "matt_johnston:dropbear_ssh_server"}},
	"nginx":         {"nginx", []string{"nginx:nginx", "igor_sysoev:nginx", "f5:nginx", "f5:nginx_open_source"}},
	"apache":        {"Apache HTTP Server", []string{"apache:http_server"}},
	"tomcat":        {"Apache Tomcat", []string{"apache:tomcat"}},
	"lighttpd":      {"lighttpd", []string{"lighttpd:lighttpd"}},
	"boa":           {"Boa", []string{"boa:boa"}},
	"goahead":       {"GoAhead", []string{"embedthis:goahead"}},
	"mini_httpd":    {"mini_httpd", []string{"acme:mini_httpd", "acme:mini-httpd"}},
	"thttpd":        {"thttpd", []string{"acme:thttpd"}},
	"rompager":      {"RomPager", []string{"allegrosoft:rompager"}},
	"jetty":         {"Jetty", []string{"eclipse:jetty", "mortbay:jetty"}},
	"webmin":        {"Webmin", []string{"webmin:webmin"}},
	"squid":         {"Squid", []string{"squid-cache:squid"}},
	"php":           {"PHP", []string{"php:php"}},
	"openssl":       {"OpenSSL", []string{"openssl:openssl"}},
	"jenkins":       {"Jenkins", []string{"jenkins:jenkins"}},
	"grafana":       {"Grafana", []string{"grafana:grafana"}},
	"confluence":    {"Confluence", []string{"atlassian:confluence_server", "atlassian:confluence_data_center"}},
	"nexus":         {"Nexus Repository", []string{"sonatype:nexus_repository_manager", "sonatype:nexus"}},
	"wordpress":     {"WordPress", []string{"wordpress:wordpress"}},
	"elasticsearch": {"Elasticsearch", []string{"elastic:elasticsearch", "elasticsearch:elasticsearch"}},
	"kibana":        {"Kibana", []string{"elastic:kibana"}},
	"docker":        {"Docker Engine", []string{"docker:docker", "docker:engine", "mobyproject:moby"}},
	"kubernetes":    {"Kubernetes", []string{"kubernetes:kubernetes"}},
	"etcd":          {"etcd", []string{"etcd:etcd", "redhat:etcd"}},
	"redis":         {"Redis", []string{"redis:redis", "redislabs:redis"}},
	"valkey":        {"Valkey", []string{"lfprojects:valkey"}},
	"memcached":     {"Memcached", []string{"memcached:memcached", "memcachedb:memcached"}},
	"mongodb":       {"MongoDB", []string{"mongodb:mongodb"}},
	"mysql":         {"MySQL", []string{"oracle:mysql", "oracle:mysql_server", "mysql:mysql"}},
	"mariadb":       {"MariaDB", []string{"mariadb:mariadb"}},
	"vsftpd":        {"vsftpd", []string{"vsftpd_project:vsftpd", "beasts:vsftpd"}},
	"proftpd":       {"ProFTPD", []string{"proftpd:proftpd", "proftpd_project:proftpd"}},
	"pureftpd":      {"Pure-FTPd", []string{"pureftpd:pure-ftpd"}},
	"filezilla":     {"FileZilla Server", []string{"filezilla-project:filezilla_server"}},
	"exim":          {"Exim", []string{"exim:exim"}},
	"sendmail":      {"Sendmail", []string{"sendmail:sendmail"}},
	"bind":          {"BIND", []string{"isc:bind"}},
	"dnsmasq":       {"dnsmasq", []string{"thekelleys:dnsmasq"}},
	"unbound":       {"Unbound", []string{"nlnetlabs:unbound"}},
	"routeros":      {"MikroTik RouterOS", []string{"mikrotik:routeros"}},
	pIOS:            {"Cisco IOS", []string{"cisco:ios"}},
	"cisco-iosxe":   {"Cisco IOS XE", []string{"cisco:ios_xe"}},
	"cisco-nxos":    {"Cisco NX-OS", []string{"cisco:nx-os"}},
	"cisco-asa":     {"Cisco ASA", []string{"cisco:adaptive_security_appliance_software"}},
	"fortios":       {"FortiOS", []string{"fortinet:fortios"}},
	"junos":         {"Juniper Junos", []string{"juniper:junos"}},
	"panos":         {"Palo Alto PAN-OS", []string{"paloaltonetworks:pan-os"}},
	"dsm":           {"Synology DSM", []string{"synology:diskstation_manager"}},
	"eos":           {"Arista EOS", []string{"arista:eos"}},
	"openwrt":       {"OpenWrt", []string{"openwrt:openwrt"}},
}

// byCPE 由 NVD 的名稱反查產品代號。
var byCPE = func() map[string]string {
	m := map[string]string{}
	for id, p := range products {
		for _, c := range p.CPE {
			m[c] = id
		}
	}
	return m
}()

// splitCPE 拆開 cpe:2.3 字串並還原跳脫字元；欄位數不對時回傳 nil。
func splitCPE(s string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	if out = append(out, b.String()); len(out) != 13 {
		return nil
	}
	return out
}

// tokens 把版本拆成數字段與文字段，其他符號只當分隔。例如 9.8(4)15 與 9.8.4.15 相同。
func tokens(v string) []string {
	var out []string
	start, kind := 0, byte(0)
	flush := func(i int) {
		if kind != 0 {
			out = append(out, v[start:i])
		}
	}
	v = strings.ToLower(v)
	for i := 0; i < len(v); i++ {
		k := byte(0)
		switch c := v[i]; {
		case c >= '0' && c <= '9':
			k = '0'
		case c >= 'a' && c <= 'z':
			k = 'a'
		}
		if k != kind || k == 0 {
			flush(i)
			start, kind = i, k
		}
	}
	flush(len(v))
	return out
}

// preRelease 是代表「正式版之前」的字樣。
var preRelease = []string{"alpha", "beta", "a", "b", "rc", "pre", "dev", "preview", "snapshot", "m"}

// weigh 判斷多出來的一段讓版本變新還是變舊；例如 1.0rc1 早於 1.0，1.0.2k 晚於 1.0.2。
func weigh(rest []string) int {
	for _, t := range rest {
		if t[0] >= 'a' {
			// 單一字母 a、b 在 OpenSSL 這類版本是修正版，只有後面接數字才視為測試版。
			if slices.Contains(preRelease, t) && (len(t) > 1 || len(rest) > 1) {
				return -1
			}
			return 1
		}
		if strings.Trim(t, "0") != "" {
			return 1
		}
	}
	return 0 // 只差在結尾的 .0，視為相同
}

// compareVersions 比較兩個版本，回傳負數、0 或正數。
func compareVersions(a, b string) int {
	x, y := tokens(a), tokens(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		p, q := x[i], y[i]
		pn, qn := p[0] <= '9', q[0] <= '9'
		switch {
		case pn && qn: // 以長度比較，避免超長數字溢位
			p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0")
			if c := cmp.Or(cmp.Compare(len(p), len(q)), cmp.Compare(p, q)); c != 0 {
				return c
			}
		case pn:
			return -weigh(y[i:])
		case qn:
			return weigh(x[i:])
		default:
			if c := cmp.Compare(p, q); c != 0 {
				return c
			}
		}
	}
	if len(x) > len(y) {
		return weigh(x[len(y):])
	}
	return -weigh(y[len(x):])
}

// Range 是一段受影響的版本。Exact 不為空時只比對該版本。
type Range struct {
	Exact  string `json:"e,omitempty"`
	Update string `json:"u,omitempty"` // 例如 OpenSSH 的 p1；- 代表沒有更新版號
	From   string `json:"f,omitempty"`
	FromEx bool   `json:"fx,omitempty"`
	To     string `json:"t,omitempty"`
	ToEx   bool   `json:"tx,omitempty"`
	Cond   bool   `json:"c,omitempty"` // 還需要特定平台或搭配其他軟體才受影響
}

// splitUpdate 拆出更新版號：OpenSSH 的 9.3p1、Junos 的 20.4R3-S2。
func splitUpdate(prod, v string) (base, update string) {
	v = strings.ToLower(v)
	sep := map[string]string{pOpenSSH: "p", "junos": "r"}[prod]
	if sep != "" {
		if i := strings.Index(v, sep); i > 0 {
			return v[:i], v[i:]
		}
	}
	return v, ""
}

// covers 判斷版本是否落在受影響範圍內。
func (r Range) covers(prod, version string) bool {
	base, update := splitUpdate(prod, version)
	if r.Exact != "" {
		if prod == pIOS { // IOS 的版本含有分支名稱，必須完全相同
			return strings.EqualFold(r.Exact, version)
		}
		if compareVersions(base, r.Exact) != 0 {
			// 有些紀錄把更新版號直接寫在版本欄位
			return update != "" && compareVersions(version, r.Exact) == 0
		}
		switch r.Update {
		case "", "*":
			return true
		case "-":
			return update == ""
		}
		return compareVersions(update, r.Update) == 0
	}
	if prod == pIOS || (r.From == "" && r.To == "") {
		return false // IOS 不同分支無法比較先後；沒有界線的紀錄多半是有爭議的漏洞，不採用
	}
	// 界線沒有寫更新版號時，只比較主要版本；否則 9.3p1 會被當成比 9.3 新。
	against := func(bound string) int {
		if _, u := splitUpdate(prod, bound); u == "" {
			return compareVersions(base, bound)
		}
		return compareVersions(version, bound)
	}
	if r.From != "" {
		if c := against(r.From); c < 0 || (c == 0 && r.FromEx) {
			return false
		}
	}
	if r.To != "" {
		if c := against(r.To); c > 0 || (c == 0 && r.ToEx) {
			return false
		}
	}
	return true
}
