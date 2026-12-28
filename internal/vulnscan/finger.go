package vulnscan

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// maxBanner 是保留的服務說明長度。
const maxBanner = 200

// mark 是一條辨識規則。版本取自第一個群組；沒有群組時只辨識產品。
type mark struct {
	id   string // products 的代號；不追蹤漏洞的產品留空並填 name
	name string
	re   *regexp.Regexp
}

// rx 編譯不分大小寫的規則。
func rx(s string) *regexp.Regexp { return regexp.MustCompile(`(?im)` + s) }

// ver 是版本號的共同樣式。
const ver = `(\d+(?:\.\d+)+[a-z0-9]*)`

// marks 依服務種類列出辨識規則；http 比對 Server 等標頭，page 比對網頁內容。
var marks = map[string][]mark{
	"ssh": {
		{pOpenSSH, "", rx(`OpenSSH[_ ](?:for_Windows_)?(\d+\.\d+(?:\.\d+)?(?:p\d+)?)`)},
		{"dropbear", "", rx(`dropbear(?:_(\d[\d.]+))?`)},
		{"", "Cisco SSH", rx(`SSH-[\d.]+-Cisco`)},
		{"routeros", "", rx(`ROSSSH`)},
		{"", "libssh", rx(`libssh[_-]` + ver)},
	},
	"ftp": {
		{"vsftpd", "", rx(`vsFTPd ` + ver)},
		{"proftpd", "", rx(`ProFTPD ` + ver)},
		{"pureftpd", "", rx(`Pure-FTPd`)},
		{"filezilla", "", rx(`FileZilla Server(?: version)? ` + ver)},
		{"routeros", "", rx(`\(MikroTik ` + ver + `\)`)},
		{"", "Microsoft FTP", rx(`Microsoft FTP Service`)},
	},
	"smtp": {
		{"exim", "", rx(`\bExim ` + ver)},
		{"sendmail", "", rx(`\bSendmail ` + ver)},
		{"", "Postfix", rx(`\bPostfix\b`)},
		{"", "Microsoft Exchange", rx(`Microsoft ESMTP MAIL Service`)},
	},
	"telnet": {
		{"routeros", "", rx(`MikroTik v?` + ver)},
	},
	"http": {
		{"nginx", "", rx(`\bnginx/` + ver)},
		{"nginx", "", rx(`^server: nginx\s*$`)},
		{"apache", "", rx(`\bApache/` + ver)},
		{"apache", "", rx(`^server: Apache\s*$`)},
		{"tomcat", "", rx(`Apache[- ]Tomcat/` + ver)},
		{"lighttpd", "", rx(`\blighttpd/` + ver)},
		{"boa", "", rx(`\bBoa/` + ver)},
		{"goahead", "", rx(`\bGoAhead(?:-Webs|-http)?(?:/` + ver + `)?`)},
		{"mini_httpd", "", rx(`\bmini_httpd/` + ver)},
		{"thttpd", "", rx(`\bthttpd/` + ver)},
		{"rompager", "", rx(`\bRomPager/` + ver)},
		{"jetty", "", rx(`\bJetty\(` + ver)},
		{"webmin", "", rx(`\bMiniServ/` + ver)},
		{"squid", "", rx(`\bsquid/` + ver)},
		{"php", "", rx(`\bPHP/` + ver)},
		{"openssl", "", rx(`\bOpenSSL/` + ver)},
		{"jenkins", "", rx(`^x-jenkins: ` + ver)},
		{"nexus", "", rx(`\bNexus/` + ver)},
		{"kibana", "", rx(`^kbn-version: ` + ver)},
		{"", "Microsoft IIS", rx(`\bMicrosoft-IIS/` + ver)},
		{"", "Microsoft HTTPAPI", rx(`\bMicrosoft-HTTPAPI/` + ver)},
		{"", "uHTTPd", rx(`\buhttpd\b`)},
	},
	"page": {
		{"tomcat", "", rx(`<h3>Apache Tomcat/` + ver)},
		{"tomcat", "", rx(`<title>Apache Tomcat/` + ver)},
		{"wordpress", "", rx(`<meta name="generator" content="WordPress ` + ver)},
		{"confluence", "", rx(`<meta name="ajs-version-number" content="` + ver)},
		{"routeros", "", rx(`<title>RouterOS(?: router configuration page)?</title>`)},
		{"routeros", "", rx(`<h1>RouterOS v` + ver)},
		{"grafana", "", rx(`<title>Grafana</title>`)},
		{"", "FortiGate", rx(`<title>FortiGate</title>`)},
	},
	"snmp": {
		{"cisco-iosxe", "", rx(`Cisco IOS[ -]XE Software.{0,300}?Version ([0-9][0-9a-z.()]*)`)},
		{"cisco-iosxe", "", rx(`Cisco IOS Software \[[a-z]+\].{0,200}?Version ([0-9][0-9a-z.()]*)`)},
		{pIOS, "", rx(`Cisco (?:IOS Software|Internetwork Operating System Software).{0,200}?Version ([0-9][0-9a-z.()]*)`)},
		{"cisco-nxos", "", rx(`Cisco NX-OS.{0,200}?Version ([0-9][0-9a-z.()]*)`)},
		{"cisco-asa", "", rx(`Cisco Adaptive Security Appliance Version ([0-9][0-9.()]*)`)},
		{"junos", "", rx(`JUNOS ([0-9]+\.[0-9]+[a-z0-9.-]*)`)},
		{"eos", "", rx(`Arista Networks EOS version ([0-9][0-9a-z.]*)`)},
		{"openwrt", "", rx(`OpenWrt ` + ver)},
		{"routeros", "", rx(`^RouterOS\b`)},
	},
}

// distroRE 找出由 Linux 發行版提供的套件。這些套件會把修補移植回舊版本，版本號因此不能代表是否有漏洞。
var distroRE = rx(`ubuntu|debian|raspbian|\bdeb\d|\+deb|\.el\d|centos|red ?hat|rocky|almalinux|fedora|suse|alpine|freebsd|~(?:focal|jammy|noble|bookworm|bullseye)`)

// identify 依規則找出 text 中的產品，一種產品只留一筆，有版本的優先。
func identify(kind, text string) []Product {
	var out []Product
	distro := distroRE.MatchString(text)
	for _, m := range marks[kind] {
		g := m.re.FindStringSubmatch(text)
		if g == nil {
			continue
		}
		p := Product{ID: m.id, Name: cmp.Or(m.name, products[m.id].Name), Distro: distro}
		if len(g) > 1 {
			p.Version = strings.TrimRight(g[1], ".,-")
		}
		out = addProduct(out, p)
	}
	// IOS XE 的說明同時符合 IOS 的規則，只留較精確的。
	if slices.ContainsFunc(out, func(p Product) bool { return p.ID == "cisco-iosxe" }) {
		out = slices.DeleteFunc(out, func(p Product) bool { return p.ID == pIOS })
	}
	return out
}

// addProduct 加入一項產品；已經有同名產品時，只在新的一筆有版本時補上版本。
func addProduct(list []Product, p Product) []Product {
	for i := range list {
		if list[i].Name == p.Name {
			if list[i].Version == "" {
				list[i] = p
			}
			return list
		}
	}
	return append(list, p)
}
