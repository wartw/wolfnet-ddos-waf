package vulnscan

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	bannerWait  = 1500 * time.Millisecond // 等對方主動送出說明的時間
	ioWait      = 4 * time.Second
	serviceWait = 25 * time.Second // 辨識單一服務的總時限
	maxBody     = 64 << 10
)

// prober 對單一設備執行探測。所有連線都經過 dial，統一限制速率。
type prober struct {
	addr      netip.Addr
	dial      func(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error)
	community []string // 要嘗試的 SNMP 社群名稱；前 defaults 個是常見預設值
	defaults  int
	now       time.Time
}

// speaksFirst 以外的服務要等用戶端先說話；這些連接埠直接用 HTTP 或 TLS 詢問，不浪費等待時間。
var clientFirst = map[int]bool{80: true, 443: true, 445: true, 2375: true, 2376: true, 2379: true, 3000: true, 3389: true, 4443: true, 4786: true, 5000: true, 5001: true,
	5555: true, 5601: true, 6379: true, 6443: true, 8000: true, 8006: true, 8080: true, 8081: true, 8443: true, 8888: true, 9200: true, 10000: true, 10250: true, 10443: true, 11211: true, 27017: true}

// tlsFirst 是通常使用 TLS 的連接埠；先試 TLS 可以少一次連線。
var tlsFirst = map[int]bool{443: true, 465: true, 636: true, 853: true, 990: true, 993: true, 995: true, 2376: true, 4443: true, 5001: true, 5986: true, 6443: true, 8006: true, 8443: true, 8883: true, 9443: true, 10250: true, 10443: true}

// names 是連接埠的慣用名稱，無法辨識服務時使用。
var names = map[int]string{53: "dns", 88: "kerberos", 111: "rpcbind", 135: "msrpc", 139: "netbios", 179: "bgp", 389: "ldap", 445: "smb", 502: "modbus", 515: "lpd", 554: "rtsp", 631: "ipp", 636: "ldaps",
	1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 3260: "iscsi", 3389: "rdp", 5060: "sip", 5432: "postgresql", 5900: "vnc", 5985: "winrm", 8291: "winbox", 8728: "routeros-api", 9100: "printer", 9092: "kafka"}

// ask 建立連線、送出 msg，並讀取一段回應。
func (p *prober) ask(ctx context.Context, port int, msg []byte, size int) ([]byte, error) {
	c, err := p.dial(ctx, "tcp", netip.AddrPortFrom(p.addr, uint16(port)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(ioWait))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	b := make([]byte, size)
	n, err := io.ReadAtLeast(c, b, 1)
	if n > 0 {
		// 回應可能分成幾個封包；短暫等候其餘部分。
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		m, _ := io.ReadFull(c, b[n:])
		return b[:n+m], nil
	}
	return nil, err
}

// service 辨識一個開放的 TCP 連接埠。
func (p *prober) service(ctx context.Context, port int) Service {
	ctx, cancel := context.WithTimeout(ctx, serviceWait)
	defer cancel()
	s := Service{Port: port, Proto: "tcp", Name: cmp.Or(names[port], "unknown")}
	if special := specials[port]; special != nil && special(ctx, p, &s) {
		return s
	}
	if !clientFirst[port] && !tlsFirst[port] {
		if b := p.banner(ctx, port); len(b) > 0 && p.greeting(ctx, &s, b) {
			return s
		}
	}
	order := []bool{false, true}
	if tlsFirst[port] {
		order = []bool{true, false}
	}
	for _, secure := range order {
		if secure {
			if !p.inspectTLS(ctx, &s) {
				continue
			}
			s.TLS = true
		}
		if p.http(ctx, &s, secure) || secure {
			return s
		}
	}
	return s
}

// banner 讀取服務主動送出的說明。
func (p *prober) banner(ctx context.Context, port int) []byte {
	c, err := p.dial(ctx, "tcp", netip.AddrPortFrom(p.addr, uint16(port)))
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(bannerWait))
	b := make([]byte, 2048)
	n, _ := c.Read(b)
	if n > 0 && b[0] == 0xff { // Telnet 先協商選項，登入提示在後面
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		m, _ := io.ReadFull(c, b[n:])
		n += m
	}
	return b[:n]
}

// smtpRE 判斷 220 開頭的說明是不是郵件服務。
var smtpRE = rx(`smtp|\bmail\b|postfix|exim|sendmail`)

// greeting 依主動送出的說明辨識服務；認不出來時回傳 false。
func (p *prober) greeting(ctx context.Context, s *Service, b []byte) bool {
	text := string(b)
	s.Banner = clean(text, maxBanner)
	switch {
	case strings.HasPrefix(text, "SSH-"):
		s.Name, s.Products = "ssh", identify("ssh", s.Banner)
		p.checkSSH(ctx, s)
	case strings.HasPrefix(text, "220") && (s.Port == 25 || s.Port == 587 || (s.Port != 21 && smtpRE.MatchString(text))):
		s.Name, s.Products = "smtp", identify("smtp", s.Banner)
	case strings.HasPrefix(text, "220"):
		s.Name, s.Products = "ftp", identify("ftp", s.Banner)
		p.checkFTP(ctx, s)
	case strings.HasPrefix(text, "+OK"):
		s.Name = "pop3"
	case strings.HasPrefix(text, "* OK"):
		s.Name = "imap"
	case strings.HasPrefix(text, "RFB "):
		s.Name = "vnc"
		p.checkVNC(ctx, s)
	case strings.HasPrefix(text, "@RSYNCD:"):
		s.Name = "rsync"
	case b[0] == 0xff || ((s.Port == 23 || s.Port == 2323) && len(bytes.TrimSpace(b)) > 0):
		s.Name, s.Banner = "telnet", clean(telnetText(b), maxBanner)
		s.Products = identify("telnet", s.Banner)
		s.add(fTelnet)
	case len(b) > 6 && b[3] == 0 && b[4] == 10: // MySQL 的交握封包，第 5 個位元組是協定版本
		v, _, _ := strings.Cut(text[5:], "\x00")
		s.Name, s.Banner = "mysql", clean(v, maxBanner)
		s.Products = mysqlProduct(s.Banner)
	case len(b) > 6 && b[3] == 0 && b[4] == 0xff: // 拒絕這個來源連線，但仍可確認是 MySQL
		s.Name, s.Banner = "mysql", clean(text[7:], maxBanner)
	default:
		return false
	}
	return true
}

// mysqlRE 取出版本，MariaDB 會在前面加上相容用的 5.5.5-。
var mysqlRE = regexp.MustCompile(`^(?:5\.5\.5-)?(\d+\.\d+\.\d+)`)

// mysqlProduct 區分 MySQL 與 MariaDB。
func mysqlProduct(v string) []Product {
	g := mysqlRE.FindStringSubmatch(v)
	if g == nil {
		return nil
	}
	id := "mysql"
	if strings.Contains(strings.ToLower(v), "mariadb") {
		id = "mariadb"
	}
	return []Product{{ID: id, Name: products[id].Name, Version: g[1], Distro: distroRE.MatchString(v)}}
}

// telnetText 移除 Telnet 的協商指令，只留文字。
func telnetText(b []byte) string {
	var out []byte
	for i := 0; i < len(b); i++ {
		if b[i] != 0xff {
			out = append(out, b[i])
			continue
		}
		i++
		if i < len(b) && b[i] == 0xfa { // 子協商，直到 IAC SE
			if j := bytes.Index(b[i:], []byte{0xff, 0xf0}); j >= 0 {
				i += j + 1
				continue
			}
			break
		}
		if i < len(b) && b[i] >= 0xfb {
			i++
		}
	}
	return string(out)
}

// http 以 HTTP 詢問服務；對方不是 HTTP 時回傳 false。
func (p *prober) http(ctx context.Context, s *Service, secure bool) bool {
	head, body, code, err := p.get(ctx, s.Port, secure, "/")
	if err != nil {
		if strings.Contains(err.Error(), "malformed HTTP") && redis(ctx, p, s) { // 有回應但不是 HTTP，可能是開在其他連接埠的 Redis
			return true
		}
		return false
	}
	if !secure && code == http.StatusBadRequest && bytes.Contains(bytes.ToLower(body), []byte("https")) {
		return false // 這個連接埠要用 HTTPS
	}
	s.Name = "http"
	if secure {
		s.Name = "https"
	}
	text := headerText(head)
	s.Products = identify("http", text)
	for _, x := range identify("page", string(body)) {
		s.Products = addProduct(s.Products, x)
	}
	s.Banner = clean(cmp.Or(title(body), head.Get("Server")), maxBanner)
	p.apis(ctx, s, secure, body)
	// 許多伺服器只在錯誤頁面顯示版本。
	if _, page, _, err := p.get(ctx, s.Port, secure, "/scrubd-version-check"); err == nil {
		for _, x := range identify("page", string(page)) {
			s.Products = addProduct(s.Products, x)
		}
	}
	if !secure {
		basic := strings.HasPrefix(strings.ToLower(head.Get("WWW-Authenticate")), "basic")
		if basic || passwordRE.Match(body) {
			s.add(fPlainLogin)
		}
	}
	return true
}

var (
	titleRE    = rx(`<title[^>]*>([^<]{1,200})`)
	passwordRE = rx(`<input[^>]+type=["']?password`)
)

// title 取出網頁標題。
func title(body []byte) string {
	if g := titleRE.FindSubmatch(body); g != nil {
		return string(g[1])
	}
	return ""
}

// headerText 把用來辨識的標頭整理成一行一個，名稱為小寫。
func headerText(h http.Header) string {
	var b strings.Builder
	for _, k := range []string{"Server", "X-Powered-By", "X-Jenkins", "Kbn-Version", "Via"} {
		for _, v := range h.Values(k) {
			b.WriteString(strings.ToLower(k) + ": " + clean(v, 300) + "\n")
		}
	}
	return b.String()
}

// get 取得一個網頁。只會連到正在掃描的位址與連接埠：重新導向到其他地方時不跟隨。
func (p *prober) get(ctx context.Context, port int, secure bool, path string) (http.Header, []byte, int, error) {
	ap := netip.AddrPortFrom(p.addr, uint16(port))
	tr := &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: ioWait, TLSHandshakeTimeout: ioWait, MaxResponseHeaderBytes: maxBody,
		TLSClientConfig: legacyTLS(0),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := p.dial(ctx, "tcp", ap)
			if err == nil {
				c.SetDeadline(time.Now().Add(2 * ioWait))
			}
			return c, err
		}}
	defer tr.CloseIdleConnections()
	scheme := "http"
	if secure {
		scheme = "https"
	}
	c := http.Client{Transport: tr, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != scheme || r.URL.Host != via[0].URL.Host || len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	host := ap.String()
	if (secure && port == 443) || (!secure && port == 80) {
		host = strings.TrimSuffix(host, ":"+strconv.Itoa(port)) // 與對方重新導向時使用的寫法一致
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+path, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("User-Agent", "scrubd-vulnscan")
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody)) // 讀到一半中斷時，已收到的部分仍然有用
	return resp.Header, body, resp.StatusCode, nil
}

// legacyTLS 是只供掃描使用的 TLS 設定：接受任何憑證與舊演算法，才能檢查設定不安全的設備。
// 這裡不會送出任何機密，因此不驗證對方身分沒有風險。limit 為 0 代表不限制版本。
func legacyTLS(limit uint16) *tls.Config {
	var suites []uint16
	for _, c := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		suites = append(suites, c.ID)
	}
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: limit, CipherSuites: suites}
}

// handshake 完成一次 TLS 交握。
func (p *prober) handshake(ctx context.Context, port int, conf *tls.Config) (tls.ConnectionState, error) {
	c, err := p.dial(ctx, "tcp", netip.AddrPortFrom(p.addr, uint16(port)))
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(ioWait))
	t := tls.Client(c, conf)
	err = t.HandshakeContext(ctx)
	return t.ConnectionState(), err
}

// apis 向特定產品的公開介面詢問版本，並確認是否不需登入就能使用。只使用唯讀的查詢。
func (p *prober) apis(ctx context.Context, s *Service, secure bool, body []byte) {
	ask := func(path string) ([]byte, bool) {
		_, b, code, err := p.get(ctx, s.Port, secure, path)
		return b, err == nil && code == http.StatusOK
	}
	found := func(id, version string) {
		s.Products = addProduct(s.Products, Product{ID: id, Name: products[id].Name, Version: clean(strings.TrimPrefix(version, "v"), 40)})
	}
	if v := field(body, "lucene_version"); v != "" {
		s.Name = "elasticsearch"
		if !bytes.Contains(body, []byte(`"opensearch"`)) {
			found("elasticsearch", field(body, "number"))
		}
		s.add(fElastic)
		return
	}
	switch s.Port {
	case 2375, 2376:
		if b, ok := ask("/version"); ok && field(b, "ApiVersion") != "" {
			s.Name = "docker"
			found("docker", field(b, "Version"))
			s.add(fDocker)
		}
	case 2379:
		if b, ok := ask("/version"); ok && field(b, "etcdserver") != "" {
			s.Name = "etcd"
			found("etcd", field(b, "etcdserver"))
			if b, ok := ask("/v2/keys"); ok && field(b, "action") != "" {
				s.add(fEtcd)
			}
		}
	case 6443, 8443:
		if b, ok := ask("/version"); ok && strings.HasPrefix(field(b, "gitVersion"), "v") {
			s.Name = "kubernetes"
			v, _, _ := strings.Cut(field(b, "gitVersion"), "+")
			found("kubernetes", v)
		}
	case 10250:
		if b, ok := ask("/pods"); ok && field(b, "kind") == "PodList" {
			s.Name = "kubelet"
			s.add(fKubelet)
		}
	}
	if slices.ContainsFunc(s.Products, func(x Product) bool { return x.ID == "grafana" }) {
		if b, ok := ask("/api/health"); ok {
			found("grafana", field(b, "version"))
		}
	}
}

// field 從 JSON 文字中取出第一個同名的字串欄位。只用於辨識，不需要完整解析。
func field(b []byte, name string) string {
	i := bytes.Index(b, []byte(`"`+name+`"`))
	if i < 0 {
		return ""
	}
	r := bytes.TrimLeft(b[i+len(name)+2:], " \r\n\t:")
	if len(r) == 0 || r[0] != '"' {
		return ""
	}
	v, _, ok := bytes.Cut(r[1:], []byte(`"`))
	if !ok || len(v) > 200 {
		return ""
	}
	return string(v)
}

// specials 是需要專用詢問方式的連接埠；回傳 false 時改用一般辨識。
var specials = map[int]func(context.Context, *prober, *Service) bool{
	445: smb, 3389: rdp, 4786: smartInstall, 5555: adb, 6379: redis, 11211: memcached, 27017: mongo,
}

// redis 確認是否不需密碼就能使用。
func redis(ctx context.Context, p *prober, s *Service) bool {
	b, err := p.ask(ctx, s.Port, []byte("INFO server\r\n"), 4096)
	if err != nil {
		return false
	}
	text := string(b)
	open := strings.Contains(text, "redis_version:")
	if !open && !strings.HasPrefix(text, "-NOAUTH") && !strings.HasPrefix(text, "-DENIED") {
		return false
	}
	s.Name, s.Products = "redis", []Product{{ID: "redis", Name: "Redis"}}
	if open {
		s.Products[0].Version = infoLine(text, "redis_version:")
		if v := infoLine(text, "valkey_version:"); v != "" { // Valkey 會同時回報相容的 Redis 版本
			s.Products = []Product{{ID: "valkey", Name: "Valkey", Version: v}}
		}
		s.add(fRedis)
	}
	return true
}

// infoLine 取出 Redis INFO 中的一個值。
func infoLine(text, key string) string {
	_, v, ok := strings.Cut(text, key)
	if !ok {
		return ""
	}
	v, _, _ = strings.Cut(v, "\r\n")
	return clean(v, 40)
}

// memcached 確認是否可以直接使用。
func memcached(ctx context.Context, p *prober, s *Service) bool {
	b, err := p.ask(ctx, s.Port, []byte("version\r\n"), 256)
	v, ok := strings.CutPrefix(string(b), "VERSION ")
	if err != nil || !ok {
		return false
	}
	s.Name, s.Products = "memcached", []Product{{ID: "memcached", Name: "Memcached", Version: clean(v, 40)}}
	s.add(fMemcached)
	return true
}

// bson 組出只有一個整數欄位與資料庫名稱的命令。
func bson(cmd string) []byte {
	body := append([]byte{0x10}, cmd+"\x00\x01\x00\x00\x00"...)
	body = append(body, "\x02$db\x00\x06\x00\x00\x00admin\x00\x00"...)
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(body)+4)), body...)
}

// mongoCmd 以 OP_MSG 執行一個唯讀命令。
func (p *prober) mongoCmd(ctx context.Context, port int, cmd string) string {
	doc := bson(cmd)
	msg := binary.LittleEndian.AppendUint32(nil, uint32(21+len(doc)))
	for _, v := range []uint32{1, 0, 2013, 0} { // 編號、回應編號、OP_MSG、旗標
		msg = binary.LittleEndian.AppendUint32(msg, v)
	}
	b, err := p.ask(ctx, port, append(append(msg, 0), doc...), 16<<10)
	if err != nil {
		return ""
	}
	return string(b)
}

// mongoRE 取出 BSON 中的 version 字串欄位。
var mongoRE = regexp.MustCompile(`(?s)\x02version\x00.{4}(\d[0-9a-z.-]*)\x00`)

// mongo 確認是否不需登入就能列出資料庫。
func mongo(ctx context.Context, p *prober, s *Service) bool {
	info := p.mongoCmd(ctx, s.Port, "buildInfo")
	g := mongoRE.FindStringSubmatch(info)
	if g == nil && !strings.Contains(info, "\x01ok\x00") {
		return false
	}
	s.Name, s.Products = "mongodb", []Product{{ID: "mongodb", Name: "MongoDB"}}
	if g != nil {
		s.Products[0].Version = clean(g[1], 40)
	}
	if list := p.mongoCmd(ctx, s.Port, "listDatabases"); strings.Contains(list, "\x04databases\x00") {
		s.add(fMongo)
	}
	return true
}

// smb 確認是否仍接受 SMBv1。只提出 SMBv1 的協定名稱，支援的主機才會以 SMBv1 回應。
func smb(ctx context.Context, p *prober, s *Service) bool {
	body := append([]byte("\xffSMB\x72\x00\x00\x00\x00\x18\x01\x28"), make([]byte, 14)...)
	body = append(body, 0xff, 0xfe, 0, 0, 0, 0)
	dialect := "\x02NT LM 0.12\x00"
	body = append(append(body, 0, byte(len(dialect)), 0), dialect...)
	b, err := p.ask(ctx, s.Port, append([]byte{0, 0, 0, byte(len(body))}, body...), 512)
	// 第 37、38 個位元組是選用的協定；0xffff 代表都不接受。
	if err == nil && len(b) > 38 && string(b[4:8]) == "\xffSMB" && !(b[37] == 0xff && b[38] == 0xff) {
		s.add(fSMB1)
	}
	return true
}

// rdp 確認是否允許不經網路層級驗證（NLA）就連線。
func rdp(ctx context.Context, p *prober, s *Service) bool {
	// 只提出傳統 RDP 加密與 TLS，不提出 NLA；要求 NLA 的主機會拒絕。
	b, err := p.ask(ctx, s.Port, []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0}, 64)
	if err != nil || len(b) < 11 || b[0] != 3 || b[5] != 0xd0 {
		return false
	}
	if len(b) < 19 || b[11] == 2 { // 沒有協商資訊的舊版主機，或接受我們提出的方式
		s.add(fRDP)
	}
	return true
}

// smartInstall 以 Cisco 公布的檢查方式確認 Smart Install 是否啟用。
func smartInstall(ctx context.Context, p *prober, s *Service) bool {
	b, err := p.ask(ctx, s.Port, []byte{0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0}, 64)
	if err != nil || !bytes.HasPrefix(b, []byte{0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 8}) {
		return false
	}
	s.Name = "smart-install"
	s.add(fSmartInstall)
	return true
}

// adb 確認 Android 除錯介面是否不需授權。
func adb(ctx context.Context, p *prober, s *Service) bool {
	data := []byte("host::\x00")
	sum := uint32(0)
	for _, c := range data {
		sum += uint32(c)
	}
	var msg []byte
	const cnxn = 0x4e584e43
	magic := uint32(cnxn)
	for _, v := range []uint32{cnxn, 0x01000000, 4096, uint32(len(data)), sum, ^magic} {
		msg = binary.LittleEndian.AppendUint32(msg, v)
	}
	b, err := p.ask(ctx, s.Port, append(msg, data...), 512)
	if err != nil || (!bytes.HasPrefix(b, []byte("CNXN")) && !bytes.HasPrefix(b, []byte("AUTH"))) {
		return false
	}
	s.Name = "adb"
	if b[0] == 'C' {
		s.add(fADB)
	}
	return true
}

// checkVNC 確認是否不需密碼。
func (p *prober) checkVNC(ctx context.Context, s *Service) {
	c, err := p.dial(ctx, "tcp", netip.AddrPortFrom(p.addr, uint16(s.Port)))
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(ioWait))
	b := make([]byte, 12)
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	old := string(b[:11]) == "RFB 003.003"
	if !old {
		copy(b, "RFB 003.008\n")
	}
	if _, err := c.Write(b); err != nil {
		return
	}
	r := bufio.NewReader(c)
	if old { // 舊版由伺服器直接指定驗證方式
		var kind uint32
		if binary.Read(r, binary.BigEndian, &kind) == nil && kind == 1 {
			s.add(fVNC)
		}
		return
	}
	n, err := r.ReadByte()
	if err != nil || n == 0 { // 連線次數過多時，VNC 會暫時拒絕
		s.Unsure = true
		return
	}
	kinds := make([]byte, n)
	if _, err := io.ReadFull(r, kinds); err == nil && bytes.IndexByte(kinds, 1) >= 0 {
		s.add(fVNC)
	}
}

// checkFTP 確認是否允許匿名登入，以及是否支援加密。只登入一次，不讀寫檔案。
func (p *prober) checkFTP(ctx context.Context, s *Service) {
	c, err := p.dial(ctx, "tcp", netip.AddrPortFrom(p.addr, uint16(s.Port)))
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * ioWait))
	r := bufio.NewReader(io.LimitReader(c, 16<<10))
	/* reply 讀取一則完整回應的代碼；多行回應以「代碼加空白」結尾。 */
	reply := func() string {
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return ""
			}
			if len(l) > 3 && l[3] == ' ' && l[0] >= '1' && l[0] <= '5' {
				return l[:3]
			}
		}
	}
	/* send 送出一個指令並取得回應代碼。 */
	send := func(cmd string) string {
		if _, err := io.WriteString(c, cmd+"\r\n"); err != nil {
			return ""
		}
		return reply()
	}
	if reply() != "220" {
		return
	}
	code := send("USER anonymous")
	if code == "331" {
		code = send("PASS scan@example.com")
	}
	if code == "230" {
		s.add(fAnonFTP)
	}
	if c := send("AUTH TLS"); c != "234" && c != "" {
		s.add(fFTP)
	}
}

// udp 送出一個 UDP 詢問並等待回應；沒有回應時重試一次。
func (p *prober) udp(ctx context.Context, port int, msg []byte) []byte {
	c, err := p.dial(ctx, "udp", netip.AddrPortFrom(p.addr, uint16(port)))
	if err != nil {
		return nil
	}
	defer c.Close()
	b := make([]byte, 4096)
	for range 2 {
		c.SetDeadline(time.Now().Add(bannerWait))
		if _, err := c.Write(msg); err != nil {
			return nil
		}
		if n, err := c.Read(b); err == nil {
			return b[:n]
		} else if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() {
			return nil // 對方明確表示沒有這個服務
		}
	}
	return nil
}

// snmp 以社群名稱讀取設備的型號與系統版本。
func (p *prober) snmp(ctx context.Context, h *Host) (Service, bool) {
	s := Service{Port: 161, Proto: "udp", Name: "snmp"}
	found := false
	for i, name := range p.community {
		id := uint16(256 + rand.IntN(32000))
		oids := []string{oidDescr, oidName, oidROS, oidForti, oidPalo, oidDSM}
		vs, err := parseSNMP(p.udp(ctx, 161, snmpGet(name, id, oids...)), id, len(oids))
		if err != nil {
			continue
		}
		if i < p.defaults {
			s.add(fSNMP)
		}
		if found {
			continue
		}
		found = true
		s.Banner = clean(vs[0], maxBanner)
		h.Device, h.Name = s.Banner, clean(vs[1], 100)
		s.Products = identify("snmp", vs[0])
		for j, id := range map[int]string{2: "routeros", 3: "fortios", 4: "panos", 5: "dsm"} {
			if v := versionRE.FindString(vs[j]); v != "" {
				s.Products = addProduct(s.Products, Product{ID: id, Name: products[id].Name, Version: v})
			}
		}
	}
	return s, found
}

// versionRE 從 v7.0.5,build0304 或 DSM 7.0-41890 這類文字中取出版本。
var versionRE = regexp.MustCompile(`\d+(?:\.\d+)+(?:-h\d+)?`)

// dns 詢問 DNS 伺服器的版本，並確認是否替外人遞迴查詢。
func (p *prober) dns(ctx context.Context) (Service, bool) {
	s := Service{Port: 53, Proto: "udp", Name: "dns"}
	id := uint16(rand.IntN(65536))
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("version.bind."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassCHAOS}}}
	msg, err := q.Pack()
	if err != nil {
		return s, false
	}
	var a dnsmessage.Message
	if err := a.Unpack(p.udp(ctx, 53, msg)); err != nil || a.ID != id || !a.Response {
		return s, false
	}
	for _, r := range a.Answers {
		if t, ok := r.Body.(*dnsmessage.TXTResource); ok {
			s.Banner = clean(strings.Join(t.TXT, " "), maxBanner)
		}
	}
	s.Products = dnsProduct(s.Banner)
	return s, true
}

var dnsRE = rx(`^(?:(dnsmasq)-|(unbound) )?(\d+\.\d+(?:\.\d+)?)(\S*)`)

// dnsProduct 由 version.bind 的內容判斷產品；BIND 只會回答版本號本身。
func dnsProduct(v string) []Product {
	g := dnsRE.FindStringSubmatch(v)
	if g == nil {
		return nil
	}
	id := strings.ToLower(cmp.Or(g[1], g[2], "bind"))
	return []Product{{ID: id, Name: products[id].Name, Version: g[3], Distro: distroRE.MatchString(v)}}
}
