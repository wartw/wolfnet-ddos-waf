package appctl

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// 本檔只看位元組、不碰網路，所有長度都先檢查再讀取；輸入完全由外部控制，另有模糊測試。

// Result 是辨識出的通訊協定與目標主機。
type Result struct {
	Proto string // 對應到 apps 的代號
	Host  string // TLS 的 SNI 或 HTTP 的 Host；沒有時為空
	Path  string // 只有未加密的 HTTP 或解密後才有
}

// state 是辨識進度。
type state int

const (
	needMore state = iota // 資料不足，再等下一個封包
	matched               // 已辨識
	noMatch               // 資料已足夠，但不符合任何已知協定
)

// maxInspect 是每個方向最多累積的位元組；帶有後量子金鑰的 ClientHello 約 2 KB。
const maxInspect = 16 << 10

// Hello 是 TLS ClientHello 中用得到的內容。
type Hello struct {
	Host string
	ALPN []string
}

// ParseHello 解析 TLS ClientHello，支援分散在多個 TLS 紀錄的情況。
// 內容自相矛盾（例如兩個 SNI）時視為不合法，避免本系統與伺服器各自解讀。
func ParseHello(b []byte) (Hello, state) {
	var h Hello
	var msg []byte
	for {
		if len(b) >= 1 && b[0] != 22 || len(b) >= 2 && b[1] != 3 {
			return h, noMatch
		}
		if len(b) < 5 {
			return h, needMore
		}
		n := int(binary.BigEndian.Uint16(b[3:]))
		if n == 0 || n > 16384 {
			return h, noMatch
		}
		part := b[5:min(5+n, len(b))]
		msg = append(msg, part...)
		if len(msg) > 0 && msg[0] != 1 {
			return h, noMatch
		}
		if len(msg) >= 4 {
			size := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
			if size > maxInspect {
				return h, noMatch
			}
			if len(msg) >= 4+size {
				if !h.parse(msg[4 : 4+size]) {
					return h, noMatch
				}
				return h, matched
			}
		}
		if len(b) < 5+n {
			return h, needMore
		}
		b = b[5+n:]
	}
}

// reader 依序讀取欄位；超出範圍時記下錯誤並回傳空值。
type reader struct {
	b   []byte
	bad bool
}

// take 讀取 n 個位元組。
func (r *reader) take(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// vec 讀取以 size 個位元組表示長度的欄位。
func (r *reader) vec(size int) []byte {
	n := 0
	for _, c := range r.take(size) {
		n = n<<8 | int(c)
	}
	return r.take(n)
}

// parse 解析 ClientHello 本體，格式不合法時回傳 false。
func (h *Hello) parse(b []byte) bool {
	r := &reader{b: b}
	r.take(34) // 版本與亂數
	r.vec(1)   // session id
	r.vec(2)   // 加密套件
	r.vec(1)   // 壓縮方式
	if r.bad {
		return false
	}
	if len(r.b) == 0 {
		return true
	}
	ext := &reader{b: r.vec(2)}
	if r.bad || len(r.b) != 0 {
		return false
	}
	seen := map[uint16]bool{}
	for len(ext.b) > 0 {
		t := ext.take(2)
		data := ext.vec(2)
		if ext.bad {
			return false
		}
		id := binary.BigEndian.Uint16(t)
		if seen[id] {
			return false
		}
		seen[id] = true
		switch id {
		case 0: // server_name
			d := &reader{b: data}
			list := &reader{b: d.vec(2)}
			typ := list.take(1)
			name := list.vec(2)
			if d.bad || list.bad || len(d.b) != 0 || len(list.b) != 0 || typ[0] != 0 {
				return false
			}
			if h.Host = CleanHost(string(name)); h.Host == "" {
				return false
			}
		case 16: // ALPN
			d := &reader{b: data}
			list := &reader{b: d.vec(2)}
			for len(list.b) > 0 && !list.bad {
				h.ALPN = append(h.ALPN, string(list.vec(1)))
			}
			if d.bad || list.bad {
				return false
			}
		}
	}
	return true
}

// Peek 是提供給 SSL 解密模組的介面：done 為 false 代表還要更多資料，ok 為 false 代表不是合法的 TLS。
func Peek(b []byte) (h Hello, done, ok bool) {
	h, st := ParseHello(b)
	if st == needMore && len(b) >= maxInspect+4096 {
		return h, true, false
	}
	return h, st != needMore, st == matched
}

// httpMethods 是會辨識的 HTTP 方法。
var httpMethods = []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "PROPFIND ", "PRI "}

// parseHTTP 解析未加密的 HTTP 請求，取得主機與路徑。
func parseHTTP(b []byte) (Result, state) {
	found, partial := false, false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, []byte(m)) {
			found = true
		} else if len(b) < len(m) && strings.HasPrefix(m, string(b)) {
			partial = true
		}
	}
	if !found {
		if partial {
			return Result{}, needMore
		}
		return Result{}, noMatch
	}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if e := bytes.Index(b, []byte("\n\n")); e >= 0 && (end < 0 || e < end) {
		end = e // 部分伺服器接受只有換行的格式
	}
	if end < 0 {
		return Result{}, needMore
	}
	res := Result{Proto: appHTTP}
	line, rest, _ := bytes.Cut(b[:end], []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 2 {
		return Result{Proto: appHTTP}, matched
	}
	target := f[1]
	if f[0] == "CONNECT" {
		return Result{Proto: "http-proxy", Host: hostOnly(target)}, matched
	}
	if strings.HasPrefix(strings.ToLower(target), "http://") { // 只有連到代理時才會寫完整網址
		if u, err := url.Parse(target); err == nil {
			return Result{Proto: "http-proxy", Host: hostOnly(u.Host), Path: u.Path}, matched
		}
		return Result{Proto: "http-proxy"}, matched
	}
	if u, err := url.ParseRequestURI(target); err == nil {
		res.Path = u.Path
	}
	hosts := 0
	for l := range bytes.SplitSeq(rest, []byte("\n")) {
		k, v, ok := bytes.Cut(l, []byte(":"))
		if ok && strings.EqualFold(strings.TrimSpace(string(k)), "host") {
			hosts++
			res.Host = hostOnly(strings.TrimSpace(string(v)))
		}
	}
	if hosts > 1 { // 兩個 Host 會讓前後兩端各自解讀，視為無法辨識
		return Result{Proto: appUnknown}, matched
	}
	return res, matched
}

// hostOnly 去掉連接埠並正規化；IP 位址不當成網域。
func hostOnly(s string) string {
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.HasSuffix(s, "]") {
		s = s[:i]
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return ""
	}
	return CleanHost(s)
}

// hint 是以開頭位元組辨識的協定。
type hint struct {
	proto, prefix string
}

// clientHints 比對用戶端先送出的內容，serverHints 比對伺服器先送出的內容。
var (
	clientHints = []hint{
		{"ssh", "SSH-"}, {"bittorrent", "\x13BitTorrent protocol"}, {"vnc", "RFB "},
		{"mining", `{"id":1,"method":"mining.`}, {"mining", `{"id": 1, "method": "mining.`},
		{"sip", "INVITE sip:"}, {"sip", "REGISTER sip:"}, {"sip", "OPTIONS sip:"},
		{"postgres", "\x00\x00\x00\x08\x04\xd2\x16\x2f"},
	}
	serverHints = []hint{{"ssh", "SSH-"}, {"vnc", "RFB "}, {"imap", "* OK"}, {"pop3", "+OK"}}
)

// match 以開頭比對；資料太短但目前相符時回傳 needMore。
func match(b []byte, hints []hint) (Result, state) {
	st := noMatch
	for _, h := range hints {
		if bytes.HasPrefix(b, []byte(h.prefix)) {
			return Result{Proto: h.proto}, matched
		}
		if len(b) < len(h.prefix) && strings.HasPrefix(h.prefix, string(b)) {
			st = needMore
		}
	}
	return Result{}, st
}

// classifyTCP 由連線兩端最先送出的內容辨識協定。
func classifyTCP(client, server []byte, port uint16) (Result, state) {
	if len(client) == 0 {
		if len(server) == 0 {
			return Result{}, needMore
		}
		return classifyBanner(server, port)
	}
	if h, st := ParseHello(client); st == matched {
		if slices.Contains(h.ALPN, "dot") { // 用戶端表明要使用 DNS over TLS，不論連到哪個連接埠
			return Result{Proto: appDoH, Host: h.Host}, matched
		}
		return Result{Proto: appTLS, Host: h.Host}, matched
	} else if st == needMore {
		return Result{}, needMore
	}
	if r, st := parseHTTP(client); st != noMatch {
		// OPTIONS 同時是 SIP 的方法，SIP 的目標不會是路徑。
		if !bytes.HasPrefix(client, []byte("OPTIONS sip:")) {
			return r, st
		}
	}
	r, st := match(client, clientHints)
	if st != noMatch {
		return r, st
	}
	if len(client) < 4 && client[0] != 5 {
		if len(server) == 0 {
			return Result{}, needMore
		}
	}
	return classifyBinary(client, port), matched
}

// classifyBanner 辨識伺服器先發話的協定。
func classifyBanner(b []byte, port uint16) (Result, state) {
	r, st := match(b, serverHints)
	if st != noMatch {
		return r, st
	}
	if len(b) < 5 {
		return Result{}, needMore
	}
	if bytes.HasPrefix(b, []byte("220")) && (b[3] == ' ' || b[3] == '-') {
		upper := bytes.ToUpper(b)
		if bytes.Contains(upper, []byte("SMTP")) || port == 25 || port == 587 {
			return Result{Proto: "smtp"}, matched
		}
		return Result{Proto: "ftp"}, matched
	}
	if b[0] == 0xff && b[1] >= 0xfb && b[1] <= 0xfe {
		return Result{Proto: "telnet"}, matched
	}
	if b[3] == 0 && b[4] == 10 { // MySQL 協定版本 10
		return Result{Proto: "mysql"}, matched
	}
	return Result{Proto: appUnknown}, matched
}

// classifyBinary 辨識以二進位標頭開始的協定；不符合任何一種時為無法辨識。
func classifyBinary(b []byte, port uint16) Result {
	n := len(b)
	switch {
	case n >= 7 && b[0] == 3 && b[1] == 0 && int(binary.BigEndian.Uint16(b[2:])) <= n && b[5] == 0xe0:
		return Result{Proto: "rdp"}
	case n >= 8 && b[0] == 0 && (string(b[4:8]) == "\xffSMB" || string(b[4:8]) == "\xfeSMB"):
		return Result{Proto: "smb"}
	case n >= 3 && b[0] == 5 && b[1] > 0 && n == 2+int(b[1]), n >= 9 && b[0] == 4 && (b[1] == 1 || b[1] == 2) && b[n-1] == 0:
		return Result{Proto: "socks"}
	case n >= 8 && binary.BigEndian.Uint32(b) == uint32(n) && binary.BigEndian.Uint32(b[4:]) == 0x30000:
		return Result{Proto: "postgres"}
	case n >= 3 && int(binary.BigEndian.Uint16(b)) == n-2 && (b[2]>>3 == 7 || b[2]>>3 == 10):
		return Result{Proto: "openvpn"}
	case n >= 14 && int(binary.BigEndian.Uint16(b)) == n-2 && isDNS(b[2:]):
		return Result{Proto: "dns", Host: dnsName(b[2:])}
	case n >= 10 && b[0] == 0x10 && (bytes.Contains(b[:min(n, 12)], []byte("MQTT")) || bytes.Contains(b[:min(n, 12)], []byte("MQIsdp"))):
		return Result{Proto: "mqtt"}
	case bytes.Contains(b[:min(n, 512)], []byte(`"mining.`)) || bytes.Contains(b[:min(n, 512)], []byte(`"method":"login"`)) && bytes.Contains(b, []byte(`"agent"`)):
		return Result{Proto: "mining"}
	case n >= 2 && b[0] == 0xff && b[1] >= 0xfb && b[1] <= 0xfe:
		return Result{Proto: "telnet"}
	}
	return Result{Proto: appUnknown}
}

// isDNS 判斷是否為格式合理的 DNS 查詢或回應。
func isDNS(b []byte) bool {
	if len(b) < 17 {
		return false
	}
	op, qd := b[2]>>3&15, binary.BigEndian.Uint16(b[4:])
	return op <= 5 && qd == 1 && b[3]&0x40 == 0 && dnsName(b) != ""
}

// dnsName 取出第一個查詢的網域。
func dnsName(b []byte) string {
	if len(b) < 13 {
		return ""
	}
	var s strings.Builder
	for p := b[12:]; ; {
		if len(p) == 0 || p[0] > 63 || len(p) < 1+int(p[0]) {
			return ""
		}
		n := int(p[0])
		if n == 0 {
			break
		}
		if s.Len() > 0 {
			s.WriteByte('.')
		}
		s.Write(p[1 : 1+n])
		p = p[1+n:]
	}
	return CleanHost(s.String())
}

// stunCookie 是 STUN 固定的識別值。
const stunCookie = 0x2112a442

// classifyUDP 由單一封包辨識協定。
func classifyUDP(b []byte, port uint16) Result {
	n := len(b)
	switch {
	case n == 0:
		return Result{Proto: appUnknown}
	case port == 53 && isDNS(b), port == 5353 && n >= 12:
		return Result{Proto: "dns"} // DNS 的網域過濾由 DNS 模組負責，這裡只看協定
	case n >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:]) == stunCookie:
		return Result{Proto: "stun"}
	case n >= 7 && b[0]&0xc0 == 0xc0 && binary.BigEndian.Uint32(b[1:]) != 0 && b[5] <= 20:
		return Result{Proto: appQUIC}
	case n == 148 && binary.LittleEndian.Uint32(b) == 1:
		return Result{Proto: "wireguard"}
	case n >= 14 && (b[0] == 0x38 || b[0] == 0x50):
		return Result{Proto: "openvpn"}
	case n >= 13 && b[0] == 22 && b[1] == 0xfe:
		return Result{Proto: "dtls"}
	case port == 123 && n >= 48:
		return Result{Proto: "ntp"}
	case port == 500 && n >= 28, port == 4500 && n >= 32:
		return Result{Proto: "ipsec"}
	case bytes.HasPrefix(b, []byte("d1:ad2:id20:")), bytes.HasPrefix(b, []byte("d1:rd2:id20:")), bytes.HasPrefix(b, []byte("d1:q")):
		return Result{Proto: "bittorrent"}
	case n >= 16 && binary.BigEndian.Uint64(b) == 0x41727101980: // UDP tracker 固定的開頭
		return Result{Proto: "bittorrent"}
	case n == 20 && b[0] == 0x41 && b[1] <= 2: // uTP 的連線要求
		return Result{Proto: "bittorrent"}
	}
	if r, st := match(b, clientHints); st == matched {
		return r
	}
	if isQuery(b) { // 使用其他連接埠的 DNS
		return Result{Proto: "dns"}
	}
	return Result{Proto: appUnknown}
}
