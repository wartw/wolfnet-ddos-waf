package appctl

import (
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/policy"
)

// 本檔讓應用程式控制與 SSL 解密檢查一起執行「強制 DNS」：
// 核心只能用位址與連接埠判斷，這裡補上網站名稱、封包內容與解密後的請求。

// appDoH 是「加密 DNS」的應用代號。
const appDoH = "doh"

// ruleDNS 是強制 DNS 封鎖連線時顯示的規則名稱。
const ruleDNS = "強制 DNS"

// scopeTTL 是介面網段的快取時間；內部網段（尤其是 IPv6）可能隨時改變。
const scopeTTL = time.Minute

// dnsGuard 判斷一條連線是否改用外部 DNS。
type dnsGuard struct {
	p policy.DNSPolicy

	mu     sync.Mutex
	nets   []netip.Prefix // if_in 各介面目前的網段
	expiry time.Time
}

// contains 判斷位址是否在任一網段內。
func contains(ps []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
}

// covers 判斷這條連線是否受強制 DNS 管制。
//
// 封包佇列與代理只看得到位址、看不到進入介面，因此以介面指定範圍時，
// 以私有位址與該介面目前的網段代替。這一層漏掉的來源，核心仍會依介面檢查。
func (g *dnsGuard) covers(src, dst netip.Addr) bool {
	if contains(g.p.ExemptSrc, src) || contains(g.p.ExemptDst, dst) {
		return false
	}
	if contains(g.p.Src, src) {
		return true
	}
	return len(g.p.IfIn) > 0 && (src.IsPrivate() || contains(g.connected(), src))
}

// connected 回傳 if_in 各介面目前的網段。
func (g *dnsGuard) connected() []netip.Prefix {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if now.Before(g.expiry) {
		return g.nets
	}
	g.nets, g.expiry = nil, now.Add(scopeTTL)
	for _, name := range g.p.IfIn {
		i, err := net.InterfaceByName(name)
		if err != nil {
			continue // 介面可能尚未建立，下次再查
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				g.nets = append(g.nets, policy.NormalizePrefix(p))
			}
		}
	}
	return g.nets
}

// SetDNS 換上強制 DNS 設定；只影響之後的新連線。
func (e *Engine) SetDNS(p policy.DNSPolicy) {
	if !p.Enabled {
		e.dns.Store(nil)
		return
	}
	e.dns.Store(&dnsGuard{p: p})
}

// SetResolverHosts 更新外部加密 DNS 的網域，補充內附的清單。
func (e *Engine) SetResolverHosts(hosts []string) {
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		m[h] = struct{}{}
	}
	e.resolvers.Store(&m)
}

// DecideFlow 判定一條連線：先檢查強制 DNS，再依應用規則判定。
func (e *Engine) DecideFlow(src, dst netip.Addr, r Result) Decision {
	g := e.dns.Load()
	if g == nil {
		return e.Decide(src, r)
	}
	site, proto := e.Identify(r)
	evade := r.Proto == "dns" || site == appIndex[appDoH] || proto == appIndex[appDoH]
	if m := e.resolvers.Load(); !evade && m != nil && r.Host != "" {
		_, evade = (*m)[r.Host]
	}
	if evade && g.covers(src, dst) {
		return Decision{app: appIndex[appDoH], Block: true, Rule: ruleDNS}
	}
	return e.Decide(src, r)
}

// ForcesDNS 回報這條連線是否受強制 DNS 管制，供解密後檢查內容。
func (e *Engine) ForcesDNS(src, dst netip.Addr) bool {
	g := e.dns.Load()
	return g != nil && g.covers(src, dst)
}

// IsDoHType 判斷內容類型是否為 DNS over HTTPS。清單以外、自行架設的 DoH 也一定會使用這些類型。
func IsDoHType(v string) bool {
	v = strings.ToLower(v)
	return strings.Contains(v, "application/dns-message") || strings.Contains(v, "application/dns-json") || strings.Contains(v, "application/oblivious-dns-message")
}

// IsDoHRequest 判斷解密後的請求是否為 DNS over HTTPS。
func IsDoHRequest(r *http.Request) bool {
	for _, k := range []string{"Content-Type", "Accept"} {
		if slices.ContainsFunc(r.Header.Values(k), IsDoHType) {
			return true
		}
	}
	for _, v := range r.URL.Query()["dns"] { // GET 形式的查詢內容放在 dns 參數
		if len(v) > 2048 {
			continue
		}
		if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(v, "=")); err == nil && isQuery(b) {
			return true
		}
	}
	return false
}

// IsDNSStream 判斷 TCP 內容的開頭是否為 DNS 查詢，用來找出藏在 TLS 連線內的 DNS。
func IsDNSStream(b []byte) bool {
	return len(b) > 2 && int(binary.BigEndian.Uint16(b)) <= len(b)-2 && isQuery(b[2:2+int(binary.BigEndian.Uint16(b))])
}

// isQuery 嚴格判斷是否為一般的 DNS 查詢：只有一個問題、沒有回答，而且長度完全吻合。
// 它會用在任何連接埠，因此必須比 isDNS 嚴格，避免誤判其他協定。
func isQuery(b []byte) bool {
	if len(b) < 17 || b[2]&0xf8 != 0 || b[3]&0x4f != 0 || binary.BigEndian.Uint16(b[4:]) != 1 ||
		binary.BigEndian.Uint32(b[6:]) != 0 || binary.BigEndian.Uint16(b[10:]) > 2 {
		return false
	}
	p := 12
	for p < len(b) && b[p] != 0 {
		if b[p] > 63 {
			return false
		}
		p += 1 + int(b[p])
	}
	if p+5 > len(b) {
		return false
	}
	class := binary.BigEndian.Uint16(b[p+3:]) & 0x7fff
	extra := binary.BigEndian.Uint16(b[10:])
	return class == 1 && (extra == 0) == (p+5 == len(b))
}

// ResolverHosts 列出內附清單中的外部加密 DNS 網域。值為 true 時只指該名稱本身，false 則包含所有子網域。
func ResolverHosts() (map[string]bool, error) {
	c, err := Builtin()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for h, i := range c.exact {
		if i == appIndex[appDoH] {
			out[h] = true
		}
	}
	for h, i := range c.suffix {
		if i == appIndex[appDoH] {
			out[h] = false
		}
	}
	return out, nil
}
