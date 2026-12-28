package netguard

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"scrubd/internal/policy"
)

// 本檔只產生 nftables 規則文字，不碰系統。寫入的內容只有數字、netip 型別、固定字串，
// 以及來自核心且通過格式檢查的介面名稱與硬體位址；使用者填寫的服務名稱不會進到規則裡。

const table = "scrubd_guard"

// fam 是 IPv4 或 IPv6 在 nftables 內的寫法。source 把來源歸到一個用戶：IPv6 以 /64 為單位。
type fam struct{ n, typ, proto, nfproto, source string }

var fams = [2]fam{
	{"4", "ipv4_addr", "ip", "ipv4", "ip saddr"},
	{"6", "ipv6_addr", "ip6", "ipv6", "ip6 saddr & ffff:ffff:ffff:ffff::"},
}

// Iface 是一個介面目前的狀態。
type Iface struct {
	Name    string
	MTU     int
	WAN     bool
	Private bool // 對外介面使用私有位址，代表前面還有一層設備；此時不能把私有來源當成偽造
}

// Route 是一條「不是預設路由」的路由。
type Route struct {
	Iface string
	Dst   netip.Prefix
	Gw    netip.Addr // 無效代表直接相連
	MAC   string     // 下一跳的硬體位址；還不知道時為空白
}

// View 是產生規則所需的網路現況。
type View struct {
	Ifaces  []Iface
	Routes  []Route
	Path    map[string]int // 介面 → 實際測得的路徑 MTU
	FullNAT []netip.Addr   // 使用 Full NAT 轉發的目標；允許從同一條線路送出
}

// Options 是啟動時決定的選項。
type Options struct {
	Gateway bool
	DryRun  bool // 只計數，不丟棄；MSS 與 NAT 修正不受影響
	Allow   []netip.Prefix
}

// quote 產生介面名稱集合。
func quote(names []string) string { return `{ "` + strings.Join(names, `", "`) + `" }` }

// join 產生網段集合。
func join(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return "{ " + strings.Join(out, ", ") + " }"
}

// badFlags 列出不可能正常出現的 TCP 旗標組合，只看 FIN、SYN、RST、PSH、ACK、URG 六個位元。
func badFlags() string {
	const fin, syn, rst, ack = 1, 2, 4, 16
	var out []string
	for f := range 64 {
		if f&syn != 0 && f&(fin|rst) != 0 || f&(syn|rst|ack) == 0 {
			out = append(out, fmt.Sprintf("0x%x", f))
		}
	}
	return "{ " + strings.Join(out, ", ") + " }"
}

// ampPorts 是常被用來反射放大的 UDP 服務。
const ampPorts = "{ 17, 19, 53, 69, 111, 123, 137, 161, 389, 520, 1900, 3283, 3702, 5093, 5353, 10001, 11211 }"

// ampExempt 是兩端都使用固定連接埠的正常服務；連到這些服務的請求不能當成反射封包。
const ampExempt = "{ 53, 111, 123, 137, 161, 520, 5353 }"

// bogons 是不可能出現在網際網路上的來源；private 另外列出，只有對外介面使用公開位址時才檢查。
var (
	bogons = [2]string{
		"{ 0.0.0.0/8, 127.0.0.0/8, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 }",
		"{ ::1/128, ::ffff:0.0.0.0/96, 2001:db8::/32, ff00::/8 }",
	}
	private = [2]string{"{ 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 }", "{ fc00::/7 }"}
)

// synOnly 比對帶有 SYN 的封包（SYN 與 SYN-ACK），只有它們帶有 MSS。
const synOnly = "tcp flags & (syn | rst) == syn"

// builder 逐行產生規則。
type builder struct {
	b strings.Builder
	s Settings
	o Options
}

// w 寫入一行。
func (b *builder) w(f string, a ...any) { fmt.Fprintf(&b.b, f+"\n", a...) }

// on 回報項目是否啟用。
func (b *builder) on(id string) bool { return b.s.action(id) != ActOff }

// blocks 回報項目是否真的丟棄。
func (b *builder) blocks(id string) bool { return !b.o.DryRun && b.s.action(id) == ActBlock }

// hit 是符合某項防護時的動作。觀察模式使用 jump，計數後繼續往下比對。
func (b *builder) hit(id string) string {
	if b.blocks(id) {
		return "goto x_" + id
	}
	return "jump x_" + id
}

// script 產生整張表。每次都以單一交易取代，過程中不會有空窗。
func script(s Settings, o Options, v View) string {
	b := &builder{s: s, o: o}
	b.w("table inet %s\ndelete table inet %s\ntable inet %s {", table, table, table)
	b.common()
	var wans, public []string
	for _, i := range v.Ifaces {
		if i.WAN {
			wans = append(wans, i.Name)
			if !i.Private {
				public = append(public, i.Name)
			}
		}
	}
	b.mss(v)
	b.early()
	b.wanChains(wans, public)
	b.pre(wans)
	if o.Gateway {
		b.forward(wans, v)
		b.hairpin(v)
	}
	b.redirects()
	b.w("}")
	return b.b.String()
}

// common 建立計數器、允許名單與每個項目的處理鏈。
func (b *builder) common() {
	a4, a6 := policy.Split(policy.MergePrefixes(b.o.Allow))
	for i, f := range fams {
		el := ""
		if ps := [2][]netip.Prefix{a4, a6}[i]; len(ps) > 0 {
			el = "elements = " + join(ps)
		}
		b.w(" set allow%s { type %s; flags interval; %s }", f.n, f.typ, el)
	}
	b.w(" counter g_mss { }\n counter g_hairpin { }")
	for _, it := range Items {
		b.w(" counter g_%s { }", it.ID)
		if it.src {
			for _, f := range fams {
				b.w(" set s_%s%s { type %s; size 4096; flags dynamic, timeout; timeout 1h; counter; }", it.ID, f.n, f.typ)
			}
		}
		b.w(" chain x_%s {", it.ID)
		// 記錄與丟棄必須分成不同規則：集合滿了只會少記錄，不會放行。
		if it.src {
			for _, f := range fams {
				b.w("  update @s_%s%s { %s }", it.ID, f.n, f.source)
			}
		}
		act := ""
		if b.blocks(it.ID) {
			act = "drop"
		}
		b.w("  counter name g_%s %s\n }", it.ID, act)
	}
}

// meter 建立每個來源一份的限速集合。
func (b *builder) meter(name, key string, size int, timeout string) {
	b.w(" set %s { type %s; size %d; flags dynamic, timeout; timeout %s; }", name, key, size, timeout)
}

// early 建立連線追蹤之前的檢查：不需要狀態，越早丟棄越省資源。
func (b *builder) early() {
	if b.on(Frag) {
		for _, f := range fams {
			b.meter("m_frag"+f.n, f.typ, 65536, "10s")
		}
		b.w(" chain fragments {")
		for _, f := range fams {
			b.w("  %s saddr @allow%s accept", f.proto, f.n)
			b.w("  update @m_frag%s { %s limit rate over %d/second burst %d packets } %s", f.n, f.source, b.s.FragRate, b.s.FragRate, b.hit(Frag))
		}
		b.w(" }")
	}
	if !b.on(Frag) && !b.on(Malformed) {
		return
	}
	// 必須早於核心重組分段（-400），之後就看不到個別分段。兩項檢查共用一條鏈，減少每個封包的成本。
	b.w(" chain h_raw {\n  type filter hook prerouting priority -450; policy accept;\n  iif lo accept")
	if b.on(Frag) {
		b.w("  ip frag-off & 0x3fff != 0 jump fragments\n  exthdr frag exists jump fragments")
	}
	if b.on(Malformed) {
		h := b.hit(Malformed)
		b.w("  tcp flags & 0x3f %s %s", badFlags(), h)
		// 核心允許的最小值為 88；更小的 MSS 會讓一次回應拆成大量封包（CVE-2019-11477 等）。
		b.w("  %s tcp option maxseg size 0-87 %s", synOnly, h)
		b.w("  tcp sport 0 %s\n  meta l4proto { tcp, udp } th dport 0 %s", h, h)
		b.w("  icmp type redirect %s\n  icmpv6 type nd-redirect %s", h, h)
	}
	b.w(" }")
}

// wanChains 建立只套用在外部新連線的檢查。
func (b *builder) wanChains(wans, public []string) {
	if len(wans) == 0 {
		return
	}
	set := quote(wans)
	if b.on(Spoof) {
		h := b.hit(Spoof)
		b.w(" chain spoof {")
		// 每個介面都有相同的 fe80::/10 路由，無法用路由判斷真偽；這種來源也不會被轉送。
		b.w("  ip6 saddr fe80::/10 return")
		b.w("  fib saddr type local %s", h)
		// 依路由應該從內部介面進來的位址，卻從對外介面進來。
		b.w("  fib saddr oif exists fib saddr oifname != %s %s", set, h)
		for i, f := range fams {
			b.w("  %s saddr %s %s", f.proto, bogons[i], h)
			if len(public) > 0 {
				b.w("  iifname %s %s saddr %s %s", quote(public), f.proto, private[i], h)
			}
		}
		b.w(" }")
	}
	if b.on(Scan) {
		for _, f := range fams {
			b.meter("seen"+f.n, f.typ+" . inet_proto . inet_service", 131072, "1m")
			b.meter("m_scan"+f.n, f.typ, 65536, "2m")
			b.meter("scanner"+f.n, f.typ, 65536, "5m")
		}
		h := b.hit(Scan)
		b.w(" chain scan {")
		for _, f := range fams {
			// 已經在使用的連接埠不受影響，因此冒用別人的位址來掃描，也不會中斷對方現有的服務。
			b.w("  meta nfproto %s %s . meta l4proto . th dport @seen%s update @seen%s { %s . meta l4proto . th dport } return", f.nfproto, f.source, f.n, f.n, f.source)
			b.w("  %s @scanner%s %s", f.source, f.n, h)
			// 寫在同一條規則：記錄滿了就停止偵測，不會把洪水中的正常來源誤判為掃描。
			b.w("  add @seen%s { %s . meta l4proto . th dport } update @m_scan%s { %s limit rate over %d/minute burst %d packets } add @scanner%s { %s } %s",
				f.n, f.source, f.n, f.source, b.s.ScanPorts, b.s.ScanPorts, f.n, f.source, h)
		}
		b.w(" }")
	}
	services := b.services()
	if b.on(Target) {
		for _, f := range fams {
			b.meter("m_target"+f.n, f.typ+" . inet_proto . inet_service", 65536, "10s")
		}
	}
	b.w(" chain wan_new {")
	b.w("  udp dport { 67, 68 } udp sport { 67, 68 } return") // 同一網路上的 DHCP；來源可能是 0.0.0.0
	if b.on(Spoof) {
		b.w("  jump spoof")
	}
	if b.on(Amp) {
		b.w("  udp sport %s udp dport != %s %s", ampPorts, ampExempt, b.hit(Amp))
	}
	b.w("  meta l4proto != { tcp, udp } return")
	b.w("  fib daddr type { broadcast, multicast } return")
	if b.on(Scan) {
		b.w("  jump scan")
	}
	for _, r := range services {
		b.w("  %s", r)
	}
	if b.on(Target) {
		for _, f := range fams {
			b.w("  update @m_target%s { %s daddr . meta l4proto . th dport limit rate over %d/second burst %d packets } %s", f.n, f.proto, b.s.TargetCPS, b.s.TargetCPS, b.hit(Target))
		}
	}
	b.w(" }")
}

// services 建立各服務的限速集合並回傳規則。
func (b *builder) services() (rules []string) {
	if !b.on(Service) {
		return nil
	}
	for i, r := range b.s.Services {
		if !r.Enabled {
			continue
		}
		ports, _ := policy.ParsePorts(r.Ports)
		parts := make([]string, len(ports))
		for k, p := range ports {
			parts[k] = p.String()
		}
		m := map[string]string{"tcp": "tcp dport ", "udp": "udp dport ", "tcp+udp": "meta l4proto { tcp, udp } th dport "}[r.Proto] + "{ " + strings.Join(parts, ", ") + " } "
		if r.PerSource > 0 {
			for _, f := range fams {
				name := fmt.Sprintf("m_svc%d_%s", i, f.n)
				b.meter(name, f.typ, 65536, "2m")
				rules = append(rules, fmt.Sprintf("%supdate @%s { %s limit rate over %d/minute burst %d packets } %s", m, name, f.source, r.PerSource, r.PerSource, b.hit(Service)))
			}
		}
		if r.Total > 0 {
			rules = append(rules, fmt.Sprintf("%slimit rate over %d/second burst %d packets %s", m, r.Total, r.Total, b.hit(Service)))
		}
	}
	return rules
}

// pre 建立連線追蹤之後、位址轉換之前的檢查。除了 ping，已建立的連線一條規則就通過。
func (b *builder) pre(wans []string) {
	if b.on(ICMP) {
		for _, f := range fams {
			b.meter("m_icmp"+f.n, f.typ, 65536, "10s")
		}
		b.w(" chain ping {")
		for _, f := range fams {
			b.w("  %s saddr @allow%s accept", f.proto, f.n)
			b.w("  update @m_icmp%s { %s limit rate over %d/second burst %d packets } %s", f.n, f.source, b.s.ICMPRate, 2*b.s.ICMPRate, b.hit(ICMP))
		}
		// 來源可以偽造，因此另外限制合計。
		b.w("  limit rate over %d/second burst %d packets %s\n }", 50*b.s.ICMPRate, 50*b.s.ICMPRate, b.hit(ICMP))
	}
	b.w(" chain h_new {\n  type filter hook prerouting priority -149; policy accept;\n  iif lo accept")
	if b.on(ICMP) {
		b.w("  icmp type echo-request jump ping\n  icmpv6 type echo-request jump ping")
	}
	b.w("  ct state != new accept")
	for _, f := range fams {
		b.w("  %s saddr @allow%s accept", f.proto, f.n)
	}
	if b.on(State) && len(wans) > 0 {
		// 重新開機後，既有連線的封包也會落在這裡，因此只限速而不全部丟棄，連線才能逐一恢復。
		b.w("  iifname "+quote(wans)+" tcp flags & syn == 0 limit rate over 200/second burst 1000 packets %s", b.hit(State))
	}
	if len(wans) > 0 {
		b.w("  iifname %s jump wan_new", quote(wans))
		if b.o.Gateway && b.on(Spoof) {
			// 內部裝置冒用外部位址向外攻擊。6.4 以前的核心不能在轉送時查詢來源路由，因此在這裡一併查詢目的。
			b.w("  iifname != %s fib saddr oifname %s fib daddr oifname %s %s", quote(wans), quote(wans), quote(wans), b.hit(Spoof))
		}
	}
	b.w(" }")
}

// macLoops 找出「內部路由器把封包送來，又會送回同一台路由器」的情形，回傳需要的介面與規則。
// 依網段由小到大比對，先符合者就是核心實際採用的路由。
func macLoops(v View, hit string) (ifaces []string, rules map[string][]string) {
	rules = map[string][]string{}
	for _, i := range v.Ifaces {
		if i.WAN || !slices.ContainsFunc(v.Routes, func(r Route) bool { return r.Iface == i.Name && r.MAC != "" }) {
			continue
		}
		var rs []Route
		for _, r := range v.Routes {
			if r.Iface == i.Name {
				rs = append(rs, r)
			}
		}
		slices.SortStableFunc(rs, func(a, b Route) int { return cmp.Compare(b.Dst.Bits(), a.Dst.Bits()) })
		for _, r := range rs {
			m := family(r.Dst.Addr()).proto + " daddr " + r.Dst.String()
			if r.MAC != "" {
				rules[i.Name] = append(rules[i.Name], fmt.Sprintf("ether saddr %s %s %s", r.MAC, m, hit))
			}
			rules[i.Name] = append(rules[i.Name], m+" return")
		}
		ifaces = append(ifaces, i.Name)
	}
	return ifaces, rules
}

// family 回傳位址所屬的寫法。
func family(a netip.Addr) fam {
	if a.Is4() {
		return fams[0]
	}
	return fams[1]
}

// forward 建立轉送流量的檢查。
func (b *builder) forward(wans []string, v View) {
	var onWAN, full [2][]netip.Prefix
	for _, r := range v.Routes {
		if slices.Contains(wans, r.Iface) {
			k := index(r.Dst.Addr())
			onWAN[k] = append(onWAN[k], r.Dst)
		}
	}
	for _, a := range v.FullNAT {
		full[index(a)] = append(full[index(a)], netip.PrefixFrom(a, a.BitLen()))
	}
	loop := b.on(Loop)
	ifaces, macs := macLoops(v, b.hit(Loop))
	if loop && len(wans) > 0 {
		b.w(" chain loop_wan {")
		for k, f := range fams {
			// 來源或目的就在這條線路上（單一網卡的閘道、上游另外指派的網段）：正常轉送。
			if ps := policy.MergePrefixes(onWAN[k]); len(ps) > 0 {
				b.w("  %s saddr %s return\n  %s daddr %s return", f.proto, join(ps), f.proto, join(ps))
			}
			if ps := policy.MergePrefixes(full[k]); len(ps) > 0 {
				b.w("  ct status dnat %s daddr %s return", f.proto, join(ps))
			}
		}
		// 其餘封包從對外線路進來，又會依預設路由送回對外線路。
		b.w("  %s\n }", b.hit(Loop))
	}
	if loop {
		for i, n := range ifaces {
			b.w(" chain loop_lan%d {\n  ct status dnat return", i)
			for _, r := range macs[n] {
				b.w("  %s", r)
			}
			b.w(" }")
		}
	}
	// 排在防火牆規則（0）之前。
	b.w(" chain h_forward {\n  type filter hook forward priority -10; policy accept;")
	if len(clamps(b.s, v)) > 0 {
		b.w("  meta l4proto tcp %s jump mss_fwd", synOnly) // SYN-ACK 屬於已建立的連線，必須先調整
	}
	b.w("  ct state established,related accept")
	if b.on(State) && len(wans) > 0 {
		// 只檢查進出對外線路的封包。內部網段之間的回應可能不經過本機，本機只看得到一半的連線，不能當成異常。
		b.w("  iifname %s ct state invalid %s", quote(wans), b.hit(State))
		b.w("  oifname %s ct state invalid %s", quote(wans), b.hit(State))
	}
	if loop {
		if len(wans) > 0 {
			b.w("  iifname %s oifname %s jump loop_wan", quote(wans), quote(wans))
		}
		for i, n := range ifaces {
			b.w("  iifname \"%s\" oifname \"%s\" jump loop_lan%d", n, n, i)
		}
	}
	b.w(" }")
}

// index 回傳 IPv4 為 0、IPv6 為 1。
func index(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// hairpin 修正「內部裝置用外部位址連回內部主機」的連線。
//
// 用戶端與主機在同一個介面後面時，回應可以不經過本機就直接到達用戶端（同一網段，或由內部路由器轉送），
// 用戶端收到的來源不是它連線的位址，連線就會失敗。此時把來源換成本機，回應才會經過本機還原。
// 兩端在不同介面時，回應一定會經過本機，保留真實來源。
func (b *builder) hairpin(v View) {
	b.w(" chain h_nat {\n  type nat hook postrouting priority 110; policy accept;\n  ct status & dnat == 0 accept")
	nets := map[string][2][]netip.Prefix{}
	for _, r := range v.Routes {
		n, k := nets[r.Iface], index(r.Dst.Addr())
		n[k] = append(n[k], r.Dst)
		nets[r.Iface] = n
	}
	for _, i := range v.Ifaces {
		for k, f := range fams {
			if ps := policy.MergePrefixes(nets[i.Name][k]); len(ps) > 0 {
				b.w("  oifname \"%s\" %s saddr %s counter name g_hairpin masquerade", i.Name, f.proto, join(ps))
			}
		}
	}
	b.w(" }")
}

// redirects 阻止本機送出 ICMP 重新導向。核心設定要每個介面都關閉才有效，新介面容易遺漏。
func (b *builder) redirects() {
	b.w(" chain h_out {\n  type filter hook output priority 0; policy accept;\n  icmp type redirect drop\n  icmpv6 type nd-redirect drop\n }")
}

// Clamp 是一個介面的 MSS 上限。
type Clamp struct {
	Iface string `json:"iface"`
	MTU   int    `json:"mtu"`  // 採用的 MTU
	Why   string `json:"why"`  // iface、path 或 manual
	MSS4  int    `json:"mss4"` // IPv4 的 MSS
	MSS6  int    `json:"mss6"`
}

// clamps 決定哪些介面需要調整：MTU 小於其他介面，或小於一般乙太網路的 1500。
func clamps(s Settings, v View) []Clamp {
	if !s.MSS.Enabled {
		return nil
	}
	top := 1500
	for _, i := range v.Ifaces {
		top = max(top, i.MTU)
	}
	var out []Clamp
	for _, i := range v.Ifaces {
		c := Clamp{Iface: i.Name, MTU: i.MTU, Why: "iface"}
		if p := v.Path[i.Name]; p > 0 && p < c.MTU {
			c.MTU, c.Why = p, "path"
		}
		if m := s.MSS.Manual[i.Name]; m > 0 {
			c.MTU, c.Why = min(m, i.MTU), "manual"
		}
		if c.MTU < minMTU || c.MTU >= top {
			continue
		}
		// 扣除 IP 與 TCP 標頭；TCP 選項由傳送端自行扣除。
		c.MSS4, c.MSS6 = c.MTU-40, c.MTU-60
		out = append(out, c)
	}
	return out
}

// mss 依各介面的 MTU 調整兩個方向的 MSS。
//
// 出去的方向限制對方送來的大小，進來的方向限制內部主機送出的大小；兩邊都調整，
// 才不必依賴途中的 ICMP「封包過大」通知，這種通知常被其他防火牆擋掉。
// 核心只會把 MSS 改小，不會改大。
func (b *builder) mss(v View) {
	cs := clamps(b.s, v)
	if len(cs) == 0 {
		return
	}
	for _, c := range []struct{ chain, hook, keys string }{{"mss_fwd", "forward", "iifname oifname"}, {"mss_in", "input", "iifname"}, {"mss_out", "output", "oifname"}} {
		if c.hook == "forward" && !b.o.Gateway {
			continue
		}
		b.w(" chain %s {", c.chain)
		if c.hook != "forward" { // 轉送的部分由 h_forward 呼叫，不另外掛載
			b.w("  type filter hook %s priority -149; policy accept;\n  meta l4proto != tcp accept\n  tcp flags & (syn | rst) != syn accept", c.hook)
		}
		for _, x := range cs {
			for key := range strings.FieldsSeq(c.keys) {
				for k, n := range [2]int{x.MSS4, x.MSS6} {
					b.w("  %s \"%s\" meta nfproto %s tcp option maxseg size > %d counter name g_mss tcp option maxseg size set %d", key, x.Iface, fams[k].nfproto, n, n)
				}
			}
		}
		b.w(" }")
	}
}
