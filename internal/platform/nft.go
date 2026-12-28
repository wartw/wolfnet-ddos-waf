package platform

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"

	"scrubd/internal/policy"
)

// 本檔只負責產生 nftables 規則文字，不碰系統，因此在任何平台都能測試。
// 寫入規則的內容只有數字、netip 型別、固定字串，以及通過嚴格格式檢查的網路介面名稱；
// 使用者輸入的規則、群組與服務名稱不會進到指令裡。

const (
	nftTable    = "scrubd"
	sampleGroup = 4190 // NFLOG 群組編號
	queueBase   = 4200 // NFQUEUE 起始編號；前半給 TCP，後半給 UDP
)

// 連線標記只使用三個位元，其餘位元保留給系統上的其他程式。
const (
	markMask    = 0x03000000 // 應用程式控制的判定狀態；0 代表不檢查
	markPending = 0x01000000
	markAllow   = 0x02000000
	markBlock   = 0x03000000
	markInspect = 0x04000000 // 已導向 SSL 解密代理
)

// markSet 產生只改動指定位元的標記設定。target 為 ct 或 meta。
func markSet(target string, mask, value uint32) string {
	return fmt.Sprintf("%s mark set %s mark and 0x%08x or 0x%08x", target, target, ^mask, value)
}

// markIs 產生標記比對條件。
func markIs(target string, mask, value uint32) string {
	return fmt.Sprintf("%s mark and 0x%08x == 0x%08x", target, mask, value)
}

// metric 描述一種在核心內量測的指標。
type metric struct {
	name string
	expr string // 套在每個來源上的限速條件
	when string // 前置條件
	bins int    // 每個來源分成幾組計數；0 代表不分組
}

// nftMetrics 依設定列出要啟用的指標。
func nftMetrics(l Limits) []metric {
	var ms []metric
	if l.PPS > 0 {
		ms = append(ms, metric{"pps", fmt.Sprintf("limit rate over %d/second burst %d packets", l.PPS, l.PPS), "", 0})
	}
	if l.SYN > 0 {
		ms = append(ms, metric{"syn", fmt.Sprintf("limit rate over %d/second burst %d packets", l.SYN, l.SYN),
			"tcp flags & (fin|syn|rst|ack) == syn", 0})
	}
	if l.Mbps > 0 {
		kb := l.Mbps * 1000 * 1000 / 8 / 1024
		ms = append(ms, metric{"mbps", fmt.Sprintf("limit rate over %d kbytes/second burst %d kbytes", kb, kb), "", 0})
	}
	if l.Conns > 0 {
		bins, each := connBins(l.Conns)
		// 只計算每條連線的第一個封包。單向的 UDP 串流一直沒有回應，狀態會停在 new，但連線早已計入，不必重算。
		ms = append(ms, metric{"conns", fmt.Sprintf("ct count over %d", each), "ct state new ct status & confirmed == 0", bins})
	}
	return ms
}

// connBins 決定連線數上限要分成幾組計數，以及每組的上限。
//
// 核心計數時會逐一走訪同一個來源的連線，連線越多越慢，攻擊者只要不斷更換連接埠就能拖垮主機。
// 因此以雜湊把連線平均分到多組，每次只需走訪其中一組。雜湊不會完全平均，每組要多留 3.5 個標準差，
// 來源才不會在到達設定的上限之前就被擋下；代價是實際上限會比設定值高，最多為組數乘上每組上限。
func connBins(limit int) (bins, each int) {
	bins = 1
	for bins < 64 && limit/(bins*2) >= 30 {
		bins *= 2
	}
	if bins == 1 {
		return 1, limit
	}
	mean := float64(limit) / float64(bins)
	return bins, int(math.Ceil(mean + 3.5*math.Sqrt(mean)))
}

// connJump 產生把連線分派到各組計數鏈的判斷。每組使用獨立的集合與鏈，
// 因為舊版 nft（RHEL 8、Ubuntu 22.04）不接受把雜湊值放進集合的鍵。
func connJump(f family, bins int) string {
	if bins == 1 {
		return fmt.Sprintf("jump conns%s_0", f.n)
	}
	to := make([]string, bins)
	for i := range to {
		to[i] = fmt.Sprintf("%d : jump conns%s_%d", i, f.n, i)
	}
	// 種子隨機產生，攻擊者才無法讓連線集中在同一組。
	return fmt.Sprintf("jhash %s saddr . th sport . %s daddr . th dport mod %d seed 0x%08x vmap { %s }",
		f.proto, f.proto, bins, rand.Uint32(), strings.Join(to, ", "))
}

// family 是 IPv4 或 IPv6 在 nftables 內的寫法。
type family struct{ n, typ, proto, source, nfproto string }

var families = []family{
	{"4", "ipv4_addr", "ip", "ip saddr", "ipv4"},
	{"6", "ipv6_addr", "ip6", "ip6 saddr & ffff:ffff:ffff:ffff::", "ipv6"},
}

// joinPrefixes 以逗號串接網段。
func joinPrefixes(ps []netip.Prefix) string {
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.String())
	}
	return b.String()
}

// sampleStmt 產生限速留樣的獨立規則；未啟用留樣時回傳空字串。
func sampleStmt(on bool, match, label string) string {
	if !on {
		return ""
	}
	return fmt.Sprintf("  %s limit rate 100/second burst 100 packets log prefix \"%s\" group %d snaplen 256\n", match, label, sampleGroup)
}

// nftSetup 產生整張表的初始規則。
//
// 處理順序刻意安排成越便宜的判斷越前面：
//  1. early（連線追蹤之前）：允許名單放行、封鎖與動態名單直接丟棄，攻擊封包幾乎不耗資源。
//  2. measure（連線追蹤之後）：略過本機主動連線的回應，再量測每個來源並就地限速。
//  3. fw_*、nat_*：由 nftPolicy 填入使用者的防火牆與轉發規則。
func nftSetup(o Options) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	drop := "drop"
	if o.DryRun {
		drop = ""
	}
	// 先確保表存在再刪除，才能不論有無殘留都在同一筆交易中重建。
	w("table inet %s\ndelete table inet %s\ntable inet %s {", nftTable, nftTable, nftTable)
	for _, c := range []string{"c_in", "c_block", "c_feed", "c_limit", "c_fw", "c_app", "c_dns", counterRedirect} {
		w(" counter %s { }", c)
	}
	a4, a6 := policy.Split(policy.MergePrefixes(o.Allow))
	for i, f := range families {
		allow := [][]netip.Prefix{a4, a6}[i]
		el := ""
		if len(allow) > 0 {
			el = "elements = { " + joinPrefixes(allow) + " }"
		}
		w(" set allow%s { type %s; flags interval; %s }", f.n, f.typ, el)
		if !o.Scrub {
			continue
		}
		w(" set block%s { type %s; flags interval, timeout; }", f.n, f.typ)
		w(" set feed%s { type %s; flags interval; auto-merge; }", f.n, f.typ)
		for _, m := range nftMetrics(o.Limits) {
			if m.name == "conns" {
				for i := range m.bins {
					w(" set m_%s%s_%d { type %s; size 131072; flags dynamic; }", m.name, f.n, i, f.typ)
					w(" set full%s_%d { type %s; size 131072; flags dynamic, timeout; timeout 1s; }", f.n, i, f.typ)
				}
			} else {
				w(" set m_%s%s { type %s; size 131072; flags dynamic, timeout; timeout 10s; }", m.name, f.n, f.typ)
			}
			w(" set h_%s%s { type %s; size 16384; flags dynamic, timeout; timeout 30s; counter; }", m.name, f.n, f.typ)
		}
	}
	if o.Scrub {
		w(" chain early {\n  type filter hook prerouting priority raw; policy accept;")
		w("  iif lo accept")
		w("  counter name c_in")
		for _, f := range families {
			w("  %s saddr @allow%s accept", f.proto, f.n)
		}
		for _, s := range []string{"block", "feed"} {
			for _, f := range families {
				match := fmt.Sprintf("%s saddr @%s%s", f.proto, s, f.n)
				b.WriteString(sampleStmt(o.Sampling, match, s))
				w("  %s counter name c_%s %s", match, s, drop)
			}
		}
		w(" }")
		w(" chain measure {\n  type filter hook prerouting priority mangle; policy accept;")
		w("  iif lo accept")
		if !o.Gateway {
			w("  fib daddr type != local accept")
		}
		w("  ct direction reply accept")
		for _, f := range families {
			w("  %s saddr @allow%s accept", f.proto, f.n)
		}
		for _, m := range nftMetrics(o.Limits) {
			for _, f := range families {
				over := fmt.Sprintf("update @h_%s%s { %s } counter name c_limit goto over", m.name, f.n, f.source)
				if m.name != "conns" {
					w("  %s update @m_%s%s { %s %s } %s", m.when, m.name, f.n, f.source, m.expr, over)
					continue
				}
				w("  meta nfproto %s %s %s", f.nfproto, m.when, connJump(f, m.bins))
			}
		}
		w(" }")
		for _, m := range nftMetrics(o.Limits) {
			for _, f := range families {
				for i := range m.bins {
					over := fmt.Sprintf("update @h_%s%s { %s } counter name c_limit goto over", m.name, f.n, f.source)
					w(" chain conns%s_%d {", f.n, i)
					// 某一組滿了之後，1 秒內直接拒絕同一組的新連線，不必每個攻擊封包都重新走訪。
					w("  %s @full%s_%d %s", f.source, f.n, i, over)
					// 連線數集合沒有逾時，由核心在連線結束後自行回收。
					w("  add @m_%s%s_%d { %s %s } add @full%s_%d { %s } %s", m.name, f.n, i, f.source, m.expr, f.n, i, f.source, over)
					w(" }")
				}
			}
		}
		w(" chain over {")
		b.WriteString(sampleStmt(o.Sampling, "", "limit"))
		if o.DryRun {
			w("  accept")
		} else {
			w("  drop")
		}
		w(" }")
	}
	if o.Firewall {
		// 拒絕回應要限速，否則攻擊者可以偽造來源，利用本機把回應打向第三方。
		w(" chain fw_reject {\n  counter name c_fw\n  limit rate over 1000/second burst 1000 packets drop")
		w("  meta l4proto tcp reject with tcp reset\n  reject with icmpx type admin-prohibited\n }")
		w(" chain auto_in { }")
		w(" chain fw_in { type filter hook input priority filter; policy accept; }")
		w(" chain fw_out { type filter hook output priority filter; policy accept; }")
		if o.Gateway {
			w(" chain fw_fwd { type filter hook forward priority filter; policy accept; }")
			// 應用程式控制排在防火牆規則之後：防火牆已經擋掉的連線不必再辨識。
			w(" chain app { type filter hook forward priority filter + 5; policy accept; }")
			w(" chain app_mark { type filter hook forward priority filter + 6; policy accept; }")
			w(" chain app_pending { }")
			w(" chain app_block {\n  counter name c_app\n  meta l4proto tcp reject with tcp reset\n  reject with icmpx type admin-prohibited\n }")
			if o.InspectPort != 0 {
				// 解密代理只接受由本系統導向的連線，外部直接連到這個連接埠一律丟棄。
				w(" chain inspect_in {\n  type filter hook input priority filter - 5; policy accept;\n  tcp dport %d %s drop\n }",
					o.InspectPort, markIs("ct", markInspect, 0))
			}
			nftDNSSetup(w)
			w(" chain edge { }")
			w(" chain edge_nat { }")
			w(" chain nat_pre { type nat hook prerouting priority dstnat; policy accept; }")
			w(" chain nat_post { type nat hook postrouting priority srcnat; policy accept; }")
		}
	}
	w("}")
	return b.String()
}

// portSet 產生連接埠集合。
func portSet(rs []policy.PortRange) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// protoMatch 產生協定與目的連接埠條件。
func protoMatch(proto string, ports []policy.PortRange) string {
	var s string
	switch proto {
	case "any":
		return ""
	case "icmp":
		return "meta l4proto { icmp, ipv6-icmp } "
	case "tcp+udp":
		s = "meta l4proto { tcp, udp } "
	default:
		s = "meta l4proto " + proto + " "
	}
	if ports != nil {
		s += "th dport " + portSet(ports) + " "
	}
	return s
}

// inlineSet 把網段直接寫在規則裡。
func inlineSet(_ string, s side) string { return "{ " + joinPrefixes(s.ps) + " }" }

// side 是規則一側（來源或目的）的位址條件。
type side struct {
	ps  []netip.Prefix
	geo policy.Geo
}

// limited 回報這一側是否有限制。
func (s side) limited() bool { return len(s.ps) > 0 || !s.geo.Empty() }

// addrMatches 產生來源與目的位址條件；同時有 IPv4、IPv6 時拆成兩條。
// set 決定網段清單的寫法，第一個參數是 ip 或 ip6。
//
// 國家與 ASN 一律視為兩種 IP 版本都有項目，即使目前展開後是空的：
// 空的核心集合不會符合任何封包，資料更新後也不必重寫規則。
func addrMatches(src, dst side, set func(string, side) string) []string {
	if !src.limited() && !dst.limited() {
		return []string{""}
	}
	s4, s6 := policy.Split(policy.MergePrefixes(src.ps))
	d4, d6 := policy.Split(policy.MergePrefixes(dst.ps))
	var out []string
	for _, v := range []struct {
		proto string
		s, d  side
	}{{"ip", side{s4, src.geo}, side{d4, dst.geo}}, {"ip6", side{s6, src.geo}, side{d6, dst.geo}}} {
		// 有限制來源（或目的），但這個 IP 版本沒有任何項目：不可能符合，不能當成不限制。
		if (src.limited() && !v.s.limited()) || (dst.limited() && !v.d.limited()) {
			continue
		}
		m := ""
		if v.s.limited() {
			m += v.proto + " saddr " + set(v.proto, v.s) + " "
		}
		if v.d.limited() {
			m += v.proto + " daddr " + set(v.proto, v.d) + " "
		}
		if m != "" {
			out = append(out, m)
		}
	}
	return out
}

// fwHook 是防火牆規則的掛載點；每個掛載點各有一條鏈。
type fwHook struct{ chain, loop, allow string }

var (
	hookIn  = fwHook{"fw_in", "iif lo", "saddr"}
	hookFwd = fwHook{"fw_fwd", "iif lo", "saddr"}
	hookOut = fwHook{"fw_out", "oif lo", "daddr"}
)

// fwHooks 列出目前模式會用到的掛載點。
func fwHooks(gateway bool) []fwHook {
	if gateway {
		return []fwHook{hookIn, hookFwd, hookOut}
	}
	return []fwHook{hookIn, hookOut}
}

// ifaceMatch 產生網路介面條件。名稱已由 policy 套件限制為安全字元。
func ifaceMatch(key string, names []string) string {
	if len(names) == 0 {
		return ""
	}
	return key + ` { "` + strings.Join(names, `", "`) + `" } `
}

// ruleMatches 產生一條規則在指定掛載點的所有比對條件；不適用時回傳空清單。
//
// 轉發後的封包，目的位址與連接埠已經變成內部主機的值；若只比對轉換後的內容，
// 使用者針對對外連接埠寫的封鎖規則就會失效。因此閘道模式同時比對轉換前與轉換後。
//
// 被 SSL 解密代理接手的連線實際上是「轉送」，卻會出現在 input 掛載點，
// 所以轉送規則也要在那裡比對，否則開啟解密就能繞過轉送規則。
func ruleMatches(r policy.Rule, x policy.Resolved, hook fwHook, o Options, set func(string, side) string) []string {
	guard, transformed := "", hook != hookOut && o.Gateway
	iface := ifaceMatch("iifname", r.IfIn)
	inspecting := o.Gateway && o.InspectPort != 0
	switch hook {
	case hookIn:
		switch {
		case r.Direction == policy.DirOut || (r.Direction == policy.DirForward && !inspecting):
			return nil
		case r.Direction == policy.DirForward:
			guard = markIs("ct", markInspect, markInspect) + " "
		case r.Direction == policy.DirIn && inspecting:
			guard = markIs("ct", markInspect, 0) + " "
		}
	case hookFwd:
		if r.Direction != policy.DirAny && r.Direction != policy.DirForward {
			return nil
		}
		iface += ifaceMatch("oifname", r.IfOut)
	case hookOut:
		if r.Direction != policy.DirOut {
			return nil
		}
		iface = ifaceMatch("oifname", r.IfOut)
	}
	sport := ""
	if ports, _ := policy.ParsePorts(r.SrcPorts); ports != nil {
		sport = "th sport " + portSet(ports) + " "
	}
	src, dst := side{x.Src, x.SrcGeo}, side{x.Dst, x.DstGeo}
	addrs := addrMatches(src, dst, set)
	var out []string
	for _, s := range x.Services {
		ports, _ := policy.ParsePorts(s.Ports)
		hasDst := ports != nil || dst.limited()
		plain := guard
		if hook == hookIn && inspecting && hasDst && guard == "" {
			// 被解密的連線此時的目的地是本機代理，只能用轉換前的目的地判斷。
			plain = markIs("ct", markInspect, 0) + " "
		}
		if !(hook == hookIn && r.Direction == policy.DirForward && hasDst) {
			for _, a := range addrs {
				out = append(out, plain+iface+a+protoMatch(s.Proto, ports)+sport)
			}
		}
		if !transformed || !hasDst {
			continue
		}
		for _, a := range addrs {
			a = strings.Replace(a, "ip daddr", "ct original ip daddr", 1)
			a = strings.Replace(a, "ip6 daddr", "ct original ip6 daddr", 1)
			m := guard + iface + "ct status dnat " + a + protoMatch(s.Proto, nil) + sport
			if ports != nil {
				m += "ct original proto-dst " + portSet(ports) + " "
			}
			out = append(out, m)
		}
	}
	return out
}

// addrSets 收集規則用到的網段清單。多條規則使用同一個群組時共用一個核心集合，
// 規則很多時，套用時間與記憶體用量都會少很多。
type addrSets struct {
	names  map[string]string // 清單內容 → 集合名稱
	defs   []string
	source GeoSource
	geo    []geoSet
	ranges int // 國家與 ASN 展開後的總段數
}

// geoSet 記錄一個含有國家或 ASN 的核心集合，資料更新時才能只換內容、不動規則。
type geoSet struct {
	name, proto string
	side        side
}

// elements 展開集合目前應有的內容，回傳段數。網段與國家、ASN 重疊時會合併。
func (g geoSet) elements(src GeoSource) (string, int) {
	if src == nil { // 國家與 ASN 資料未啟用
		return joinPrefixes(g.side.ps), len(g.side.ps)
	}
	rs := src.Ranges(g.side.geo, g.proto == families[1].proto, g.side.ps)
	var b strings.Builder
	b.Grow(len(rs) * 32)
	for i, r := range rs {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(r.From.String())
		if r.To != r.From {
			b.WriteByte('-')
			b.WriteString(r.To.String())
		}
	}
	return b.String(), len(rs)
}

// ref 回傳可放進規則的寫法；只有一個網段時不必建立集合。
func (a *addrSets) ref(proto string, s side) string {
	if len(s.ps) == 1 && s.geo.Empty() {
		return s.ps[0].String()
	}
	body := joinPrefixes(s.ps)
	key := proto + " " + s.geo.Key() + " " + body
	name, ok := a.names[key]
	if !ok {
		name = addrSetName(len(a.defs))
		a.names[key] = name
		if !s.geo.Empty() {
			g := geoSet{name, proto, s}
			n := 0
			body, n = g.elements(a.source)
			a.geo, a.ranges = append(a.geo, g), a.ranges+n
		}
		typ := families[0].typ
		if proto == families[1].proto {
			typ = families[1].typ
		}
		if body != "" { // 核心不接受空的 elements
			body = "elements = { " + body + " }"
		}
		a.defs = append(a.defs, fmt.Sprintf("add set inet %s %s { type %s; flags interval; %s }", nftTable, name, typ, body))
	}
	return "@" + name
}

// addrSetName 是第 i 個共用網段集合的名稱。
func addrSetName(i int) string { return fmt.Sprintf("acl_%d", i) }

// ruleObjs 是目前核心內由防火牆規則建立的物件數量，下次套用時要先刪除。
type ruleObjs struct {
	counters, sets int
	geo            []geoSet
	ranges         int
}

// nftGeo 產生更新所有國家與 ASN 集合內容的交易；規則與命中次數都不受影響。
func nftGeo(sets []geoSet, src GeoSource) (string, int) {
	var b strings.Builder
	total := 0
	for _, g := range sets {
		body, n := g.elements(src)
		total += n
		fmt.Fprintf(&b, "flush set inet %s %s\n", nftTable, g.name)
		if n > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", nftTable, g.name, body)
		}
	}
	return b.String(), total
}

// ruleCounter 是第 i 條規則的命中計數器名稱。
func ruleCounter(i int) string { return fmt.Sprintf("%s%d", ruleCounterPrefix, i) }

// ruleCounterPrefix 用來和其他計數器區分；規則計數不能再算進丟棄總量。
const ruleCounterPrefix = "r_"

// nftFirewall 把 ACL 規則填入一個掛載點的鏈。
func nftFirewall(add func(string), p policy.Policy, hook fwHook, o Options, sets *addrSets) {
	add(hook.loop + " accept")
	add("ct state established,related accept")
	// 鄰居探索是 IPv6 運作的必要條件，擋掉等於整個 IPv6 斷線。
	add("icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept")
	for _, f := range families {
		add(f.proto + " " + hook.allow + " @allow" + f.n + " accept")
	}
	for i, r := range p.Rules {
		if !r.Enabled {
			continue
		}
		x, err := p.Resolve(r)
		if err != nil {
			continue // Validate 已確認所有群組都存在
		}
		action := map[string]string{"accept": "accept", "drop": "counter name c_fw drop", "reject": "goto fw_reject"}[r.Action]
		for _, match := range ruleMatches(r, x, hook, o, sets.ref) {
			if r.Sample && o.Sampling {
				add(strings.TrimSpace(sampleStmt(true, match, "rule")))
			}
			add(match + "counter name " + ruleCounter(i) + " " + action)
		}
	}
}

// nftPolicy 產生套用整套防火牆與 NAT 規則的交易內容。p 必須已通過 Validate。
// old 是目前核心內的規則物件，會在同一筆交易中刪除並重建；回傳值第二項是新的數量。
func nftPolicy(p policy.Policy, o Options, old ruleObjs) (string, ruleObjs) {
	gateway := o.Gateway
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	t := "inet " + nftTable
	for _, h := range fwHooks(gateway) {
		w("flush chain %s %s", t, h.chain)
	}
	for i := range old.counters {
		w("delete counter %s %s", t, ruleCounter(i))
	}
	for i := range old.sets {
		w("delete set %s %s", t, addrSetName(i))
	}
	for i := range p.Rules {
		w("add counter %s %s", t, ruleCounter(i))
	}
	sets, rules := addrSets{names: map[string]string{}, source: o.Geo}, []string{}
	for _, h := range fwHooks(gateway) {
		add := func(s string) { rules = append(rules, "add rule "+t+" "+h.chain+" "+s) }
		nftFirewall(add, p, h, o, &sets)
		if h == hookOut {
			continue // 預設動作不套用在本機送出的流量
		}
		nftForwarded(add, p, gateway)
		if h == hookIn {
			nftDNSInput(add, p.DNS, o)
			add("jump auto_in")
		}
		if gateway {
			add("jump edge")
		}
		if p.Default == "drop" {
			add("counter name c_fw drop")
		}
	}
	for _, line := range slices.Concat(sets.defs, rules) { // 集合必須先於使用它的規則建立
		w("%s", line)
	}
	objs := ruleObjs{len(p.Rules), len(sets.defs), sets.geo, sets.ranges}
	if !gateway {
		return b.String(), objs
	}
	w("flush chain %s nat_pre\nflush chain %s nat_post", t, t)
	for _, n := range p.NAT {
		if !n.Enabled {
			continue
		}
		fam := families[0].proto
		if n.Target.Is6() {
			fam = families[1].proto
		}
		ports, _ := policy.ParsePorts(n.Ports)
		dst := "fib daddr type local "
		if n.Listen.IsValid() {
			dst = fam + " daddr " + n.Listen.String() + " "
		}
		src := ""
		if len(n.Src) > 0 {
			src = fam + " saddr { " + joinPrefixes(policy.MergePrefixes(n.Src)) + " } "
		}
		to := n.Target.String()
		if n.TargetPort != 0 {
			to = netip.AddrPortFrom(n.Target, n.TargetPort).String()
		}
		nfproto := families[0].nfproto
		if fam == families[1].proto {
			nfproto = families[1].nfproto
		}
		w("add rule %s nat_pre meta nfproto %s %s%s%sdnat %s to %s", t, nfproto, src, dst, protoMatch(n.Proto, ports), fam, to)
		snat := "masquerade"
		if n.SNAT.IsValid() {
			snat = "snat " + fam + " to " + n.SNAT.String()
		}
		switch n.Mode {
		case "full":
			// 協定條件必須在 proto-dst 之前，舊版 nft（1.0.4 以前）才知道如何解讀連接埠。
			w("add rule %s nat_post ct status dnat %s daddr %s %sct original proto-dst %s %s",
				t, fam, n.Target, protoMatch(n.Proto, nil), portSet(ports), snat)
		case "fullcone":
			// 指定連接埠範圍後，核心會優先沿用原本的來源連接埠，因此對外連接埠不隨目的地改變。
			if n.SNAT.IsValid() {
				addr := n.SNAT.String()
				if n.SNAT.Is6() {
					addr = "[" + addr + "]"
				}
				snat = "snat " + fam + " to " + addr + ":" + ports[0].String()
			} else {
				snat = "masquerade to :" + ports[0].String()
			}
			w("add rule %s nat_post %s%s", t, coneOutbound(n, ports), snat)
		}
	}
	w("add rule %s nat_post jump edge_nat", t) // 使用者的轉發規則優先
	// 排在轉發規則之後、SSL 解密之前：要封鎖的連線若先被解密代理接手，就不會經過轉送的檢查。
	nftDNS(w, t, p.DNS, o)
	if p.Inspect.Enabled {
		for _, m := range inspectMatches(p.Inspect) {
			// 放在轉發規則之後，不影響既有的連接埠轉發。
			w("add rule %s nat_pre %s fib daddr type != local tcp dport %s %s redirect to :%d",
				t, m, portSet(p.Inspect.PortRanges()), markSet("ct", markInspect, markInspect), o.InspectPort)
		}
	}
	nftApps(w, t, p, o)
	return b.String(), objs
}

// nftOpenings 產生取代自動放行連接埠的交易內容。獨立一條鏈，更新時不必重建使用者的規則。
func nftOpenings(os []Opening) string {
	var b strings.Builder
	t := "inet " + nftTable
	fmt.Fprintf(&b, "flush chain %s auto_in\n", t)
	for _, o := range os {
		dst := side{}
		if o.Dst.IsValid() {
			dst.ps = []netip.Prefix{netip.PrefixFrom(o.Dst, o.Dst.BitLen())}
		}
		for _, a := range addrMatches(side{ps: o.Src}, dst, inlineSet) {
			fmt.Fprintf(&b, "add rule %s auto_in %s%s%s dport %d accept\n", t, ifaceMatch("iifname", o.Ifaces), a, o.Proto, o.Port)
		}
	}
	return b.String()
}

// insideNets 是會使用共用上網的內部位址；公開位址不轉換，直接以原本的位址連出。
const insideNets = "10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16"

// nftEdge 產生取代對外介面處理方式的交易內容。執行到這裡的都是新連線，而且沒有符合任何允許的規則。
func nftEdge(e Edge) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	t := "inet " + nftTable
	w("flush chain %s edge\nflush chain %s edge_nat", t, t)
	if e.Drop && len(e.WANs) > 0 {
		from := ifaceMatch("iifname", e.WANs)
		for i, ps := range [][]string{joinFamily(e.Near, false), joinFamily(e.Near, true)} {
			if len(ps) > 0 {
				w("add rule %s edge %s%s saddr { %s } return", t, from, families[i].proto, strings.Join(ps, ", "))
			}
		}
		// DHCPv6 的回覆與 IPv6 群組管理是線路運作的必要條件，來源一定是同一段線路上的設備。
		w("add rule %s edge %sip6 saddr fe80::/10 udp dport 546 return", t, from)
		w("add rule %s edge %sicmpv6 type { mld-listener-query, mld-listener-report, mld2-listener-report } return", t, from)
		w("add rule %s edge %scounter name c_fw drop", t, from)
	}
	if len(e.Share) > 0 {
		w("add rule %s edge_nat %sip saddr { %s } fib saddr type != local masquerade", t, ifaceMatch("oifname", e.Share), insideNets)
	}
	return b.String()
}

// joinFamily 選出指定 IP 版本的網段。
func joinFamily(ps []netip.Prefix, v6 bool) []string {
	var out []string
	for _, p := range policy.MergePrefixes(ps) {
		if p.Addr().Is6() == v6 {
			out = append(out, p.String())
		}
	}
	return out
}

// nftForwarded 放行由轉發規則產生的流量；排在使用者的規則之後。
func nftForwarded(add func(string), p policy.Policy, gateway bool) {
	if !gateway {
		return
	}
	// 建立了轉發規則就代表允許該流量；要擋特定來源時，用上面的防火牆規則先擋。
	// 導向解密代理的連線不是轉發規則，仍要依防火牆規則與預設動作決定。
	add("ct status dnat " + markIs("ct", markInspect, 0) + " accept")
	for _, n := range p.NAT {
		if n.Enabled && n.Mode == "fullcone" {
			ports, _ := policy.ParsePorts(n.Ports)
			add(coneOutbound(n, ports) + "accept")
		}
	}
}

// inspectMatches 產生 SSL 解密檢查的來源與排除條件，IPv4 與 IPv6 各一條。
func inspectMatches(i policy.InspectPolicy) []string {
	s4, s6 := policy.Split(policy.MergePrefixes(i.Src))
	d4, d6 := policy.Split(policy.MergePrefixes(i.ExemptDst))
	var out []string
	for k, v := range [][2][]netip.Prefix{{s4, d4}, {s6, d6}} {
		if len(v[0]) == 0 {
			continue
		}
		f := families[k]
		m := fmt.Sprintf("%s saddr { %s } %s saddr != @allow%s", f.proto, joinPrefixes(v[0]), f.proto, f.n)
		if len(v[1]) > 0 {
			m += fmt.Sprintf(" %s daddr != { %s }", f.proto, joinPrefixes(v[1]))
		}
		out = append(out, m)
	}
	return out
}

// nftApps 產生應用程式控制的規則。
//
// 連線標記記錄每條連線的狀態：待判定的才送到程式，判定完成後全程留在核心內處理。
// SYN 封包不送到程式，因此 SYN 洪水不會佔用判定佇列。
func nftApps(w func(string, ...any), t string, p policy.Policy, o Options) {
	for _, c := range []string{"app", "app_mark", "app_pending"} {
		w("flush chain %s %s", t, c)
	}
	app := func(s string) { w("add rule %s app %s", t, s) }
	if p.Inspect.Enabled {
		// HTTP/3 走 UDP，無法解密；拒絕後瀏覽器會改用可檢查的 TCP。
		for _, m := range inspectMatches(p.Inspect) {
			app(m + " udp dport " + portSet(p.Inspect.PortRanges()) + " goto app_block")
		}
	}
	if !p.Apps.Enabled {
		return
	}
	app(markIs("ct", markMask, markAllow) + " accept")
	app(markIs("ct", markMask, markBlock) + " goto app_block")
	for _, f := range families {
		app(f.proto + " saddr @allow" + f.n + " accept")
	}
	pend := "ct state new meta l4proto { tcp, udp } " + markIs("ct", markMask, 0) + " "
	for _, m := range addrMatches(side{ps: p.Apps.Src}, side{}, inlineSet) {
		app(pend + m + markSet("ct", markMask, markPending))
	}
	app(markIs("ct", markMask, markPending) + " jump app_pending")
	pending := func(s string) { w("add rule %s app_pending %s", t, s) }
	if !p.Apps.AllowQUIC {
		pending("udp dport 443 " + markSet("ct", markMask, markBlock) + " goto app_block")
	}
	// 帶有內容的 SYN（TCP Fast Open）會讓開頭內容躲過檢查；丟棄後用戶端會改用一般連線。
	pending("tcp flags & syn == syn meta length > 100 drop")
	pending("tcp flags & (syn | rst) != 0 accept")
	queue := "queue to "
	if o.AppFailOpen {
		queue = "queue flags bypass to "
	}
	n := o.queueWorkers()
	pending(fmt.Sprintf("meta l4proto tcp %s%s", queue, policy.PortRange{Lo: queueBase, Hi: uint16(queueBase + n - 1)}))
	pending(fmt.Sprintf("meta l4proto udp %s%s", queue, policy.PortRange{Lo: uint16(queueBase + n), Hi: uint16(queueBase + 2*n - 1)}))

	// 程式的判定寫在封包標記，這裡轉存到連線標記並清掉封包標記。
	for _, v := range []struct {
		value uint32
		next  string
	}{{markAllow, "accept"}, {markBlock, "goto app_block"}} {
		w("add rule %s app_mark %s %s %s %s", t, markIs("meta", markMask, v.value),
			markSet("ct", markMask, v.value), markSet("meta", markMask, 0), v.next)
	}
}

// coneOutbound 產生 Full Cone 主機「主動連出」的比對條件。
func coneOutbound(n policy.NAT, ports []policy.PortRange) string {
	fam := families[0].proto
	if n.Target.Is6() {
		fam = families[1].proto
	}
	return fmt.Sprintf("%s saddr %s %sth sport %s ", fam, n.Target, protoMatch(n.Proto, nil), portSet(ports))
}

// nftBlocks 產生更新封鎖名單的交易內容。
func nftBlocks(add []Block, del []netip.Prefix, flush bool) string {
	var b strings.Builder
	if flush {
		fmt.Fprintf(&b, "flush set inet %s block4\nflush set inet %s block6\n", nftTable, nftTable)
	}
	d4, d6 := policy.Split(del)
	for i, ps := range [][]netip.Prefix{d4, d6} {
		if len(ps) > 0 {
			fmt.Fprintf(&b, "delete element inet %s block%s { %s }\n", nftTable, families[i].n, joinPrefixes(ps))
		}
	}
	for _, f := range families {
		var els []string
		for _, bl := range add {
			if bl.Prefix.Addr().Is4() == (f.n == "4") {
				els = append(els, fmt.Sprintf("%s timeout %ds", bl.Prefix, max(1, int(bl.TTL.Seconds()))))
			}
		}
		if len(els) > 0 {
			fmt.Fprintf(&b, "add element inet %s block%s { %s }\n", nftTable, f.n, strings.Join(els, ", "))
		}
	}
	return b.String()
}

// nftFeed 產生取代動態名單的交易內容。
func nftFeed(ps []netip.Prefix) string {
	var b strings.Builder
	v4, v6 := policy.Split(ps)
	for i, list := range [][]netip.Prefix{v4, v6} {
		fmt.Fprintf(&b, "flush set inet %s feed%s\n", nftTable, families[i].n)
		if len(list) > 0 {
			fmt.Fprintf(&b, "add element inet %s feed%s { %s }\n", nftTable, families[i].n, joinPrefixes(list))
		}
	}
	return b.String()
}
