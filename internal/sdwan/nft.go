package sdwan

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"scrubd/internal/policy"
)

// 本檔只產生 nftables 規則文字，不碰系統。寫入的內容只有數字、netip 型別、固定字串，
// 以及通過格式檢查的介面名稱。使用獨立的表，不影響防火牆與清洗規則。

const table = "scrubd_wan"

// markShift 是線路編號在標記中的位移。
const markShift = 16

// lineMark 是線路對應的標記值。
func lineMark(id int) uint32 { return uint32(id) << markShift }

// LineMark 是線路對應的標記值，供其他模組讓封包固定走這條線路。
func LineMark(id int) uint32 { return lineMark(id) }

// setMark 產生只改動線路位元的標記設定；target 為 ct 或 meta。
func setMark(target string, id int) string {
	return fmt.Sprintf("%s mark set %s mark and 0x%08x or 0x%08x", target, target, ^uint32(Mark), lineMark(id))
}

// fam 是 IPv4 或 IPv6 在 nftables 內的寫法。
type fam struct{ n, typ, proto, nfproto string }

var fams = [2]fam{{"4", "ipv4_addr", "ip", "ipv4"}, {"6", "ipv6_addr", "ip6", "ipv6"}}

// choice 是一條規則目前的選擇結果。
type choice struct {
	all    []share // 所有設定的線路與權重，順序固定
	usable []int   // 目前可以使用的線路
	drop   bool    // 沒有線路可用時丟棄
}

// share 是一條線路與它的權重。
type share struct{ id, weight int }

// buckets 是負載平衡的分格數。
const buckets = 240

// allot 依權重把 n 格分給各線路，回傳依序排列的線路編號；餘數給小數部分最大的線路。
func allot(n int, ls []share) []int {
	total := 0
	for _, l := range ls {
		total += l.weight
	}
	if total == 0 {
		return nil
	}
	counts, order, left := make([]int, len(ls)), make([]int, len(ls)), n
	for i, l := range ls {
		counts[i], order[i] = n*l.weight/total, i
		left -= counts[i]
	}
	slices.SortStableFunc(order, func(a, b int) int { return n*ls[b].weight%total - n*ls[a].weight%total })
	for _, i := range order[:left] {
		counts[i]++
	}
	out := make([]int, 0, n)
	for i, l := range ls {
		for range counts[i] {
			out = append(out, l.id)
		}
	}
	return out
}

// spread 決定每一格由哪條線路負責。線路中斷時，只有它原本負責的格子會重新分配，
// 走其他線路的來源不會因此改變對外位址。
func spread(all []share, usable []int) []int {
	alive := slices.DeleteFunc(slices.Clone(all), func(s share) bool { return !slices.Contains(usable, s.id) })
	if len(alive) == 0 {
		return nil
	}
	out := allot(buckets, all)
	for _, s := range all {
		if slices.Contains(usable, s.id) {
			continue
		}
		var lost []int
		for i, id := range out {
			if id == s.id {
				lost = append(lost, i)
			}
		}
		for k, id := range allot(len(lost), alive) {
			out[lost[k]] = id
		}
	}
	return out
}

// verdict 產生把連線交給線路的動作。
func (c choice) verdict(f fam, u Strategy) string {
	if u.Mode != ModeBalance || len(c.usable) == 1 {
		return fmt.Sprintf("goto l_%d", c.usable[0])
	}
	key := "numgen random"
	switch u.Stick {
	case StickSource:
		key = "jhash " + f.proto + " saddr"
	case StickPair:
		key = "jhash " + f.proto + " saddr . " + f.proto + " daddr"
	}
	seed := ""
	if u.Stick != StickSession {
		seed = " seed 0x5c0b1e" // 固定種子，重新套用後同一來源仍走同一條線路
	}
	bs := spread(c.all, c.usable)
	var parts []string
	for i := 0; i < len(bs); {
		j := i
		for j+1 < len(bs) && bs[j+1] == bs[i] {
			j++
		}
		parts = append(parts, fmt.Sprintf("%s : goto l_%d", policy.PortRange{Lo: uint16(i), Hi: uint16(j)}, bs[i]))
		i = j + 1
	}
	return fmt.Sprintf("%s mod %d%s vmap { %s }", key, buckets, seed, strings.Join(parts, ", "))
}

// join 以逗號串接網段。
func join(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

// match 產生規則在指定 IP 版本的比對條件；不可能符合時回傳 false。
func (r *Rule) match(i, v int) (string, bool) {
	f, m := fams[v], "meta nfproto "+fams[v].nfproto+" "
	if len(r.IfIn) > 0 {
		m += `iifname { "` + strings.Join(r.IfIn, `", "`) + `" } `
	}
	for _, x := range []struct {
		key string
		ps  []netip.Prefix
	}{{"saddr", r.Src}, {"daddr", r.Dst}} {
		if len(x.ps) == 0 {
			continue
		}
		v4, v6 := policy.Split(policy.MergePrefixes(x.ps))
		ps := [2][]netip.Prefix{v4, v6}[v]
		if len(ps) == 0 { // 有限制但沒有這個版本的項目，不能當成不限制
			return "", false
		}
		m += f.proto + " " + x.key + " { " + join(ps) + " } "
	}
	switch r.Proto {
	case "tcp", "udp":
		m += "meta l4proto " + r.Proto + " "
	case "tcp+udp":
		m += "meta l4proto { tcp, udp } "
	case "icmp":
		m += "meta l4proto { icmp, ipv6-icmp } "
	}
	if ports, _ := policy.ParsePorts(r.Ports); ports != nil {
		parts := make([]string, len(ports))
		for k, p := range ports {
			parts[k] = p.String()
		}
		m += "th dport { " + strings.Join(parts, ", ") + " } "
	}
	if r.ByApp() {
		if r.Proto == "any" {
			m += "meta l4proto { tcp, udp } "
		}
		m += fmt.Sprintf("%s daddr . meta l4proto . th dport @%s ", f.proto, appSet(i, v))
	}
	return m, true
}

// appSet 是第 i 條規則已辨識目的地的集合名稱。
func appSet(i, v int) string { return fmt.Sprintf("a_%d_%s", i, fams[v].n) }

// hitCounter 是第 i 條規則的命中計數器名稱。
func hitCounter(i int) string { return fmt.Sprintf("h_%d", i) }

// maxLearned 是每條規則、每個 IP 版本記住的目的地上限。
const maxLearned = 16384

// nftBase 產生固定的部分：線路標記、回程沿用同一條線路、位址轉換。
func nftBase(c Config) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table inet %s\ndelete table inet %s\ntable inet %s {", table, table, table)
	var restore, ifs []string
	for i, r := range c.Rules {
		w(" counter %s { }", hitCounter(i))
		if r.ByApp() {
			for v, f := range fams {
				w(" set %s { type %s . inet_proto . inet_service; flags timeout; size %d; }", appSet(i, v), f.typ, maxLearned)
			}
		}
	}
	for _, l := range c.Lines {
		if !l.Enabled {
			continue
		}
		// l_ 用於新連線：記住選定的線路；r_ 用於既有連線：把記住的線路套回封包。
		w(" chain l_%d { %s; %s; accept; }", l.ID, setMark("ct", l.ID), setMark("meta", l.ID))
		w(" chain r_%d { %s; accept; }", l.ID, setMark("meta", l.ID))
		restore = append(restore, fmt.Sprintf("0x%08x : goto r_%d", lineMark(l.ID), l.ID))
		ifs = append(ifs, `"`+l.Iface+`"`)
	}
	set, vmap := "{ "+strings.Join(ifs, ", ")+" }", fmt.Sprintf("ct mark and 0x%08x vmap { %s }", Mark, strings.Join(restore, ", "))
	w(" chain pick { }")
	w(" chain wan_pre {\n  type filter hook prerouting priority mangle + 5; policy accept;\n  iif lo accept\n  %s", vmap)
	// 從某條線路連入的連線，回覆也必須走同一條，否則對方會收到來自陌生位址的回應。
	for _, l := range c.Lines {
		if l.Enabled {
			w("  iifname \"%s\" goto l_%d", l.Iface, l.ID)
		}
	}
	// 啟用前就存在的連線沿用原本的路徑；中途換線會讓位址轉換失效。
	w("  ct state != new accept")
	w("  fib daddr type != unicast accept")
	w("  fib daddr oifname != %s accept", set) // 內部網段之間的流量
	w("  goto pick\n }")
	w(" chain wan_out {\n  type route hook output priority mangle; policy accept;\n  oif lo accept\n  ct direction reply %s\n }", vmap)
	// PPPoE 等線路的 MTU 較小；不調整的話，走這些線路的 TCP 連線可能卡住。
	w(" chain wan_fwd {\n  type filter hook forward priority mangle; policy accept;")
	w("  oifname %s tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n }", set)
	// 排在使用者自訂的轉發規則之後；已經轉換過的連線不會再轉換。
	w(" chain wan_post {\n  type nat hook postrouting priority srcnat + 5; policy accept;")
	for _, l := range c.Lines {
		for v, on := range [2]bool{l.NAT4, l.NAT6} {
			if l.Enabled && on {
				w("  meta nfproto %s oifname \"%s\" fib saddr type != local masquerade", fams[v].nfproto, l.Iface)
			}
		}
	}
	w(" }\n}")
	return b.String()
}

// nftPick 產生目前的選路結果。每次都以單一交易取代整條鏈，過程中不會有空窗。
// picks 依規則順序排列，最後一項是預設選路。
func nftPick(c Config, picks [][2]choice) string {
	var b strings.Builder
	add := func(s string) { fmt.Fprintf(&b, "add rule inet %s pick %s\n", table, s) }
	fmt.Fprintf(&b, "flush chain inet %s pick\n", table)
	for i := range c.Rules {
		r := &c.Rules[i]
		if !r.Enabled {
			continue
		}
		for v := range fams {
			x := picks[i][v]
			m, ok := r.match(i, v)
			if !ok || len(x.usable) == 0 && !x.drop {
				continue // 沒有線路可用時，繼續比對下一條規則
			}
			action := "drop"
			if len(x.usable) > 0 {
				action = x.verdict(fams[v], r.Use)
			}
			add(m + "counter name " + hitCounter(i) + " " + action)
		}
	}
	for v, x := range picks[len(c.Rules)] {
		if len(x.usable) > 0 {
			add("meta nfproto " + fams[v].nfproto + " " + x.verdict(fams[v], c.Default))
		}
	}
	return b.String()
}
