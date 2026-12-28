package sdwan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// 本功能專用的路由表與政策路由優先順序。範圍內的內容都由本程式管理，不屬於目前設定的會被移除。
const (
	tableBase = 7000 // 7000 為沒有標記的流量；7000+編號 為各線路

	prefMain  = 20000 // 先查 main，但忽略預設路由：內部網段與明確設定的路由永遠優先
	prefMark  = 20010 // 依標記
	prefFrom  = 20100 // 依本機位址：從哪條線路的位址送出，就走哪條線路
	prefOther = 20200 // 其餘流量
	prefEnd   = 20299
)

// nlFamily 把 IPv4、IPv6 的索引轉成 netlink 的值。
func nlFamily(v int) int { return [2]int{netlink.FAMILY_V4, netlink.FAMILY_V6}[v] }

// hasV6 回報系統是否啟用 IPv6。
func hasV6() bool {
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

// path 是一條線路在某個 IP 版本的出口。
type path struct {
	ok    bool
	index int
	gw    netip.Addr // 無效時代表點對點介面，不需要閘道
}

// netState 是從系統讀到的線路狀態。
type netState struct {
	paths [2]path
	addrs [2][]netip.Addr
	link  bool // 介面存在、已啟用且線路接上
}

// isDefault 判斷是否為預設路由；不同版本的核心以 nil 或 0.0.0.0/0 表示。
func isDefault(n *net.IPNet) bool {
	if n == nil {
		return true
	}
	ones, _ := n.Mask.Size()
	return ones == 0 && n.IP.IsUnspecified()
}

// readNet 讀取各線路目前的介面、位址與閘道。
func readNet(lines []Line) (map[int]netState, error) {
	out := map[int]netState{}
	byIndex := map[int]int{}
	for _, l := range lines {
		if !l.Enabled {
			continue
		}
		var st netState
		dev, err := netlink.LinkByName(l.Iface)
		if err == nil {
			a := dev.Attrs()
			// ppp 等介面的 OperState 固定為 unknown，因此只看啟用與載波旗標。
			st.link = a.Flags&net.FlagUp != 0 && a.RawFlags&unix.IFF_RUNNING != 0
			st.paths[0].index, st.paths[1].index = a.Index, a.Index
			byIndex[a.Index] = l.ID
			addrs, err := netlink.AddrList(dev, netlink.FAMILY_ALL)
			if err != nil {
				return nil, err
			}
			for _, x := range addrs {
				ip, ok := netip.AddrFromSlice(x.IP)
				if ip = ip.Unmap(); !ok || x.Scope != int(netlink.SCOPE_UNIVERSE) || x.Flags&unix.IFA_F_TENTATIVE != 0 {
					continue
				}
				v := 0
				if ip.Is6() {
					v = 1
				}
				st.addrs[v] = append(st.addrs[v], ip)
			}
		} else if !errors.As(err, new(netlink.LinkNotFoundError)) {
			return nil, err
		}
		out[l.ID] = st
	}
	for v := range fams {
		if v == 1 && !hasV6() {
			break
		}
		routes, err := netlink.RouteListFiltered(nlFamily(v), &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, err
		}
		metric := map[int]int{}
		for _, r := range routes {
			if !isDefault(r.Dst) || r.Type != unix.RTN_UNICAST {
				continue
			}
			hops := r.MultiPath
			if len(hops) == 0 {
				hops = []*netlink.NexthopInfo{{LinkIndex: r.LinkIndex, Gw: r.Gw}}
			}
			for _, h := range hops {
				id, ours := byIndex[h.LinkIndex]
				if old, seen := metric[id]; !ours || seen && old <= r.Priority {
					continue
				}
				metric[id] = r.Priority
				gw, _ := netip.AddrFromSlice(h.Gw)
				st := out[id]
				st.paths[v] = path{ok: true, index: h.LinkIndex, gw: gw.Unmap()}
				out[id] = st
			}
		}
	}
	for _, l := range lines {
		st, ok := out[l.ID]
		if !ok {
			continue
		}
		for v, g := range [2]netip.Addr{l.Gateway4, l.Gateway6} {
			p := &st.paths[v]
			if g.IsValid() && p.index != 0 && (v == 0 || hasV6()) {
				p.ok, p.gw = true, g
			}
			p.ok = p.ok && st.link && len(st.addrs[v]) > 0
		}
		out[l.ID] = st
	}
	return out, nil
}

// foreignAddrs 列出介面上不是由本系統設定的位址。ppp 為 true 時，介面必須不存在或是撥號介面。
func foreignAddrs(name string, ours []netip.Prefix, ppp bool) ([]string, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		if ppp {
			return nil, nil
		}
		return nil, fmt.Errorf("找不到網路介面 %s", name)
	}
	if ppp {
		if l.Attrs().EncapType != "ppp" {
			return nil, fmt.Errorf("名稱 %s 已由其他網路介面使用，請先更改那個介面的名稱", name)
		}
		return nil, nil
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range addrs {
		ip, _ := netip.AddrFromSlice(a.IP)
		// 核心自動產生的 IPv6 位址不代表作業系統正在管理這張網卡。
		if ip = ip.Unmap(); a.Scope != int(netlink.SCOPE_UNIVERSE) || ip.Is6() && a.Flags&unix.IFA_F_PERMANENT == 0 {
			continue
		}
		if !slices.ContainsFunc(ours, func(p netip.Prefix) bool { return p.Addr() == ip }) {
			out = append(out, a.IPNet.String())
		}
	}
	return out, nil
}

// anyNet 是該 IP 版本的整個位址範圍。
func anyNet(v int) *net.IPNet {
	if v == 1 {
		return &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	}
	return &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
}

// wantRoutes 產生路由表內容。main 是沒有標記的流量目前使用的線路，0 代表沒有。
func wantRoutes(v int, nets map[int]netState, main int) []netlink.Route {
	var out []netlink.Route
	add := func(table int, p path) {
		r := netlink.Route{Family: nlFamily(v), Table: table, Dst: anyNet(v), LinkIndex: p.index, Priority: 1, Protocol: unix.RTPROT_STATIC, Type: unix.RTN_UNICAST}
		if p.gw.IsValid() {
			r.Gw, r.Flags = p.gw.AsSlice(), int(netlink.FLAG_ONLINK)
		} else if v == 0 {
			r.Scope = netlink.SCOPE_LINK
		}
		out = append(out, r)
	}
	for id, st := range nets {
		if st.paths[v].ok {
			add(tableBase+id, st.paths[v])
			if id == main {
				add(tableBase, st.paths[v])
			}
		}
		// 線路失效時明確回報無法到達；若讓查詢繼續往下，指定線路的流量會從其他線路洩漏出去。
		out = append(out, netlink.Route{Family: nlFamily(v), Table: tableBase + id, Dst: anyNet(v), Priority: 1000000, Protocol: unix.RTPROT_STATIC, Type: unix.RTN_UNREACHABLE})
	}
	return out
}

// routeKey 是比較路由用的文字。核心會把 IPv6 的 unreachable 路由掛在 lo，因此不比較它的介面。
func routeKey(r netlink.Route) string {
	if r.Type == unix.RTN_UNREACHABLE {
		return fmt.Sprintf("%d unreachable %d", r.Table, r.Priority)
	}
	gw, _ := netip.AddrFromSlice(r.Gw)
	return fmt.Sprintf("%d %d %s %d", r.Table, r.LinkIndex, gw.Unmap(), r.Priority)
}

// ruleSpec 是一條政策路由。
type ruleSpec struct {
	pref, table int
	mark        uint32
	from        netip.Addr
	noDefault   bool // 忽略預設路由
}

// wantRules 產生政策路由。
func wantRules(v int, nets map[int]netState) []ruleSpec {
	out := []ruleSpec{{pref: prefMain, table: unix.RT_TABLE_MAIN, noDefault: true}, {pref: prefOther, table: tableBase}}
	for id, st := range nets {
		out = append(out, ruleSpec{pref: prefMark + id, table: tableBase + id, mark: lineMark(id)})
		for _, a := range st.addrs[v] {
			out = append(out, ruleSpec{pref: prefFrom + id, table: tableBase + id, from: a})
		}
	}
	return out
}

// netlinkRule 轉成 netlink 使用的型別。
func (s ruleSpec) netlinkRule(v int) *netlink.Rule {
	r := netlink.NewRule()
	r.Family, r.Priority, r.Table = nlFamily(v), s.pref, s.table
	if s.noDefault {
		r.SuppressPrefixlen = 0
	}
	if s.mark != 0 {
		mask := uint32(Mark)
		r.Mark, r.Mask = s.mark, &mask
	}
	if s.from.IsValid() {
		r.Src = &net.IPNet{IP: s.from.AsSlice(), Mask: net.CIDRMask(s.from.BitLen(), s.from.BitLen())}
	}
	return r
}

// parseRule 把核心內的規則轉回 ruleSpec，用於比較。
func parseRule(r netlink.Rule) ruleSpec {
	s := ruleSpec{pref: r.Priority, table: r.Table, mark: r.Mark, noDefault: r.SuppressPrefixlen == 0}
	if r.Src != nil {
		a, _ := netip.AddrFromSlice(r.Src.IP)
		s.from = a.Unmap()
	}
	return s
}

// syncRoutes 讓核心的路由表與政策路由符合需要的內容；先加後刪，過程中不會有空窗。
// nets 為 nil 時移除全部，恢復成系統原本的路由。
func syncRoutes(nets map[int]netState, main [2]int) error {
	var errs []error
	for v := range fams {
		if v == 1 && !hasV6() {
			break
		}
		var routes []netlink.Route
		var rules []ruleSpec
		// 沒有任何線路具備這個 IP 版本時完全不介入，系統原有的連線能力不受影響。
		managed := v == 0
		for _, st := range nets {
			managed = managed || st.paths[v].ok
		}
		if len(nets) > 0 && managed {
			routes, rules = wantRoutes(v, nets, main[v]), wantRules(v, nets)
		}
		var have []netlink.Route
		for t := tableBase; t <= tableBase+MaxLines; t++ {
			rs, err := netlink.RouteListFiltered(nlFamily(v), &netlink.Route{Table: t}, netlink.RT_FILTER_TABLE)
			if err != nil && !errors.Is(err, unix.ENOENT) { // 路由表尚未建立
				return err
			}
			have = append(have, rs...)
		}
		want := map[string]bool{}
		for i := range routes {
			k := routeKey(routes[i])
			want[k] = true
			if slices.ContainsFunc(have, func(r netlink.Route) bool { return routeKey(r) == k }) {
				continue
			}
			if err := netlink.RouteReplace(&routes[i]); err != nil {
				errs = append(errs, fmt.Errorf("無法設定路由表 %d：%w", routes[i].Table, err))
			}
		}
		cur, err := netlink.RuleList(nlFamily(v))
		if err != nil {
			return err
		}
		for _, s := range rules {
			if !slices.ContainsFunc(cur, func(r netlink.Rule) bool { return parseRule(r) == s }) {
				if err := netlink.RuleAdd(s.netlinkRule(v)); err != nil && !errors.Is(err, unix.EEXIST) {
					errs = append(errs, fmt.Errorf("無法設定政策路由：%w", err))
				}
			}
		}
		for _, r := range cur {
			if r.Priority < prefMain || r.Priority > prefEnd || slices.Contains(rules, parseRule(r)) {
				continue
			}
			r.Family = nlFamily(v)
			if err := netlink.RuleDel(&r); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, err)
			}
		}
		// 取代既有路由時，核心可能已經移除舊的項目，因此忽略「不存在」。
		for i := range have {
			if !want[routeKey(have[i])] {
				if err := netlink.RouteDel(&have[i]); err != nil && !errors.Is(err, unix.ESRCH) {
					errs = append(errs, err)
				}
			}
		}
	}
	return errors.Join(errs...)
}

// watchNet 在介面、位址或路由改變時送出訊號，直到 ctx 結束。
func watchNet(ctx context.Context, signal func()) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	groups := uint32(unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV6_ROUTE)
	err = errors.Join(unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}),
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}))
	if err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	for ctx.Err() == nil {
		_, _, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case err == nil, errors.Is(err, unix.ENOBUFS): // 通知太多而遺失時，重新讀取一次即可
			signal()
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
		default:
			return err
		}
	}
	return nil
}

// flushConns 刪除一條線路上的連線紀錄。線路中斷或位址改變後，舊連線的位址轉換已經失效；
// 刪除後，用戶端重試時會立即改走正常的線路，不必等到逾時。
func flushConns(id, v int) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	const ctDelete, ctaMark, ctaMarkMask = 2, 8, 21
	msg := make([]byte, 20, 40)
	binary.NativeEndian.PutUint16(msg[4:], unix.NFNL_SUBSYS_CTNETLINK<<8|ctDelete)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	msg[16] = byte(nlFamily(v))
	for _, a := range [][2]uint32{{ctaMark, lineMark(id)}, {ctaMarkMask, Mark}} {
		msg = binary.NativeEndian.AppendUint16(msg, 8)
		msg = binary.NativeEndian.AppendUint16(msg, uint16(a[0]))
		msg = binary.BigEndian.AppendUint32(msg, a[1])
	}
	binary.NativeEndian.PutUint32(msg, uint32(len(msg)))
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n >= 20 && binary.NativeEndian.Uint16(buf[4:]) == unix.NLMSG_ERROR {
		if code := int32(binary.NativeEndian.Uint32(buf[16:])); code != 0 {
			return unix.Errno(-code)
		}
	}
	return nil
}

// phys 找出介面底層的實體介面：沿著 VLAN 等虛擬介面往下，直到沒有單一的下層為止。
func phys(name string) string {
	for range 8 {
		lower, _ := filepath.Glob(filepath.Join("/sys/class/net", name, "lower_*"))
		if len(lower) != 1 {
			break
		}
		name = strings.TrimPrefix(filepath.Base(lower[0]), "lower_")
	}
	return name
}

// ifaceBytes 讀取介面的累計收送位元組數。
func ifaceBytes(name string) (rx, tx uint64) {
	return sysUint("/sys/class/net/" + name + "/statistics/rx_bytes"), sysUint("/sys/class/net/" + name + "/statistics/tx_bytes")
}

// sysUint 讀取系統檔案中的數字；讀不到時回傳 0。
func sysUint(path string) uint64 {
	b, _ := os.ReadFile(path)
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

// strictFilter 回報介面的來源檢查是否會丟棄備援線路的封包。
// 嚴格模式只有在檢查時一併考慮標記，才知道封包應該從這條線路進來。
func strictFilter(iface string) bool {
	conf := func(name, key string) uint64 { return sysUint("/proc/sys/net/ipv4/conf/" + name + "/" + key) }
	return max(conf("all", "rp_filter"), conf(iface, "rp_filter")) == 1 && conf("all", "src_valid_mark") == 0 && conf(iface, "src_valid_mark") == 0
}

// forwarding 回報系統是否開啟 IPv4 轉送。
func forwarding() bool { return sysUint("/proc/sys/net/ipv4/ip_forward") == 1 }
