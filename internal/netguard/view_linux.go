//go:build linux

package netguard

import (
	"cmp"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// maxRoutes 是納入判斷的路由上限；更多時（例如收完整路由表的 BGP 路由器）規則會過大。
const maxRoutes = 1024

// zone 判斷位址是否屬於私有或業者共用（CGNAT）的範圍。
func zone(a netip.Addr) bool {
	return a.IsPrivate() || a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// readView 讀取目前的介面、位址、路由與鄰居。wans 是已知的對外介面，另外加上有預設路由的介面。
// tooMany 代表路由過多，無法判斷迴圈。
func readView(wans []string) (v View, tooMany bool, err error) {
	links, err := netlink.LinkList()
	if err != nil {
		return v, false, err
	}
	names, wan := map[int]string{}, map[string]bool{}
	for _, l := range links {
		a := l.Attrs()
		if a.Flags&net.FlagLoopback == 0 && ifaceRE.MatchString(a.Name) {
			names[a.Index] = a.Name
		}
	}
	for _, n := range wans {
		wan[n] = true
	}
	macs := map[string]string{}
	neighs, err := netlink.NeighList(0, 0)
	if err != nil {
		return v, false, err
	}
	for _, n := range neighs {
		if ip, ok := netip.AddrFromSlice(n.IP); ok && len(n.HardwareAddr) == 6 {
			macs[strconv.Itoa(n.LinkIndex)+" "+ip.Unmap().String()] = n.HardwareAddr.String()
		}
	}
	for _, f := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if _, err := os.Stat("/proc/net/if_inet6"); f == netlink.FAMILY_V6 && err != nil {
			continue
		}
		rs, err := netlink.RouteListFiltered(f, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return v, false, err
		}
		for _, r := range rs {
			if r.Type != unix.RTN_UNICAST {
				continue
			}
			hops := r.MultiPath
			if len(hops) == 0 {
				hops = []*netlink.NexthopInfo{{LinkIndex: r.LinkIndex, Gw: r.Gw}}
			}
			for _, h := range hops {
				name := names[h.LinkIndex]
				if name == "" {
					continue
				}
				dst, ok := prefix(r.Dst)
				if !ok || dst.Bits() == 0 {
					wan[name] = true
					continue
				}
				if dst.Addr().IsLinkLocalUnicast() || dst.Addr().IsMulticast() {
					continue
				}
				gw, _ := netip.AddrFromSlice(h.Gw)
				gw = gw.Unmap()
				x := Route{Iface: name, Dst: dst, Gw: gw}
				if gw.IsValid() {
					x.MAC = macs[strconv.Itoa(h.LinkIndex)+" "+gw.String()]
				}
				v.Routes = append(v.Routes, x)
			}
		}
	}
	if len(v.Routes) > maxRoutes {
		v.Routes, tooMany = nil, true
	}
	for _, l := range links {
		a := l.Attrs()
		if names[a.Index] == "" || a.Flags&net.FlagUp == 0 {
			continue
		}
		i := Iface{Name: a.Name, MTU: a.MTU, WAN: wan[a.Name]}
		if i.WAN {
			addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
			if err != nil {
				return v, false, err
			}
			i.Private = len(addrs) == 0 // 還沒有位址時無法判斷，先不檢查私有來源
			for _, x := range addrs {
				if ip, ok := netip.AddrFromSlice(x.IP); ok && zone(ip.Unmap()) {
					i.Private = true
				}
			}
		}
		v.Ifaces = append(v.Ifaces, i)
	}
	slices.SortFunc(v.Ifaces, func(a, b Iface) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(v.Routes, func(a, b Route) int {
		return cmp.Or(strings.Compare(a.Iface, b.Iface), a.Dst.Addr().Compare(b.Dst.Addr()), cmp.Compare(a.Dst.Bits(), b.Dst.Bits()), a.Gw.Compare(b.Gw))
	})
	v.Routes = slices.Compact(v.Routes)
	return v, tooMany, nil
}

// prefix 轉換路由目的；預設路由在部分核心沒有目的欄位。
func prefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	a, ok := netip.AddrFromSlice(n.IP)
	bits, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), bits), ok
}

// Check 是一項核心設定的檢查結果。
type Check struct {
	Key  string `json:"key"`
	Want string `json:"want"`
	Have string `json:"have"` // 讀不到時為空白
	OK   bool   `json:"ok"`
	Desc string `json:"desc"`
}

// checks 是建議的核心設定；由安裝腳本寫入，服務本身沒有更改的權限，只負責檢查。
var checks = []struct {
	key  string
	low  uint64 // 至少要有的值
	most uint64 // 不可超過的值
	desc string
}{
	{"net/ipv4/tcp_syncookies", 1, 2, "SYN 洪水時不耗用本機的連線佇列"},
	{"net/ipv4/tcp_max_syn_backlog", 4096, 1 << 32, "等待完成握手的連線數"},
	{"net/core/somaxconn", 4096, 1 << 32, "服務等待接受的連線數"},
	{"net/ipv4/icmp_echo_ignore_broadcasts", 1, 1, "不回應廣播 ping（Smurf 攻擊）"},
	{"net/ipv4/conf/all/accept_source_route", 0, 0, "不接受由傳送端指定路徑的封包"},
	{"net/netfilter/nf_conntrack_tcp_timeout_syn_recv", 1, 30, "未完成的連線儘快釋放"},
}

// sysctls 檢查核心設定。
func sysctls() []Check {
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		b, _ := os.ReadFile("/proc/sys/" + c.key)
		have := strings.TrimSpace(string(b))
		v, err := strconv.ParseUint(have, 10, 64)
		want := strconv.FormatUint(c.low, 10)
		if c.most == 30 {
			want = "≤ 30"
		} else if c.most > 2 {
			want = "≥ " + want
		}
		out = append(out, Check{strings.ReplaceAll(c.key, "/", "."), want, have, err == nil && v >= c.low && v <= c.most, c.desc})
	}
	// 載入 br_netfilter 後（多半由 Docker 載入），位址轉換會提早在網橋內發生；轉換後的目的若在同一個網橋埠，
	// 網橋不會把封包送回原來的埠。Docker 與 Kubernetes 可能需要這個設定，因此只提醒，不自動更改。
	const bridged = "net/bridge/bridge-nf-call-iptables"
	if b, err := os.ReadFile("/proc/sys/" + bridged); err == nil {
		have := strings.TrimSpace(string(b))
		out = append(out, Check{strings.ReplaceAll(bridged, "/", "."), "0", have, have == "0", "內網介面是網橋時，設為 0 才能讓同一個網橋埠後面的裝置用外部位址互連；Kubernetes 需要維持 1"})
	}
	return out
}
