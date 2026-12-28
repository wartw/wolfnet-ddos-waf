package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"scrubd/internal/admin"
	"scrubd/internal/autoopen"
	"scrubd/internal/config"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// portNeeds 收集目前啟用的功能需要放行的連接埠。每項功能只放行它需要的來源。
type portNeeds struct {
	cfg   atomic.Pointer[config.Config] // 目前生效的設定；在介面修改後會換成新的一份，內容不可更動
	deps  *admin.Deps
	admin *admin.Server // 建立管理介面後填入；nil 代表沒有啟用
}

// newPortNeeds 建立收集器。
func newPortNeeds(cfg *config.Config, deps *admin.Deps) *portNeeds {
	n := &portNeeds{deps: deps}
	n.cfg.Store(cfg)
	return n
}

// config 回傳目前生效的設定。
func (n *portNeeds) config() *config.Config { return n.cfg.Load() }

// update 在執行中套用新的設定，並立即核對放行內容。
func (n *portNeeds) update(cfg *config.Config) {
	n.cfg.Store(cfg)
	if n.deps.Ports != nil {
		n.deps.Ports.Kick()
	}
}

// configPorts 整理設定檔中的服務。
func configPorts(cfg *config.Config) []autoopen.Port {
	var out []autoopen.Port
	add := func(on bool, name, proto, listen string, src []netip.Prefix) {
		if p, ok := listening(name, proto, listen); on && ok {
			p.Src = src
			out = append(out, p)
		}
	}
	y, web, acme := cfg.Syslog, cfg.WebFilter, cfg.ACME
	add(y.Enabled, "Syslog", "udp", y.UDP, policy.MergePrefixes(y.Allow))
	add(y.Enabled, "Syslog", "tcp", y.TCP, policy.MergePrefixes(y.Allow))
	add(y.Enabled, "Syslog（TLS）", "tcp", y.TLS, policy.MergePrefixes(y.Allow))
	add(web.Enabled, "網站防護", "tcp", web.Listen, nil)
	add(web.Enabled && !acme.Enabled, "網站防護（轉到 HTTPS）", "tcp", web.HTTPListen, nil)
	add(acme.Enabled, "自動憑證", "tcp", acme.HTTPListen, nil) // 憑證機構的驗證來源不固定，無法限制
	add(cfg.EDR.Enabled, "主機代理", "tcp", cfg.EDR.Listen, nil)
	add(cfg.Bastion.Enabled, "堡壘機", "tcp", cfg.Bastion.Listen, nil)
	add(cfg.Bastion.Enabled && cfg.Bastion.Web.Enabled, "堡壘機 RDP 入口", "tcp", cfg.Bastion.Web.Listen, nil)
	return out
}

// listening 把監聽位址轉成連接埠；只聽本機的服務不需要放行。
func listening(name, proto, listen string) (autoopen.Port, bool) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return autoopen.Port{}, false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || host == "localhost" {
		return autoopen.Port{}, false
	}
	p := autoopen.Port{Name: name, Proto: proto, Port: uint16(n)}
	if a, err := netip.ParseAddr(host); err == nil && !a.IsUnspecified() {
		if a = a.Unmap().WithZone(""); a.IsLoopback() {
			return autoopen.Port{}, false
		}
		p.Dst = a
	}
	return p, true
}

// want 回傳目前應該放行的內容。
func (n *portNeeds) want() autoopen.Want {
	cfg := n.config()
	w := autoopen.Want{Ports: configPorts(cfg)}
	var p policy.Policy
	if n.deps.Policy != nil {
		p = n.deps.Policy.Get().Policy
	}
	if cfg.DNSFilter.Enabled {
		w.Ports = append(w.Ports, dnsPorts(uint16(cfg.DNSFilter.DNSPort), p.DNS, n.dhcpIfaces(), n.wanIfaces(), interfaces())...)
	}
	if n.admin != nil {
		// 沒有設定允許登入的來源時不自動放行：管理介面不該因為自動放行而對所有人開放。
		if src := n.admin.AllowedSources(); len(src) > 0 {
			if a, ok := listening("管理介面", "tcp", cfg.Admin.Listen); ok {
				a.Src = src
				w.Ports = append(w.Ports, a)
			}
		}
	}
	if !n.deps.Gateway {
		return w
	}
	wans := slices.DeleteFunc(n.wanIfaces(), func(n string) bool { return n == "" })
	slices.Sort(wans)
	w.Outside = slices.Compact(wans)
	if cfg.Firewall.Enabled && cfg.Firewall.WANProtect { // firewalld 的同區域轉送不分方向，要由本系統擋下外部連入
		w.Inside = insideOf(w.Outside, interfaces())
	}
	for _, r := range p.NAT {
		if !r.Enabled {
			continue
		}
		ports, _ := policy.ParsePorts(r.Ports)
		if r.TargetPort != 0 {
			ports = []policy.PortRange{{Lo: r.TargetPort, Hi: r.TargetPort}}
		}
		for _, proto := range strings.Split(r.Proto, "+") {
			for _, x := range ports {
				w.Forwards = append(w.Forwards, autoopen.Forward{Proto: proto, Lo: x.Lo, Hi: x.Hi, Target: r.Target})
			}
		}
	}
	return w
}

// insideOf 找出閘道後面的內部網路；找不到對外介面時不放行任何轉送。
func insideOf(wans []string, ifs []iface) []autoopen.Inside {
	if len(wans) == 0 {
		return nil
	}
	var out, near []autoopen.Inside
	for _, i := range ifs {
		switch {
		case slices.Contains(wans, i.name):
			if src := private(i.nets); len(src) > 0 {
				near = append(near, autoopen.Inside{Iface: i.name, Src: src})
			}
		case !containerNet(i.name) && slices.ContainsFunc(i.nets, notLinkLocal):
			out = append(out, autoopen.Inside{Iface: i.name})
		}
	}
	if len(out) == 0 { // 只有一張網卡時，內部裝置與上游在同一個介面
		return near
	}
	return out
}

// own 更新本系統自己的防火牆，並回傳沿用使用者規則的連接埠。
func (n *portNeeds) own(ctx context.Context, ports []autoopen.Port) ([]string, error) {
	var p policy.Policy
	if n.deps.Policy != nil {
		p = n.deps.Policy.Get().Policy
	}
	var out []platform.Opening
	var kept []string
	for _, x := range ports {
		if p.NamesPort(x.Proto, x.Port) {
			kept = append(kept, autoopen.Key(x))
			continue
		}
		out = append(out, platform.Opening{Proto: x.Proto, Port: x.Port, Dst: x.Dst, Ifaces: x.Ifaces, Src: x.Src})
	}
	return kept, n.deps.Backend.SetOpenings(ctx, out)
}

// dhcpIfaces 列出正在發放 DHCP 的介面；那些裝置預設使用本機的 DNS。
func (n *portNeeds) dhcpIfaces() []string {
	if n.deps.DHCP == nil {
		return nil
	}
	return n.deps.DHCP.Interfaces()
}

// wanIfaces 列出對外介面：多線路設定的線路，以及管理者指定的介面；沒有指定時採用預設路由使用的介面。
func (n *portNeeds) wanIfaces() []string {
	out := slices.Clone(n.config().Firewall.WANIfaces)
	if len(out) == 0 {
		out = defaultRoutes()
	}
	return append(out, n.lineIfaces()...)
}

// lineIfaces 列出多線路設定的介面，包含撥號使用的實體網卡。
func (n *portNeeds) lineIfaces() []string {
	var out []string
	if n.deps.SDWAN != nil {
		for _, l := range n.deps.SDWAN.Lines() {
			out = append(out, l.Iface, l.Parent)
		}
	}
	return out
}

// iface 是一個網路介面與它的網段。
type iface struct {
	name string
	nets []netip.Prefix
}

// interfaces 讀取使用中的網路介面，不含回送介面。
func interfaces() []iface {
	var out []iface
	ifs, _ := net.Interfaces() // 讀不到時不放行，下次核對會再試
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		x := iface{name: i.Name}
		as, _ := i.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				x.nets = append(x.nets, p.Masked())
			}
		}
		out = append(out, x)
	}
	return out
}

// containerNet 是容器與虛擬機軟體自動建立的介面；它們的網路不是使用者的內部網路。
func containerNet(name string) bool {
	return slices.ContainsFunc([]string{"docker", "br-", "veth", "virbr", "vnet", "cni", "flannel", "cali", "podman", "lxc", "lxdbr", "scrubd"},
		func(p string) bool { return strings.HasPrefix(name, p) })
}

// notLinkLocal 判斷網段是否不是鏈路本機位址；啟用中的介面都會自動取得這種位址，不代表有接上網路。
func notLinkLocal(p netip.Prefix) bool { return !p.Addr().IsLinkLocalUnicast() }

// private 挑出內部網段；鏈路本機位址每個介面都有，不能用來判斷。
func private(ps []netip.Prefix) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(ps), func(p netip.Prefix) bool { return !p.Addr().IsPrivate() })
}

// dnsPorts 決定誰可以查詢本機的 DNS。絕不對外開放，否則會被用來放大攻擊別人。
//
// 範圍是強制 DNS 的對象、發放 DHCP 的介面，以及使用內部位址的非對外介面。
// 主機只有一張網卡時，只放行該網卡直接相連的內部網段。
func dnsPorts(port uint16, d policy.DNSPolicy, dhcp, wan []string, ifs []iface) []autoopen.Port {
	var names []string
	add := func(n string) {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if d.Enabled {
		for _, n := range d.IfIn {
			add(n)
		}
	}
	for _, n := range dhcp {
		add(n)
	}
	near := slices.Clone(autoopen.Private)
	var single []autoopen.Port
	for _, i := range ifs {
		if slices.Contains(wan, i.name) || containerNet(i.name) {
			if ps := private(i.nets); len(ps) > 0 && !containerNet(i.name) {
				single = append(single, autoopen.Port{Ifaces: []string{i.name}, Src: policy.MergePrefixes(ps)})
			}
			continue
		}
		if len(private(i.nets)) > 0 {
			add(i.name)
		}
	}
	for _, i := range ifs {
		if slices.Contains(names, i.name) {
			near = append(near, i.nets...) // 內部網路也可能使用公開位址
		}
	}
	slices.Sort(names)
	var scopes []autoopen.Port
	if len(names) > 0 {
		scopes = append(scopes, autoopen.Port{Ifaces: names, Near: policy.MergePrefixes(near)})
	}
	if d.Enabled && len(d.Src) > 0 {
		scopes = append(scopes, autoopen.Port{Src: policy.MergePrefixes(d.Src)})
	}
	if len(scopes) == 0 {
		scopes = single
	}
	var out []autoopen.Port
	for _, s := range scopes {
		for _, proto := range []string{"udp", "tcp"} {
			s.Name, s.Proto, s.Port = "DNS", proto, port
			out = append(out, s)
		}
	}
	return out
}

// defaultRoutes 列出有預設路由的介面。
func defaultRoutes() []string {
	var out []string
	b, _ := os.ReadFile("/proc/net/route") // 沒有 IPv4 或 IPv6 時檔案不存在，視為沒有預設路由
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" {
			out = append(out, f[0])
		}
	}
	b, _ = os.ReadFile("/proc/net/ipv6_route")
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 9 && strings.Trim(f[0], "0") == "" && f[1] == "00" && f[9] != "lo" {
			out = append(out, f[9])
		}
	}
	return out
}
