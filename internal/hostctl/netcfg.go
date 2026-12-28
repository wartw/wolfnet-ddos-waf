package hostctl

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// NetConfig 是一個網路介面的位址設定。
type NetConfig struct {
	Iface    string         `json:"iface"`
	Mode     string         `json:"mode"`     // ModeDHCP、ModeStatic、ModeNone
	Addrs    []netip.Prefix `json:"addrs"`    // 只用於 ModeStatic
	Gateways []netip.Addr   `json:"gateways"` // 只用於 ModeStatic；IPv4 與 IPv6 各最多一個
	DNS      []netip.Addr   `json:"dns"`      // 用於 ModeDHCP 時取代自動取得的 DNS
}

const (
	ModeDHCP   = "dhcp"   // 自動取得
	ModeStatic = "static" // 固定位址
	ModeNone   = "none"   // 作業系統不設定這個介面，交給多線路使用
)

// nameRE 是可以接受的介面名稱；名稱會寫進檔名與設定檔。
var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

// Validate 檢查內容，不檢查介面是否存在。
func (n NetConfig) Validate() error {
	if !nameRE.MatchString(n.Iface) || n.Iface == "lo" {
		return errors.New("介面名稱不正確")
	}
	for _, d := range n.DNS {
		if !d.IsValid() || d.IsUnspecified() || d.IsMulticast() || d.Zone() != "" {
			return errors.New("DNS 必須是 IP 位址")
		}
	}
	if len(n.DNS) > 6 || len(n.Addrs) > 32 {
		return errors.New("DNS 最多 6 個，IP 最多 32 個")
	}
	switch n.Mode {
	case ModeDHCP, ModeNone:
		if len(n.Addrs)+len(n.Gateways) > 0 || n.Mode == ModeNone && len(n.DNS) > 0 {
			return errors.New("這個連線方式不能指定 IP、閘道或 DNS")
		}
		return nil
	case ModeStatic:
	default:
		return errors.New("連線方式不正確")
	}
	if len(n.Addrs) == 0 {
		return errors.New("請輸入 IP，格式為 192.168.1.10/24")
	}
	seen := map[netip.Addr]bool{}
	for _, p := range n.Addrs {
		a := p.Addr()
		if !p.IsValid() || p.Bits() == 0 || a.Is4In6() || a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() {
			return errors.New("IP 不正確，格式應為 192.168.1.10/24")
		}
		if a.Is4() && p.Bits() < 31 && (a == p.Masked().Addr() || a == lastAddr(p)) {
			return fmt.Errorf("%s 是網段位址或廣播位址，不能指定給介面", a)
		}
		if seen[a] {
			return fmt.Errorf("%s 重複", a)
		}
		seen[a] = true
	}
	family := map[bool]bool{}
	for _, g := range n.Gateways {
		if !g.IsValid() || g.Zone() != "" || family[g.Is4()] {
			return errors.New("閘道不正確；IPv4 與 IPv6 各只能有一個")
		}
		family[g.Is4()] = true
		inside := g.Is6() && g.IsLinkLocalUnicast()
		for _, p := range n.Addrs {
			inside = inside || p.Contains(g)
		}
		if !inside || seen[g] {
			return errors.New("閘道必須在同一個網段，而且不可與本機相同")
		}
	}
	return nil
}

// lastAddr 回傳 IPv4 網段的廣播位址。
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// of 只留下指定版本的位址。
func of(as []netip.Addr, v4 bool) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(as), func(a netip.Addr) bool { return a.Is4() != v4 })
}

// addrsOf 只留下指定版本的位址與網段。
func (n NetConfig) addrsOf(v4 bool) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(n.Addrs), func(p netip.Prefix) bool { return p.Addr().Is4() != v4 })
}

// words 把位址清單轉成以空白分隔的文字。
func words[T fmt.Stringer](as []T) string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return strings.Join(out, " ")
}

// section 是 systemd-networkd 設定檔的一段。
type section struct {
	name  string
	lines []string
}

// has 判斷這一段有沒有某個值。
func (s section) has(key string, ok func(string) bool) bool {
	return slices.ContainsFunc(s.lines, func(l string) bool {
		k, v, _ := strings.Cut(l, "=")
		return strings.TrimSpace(k) == key && ok(strings.TrimSpace(v))
	})
}

// sections 解析 systemd-networkd 設定檔，略過註解。
func sections(text string) []section {
	var out []section
	for l := range strings.Lines(text) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' {
			out = append(out, section{name: strings.Trim(l, "[]")})
		} else if len(out) > 0 {
			out[len(out)-1].lines = append(out[len(out)-1].lines, l)
		}
	}
	return out
}

// networkd 產生 systemd-networkd 的設定。old 是目前使用的設定；VLAN、MTU、靜態路由等
// 與位址無關的內容會保留，否則改 IP 會讓接在上面的 VLAN 一起中斷。
func (n NetConfig) networkd(old string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 由 scrubd 的網路設定產生\n[Match]\nName=%s\n", n.Iface)
	var keep []string
	var rest []section
	for _, s := range sections(old) {
		switch s.name {
		case "Network":
			for _, l := range s.lines {
				k, _, _ := strings.Cut(l, "=")
				if slices.Contains([]string{"VLAN", "VXLAN", "MACVLAN", "MACVTAP", "IPVLAN", "Tunnel"}, strings.TrimSpace(k)) {
					keep = append(keep, l)
				}
			}
		case "Link":
			s.lines = slices.DeleteFunc(s.lines, func(l string) bool { return strings.HasPrefix(l, "Unmanaged") })
			if len(s.lines) > 0 && n.Mode != ModeNone {
				rest = append(rest, s)
			}
		case "Route":
			def := func(v string) bool { return v != "" && v != "0.0.0.0/0" && v != "::/0" }
			if n.Mode == ModeStatic && s.has("Destination", def) {
				rest = append(rest, s)
			}
		case "DHCP", "DHCPv4", "DHCPv6":
			if n.Mode == ModeDHCP {
				rest = append(rest, s)
			}
		}
	}
	if n.Mode == ModeNone {
		b.WriteString("\n[Link]\nUnmanaged=yes\n")
		return b.String()
	}
	b.WriteString("\n[Network]\n")
	if n.Mode == ModeDHCP {
		b.WriteString("DHCP=yes\n")
	}
	for _, a := range n.Addrs {
		fmt.Fprintf(&b, "Address=%s\n", a)
	}
	for _, g := range n.Gateways {
		fmt.Fprintf(&b, "Gateway=%s\n", g)
	}
	for _, d := range n.DNS {
		fmt.Fprintf(&b, "DNS=%s\n", d)
	}
	for _, l := range keep {
		b.WriteString(l + "\n")
	}
	for _, s := range rest {
		fmt.Fprintf(&b, "\n[%s]\n%s\n", s.name, strings.Join(s.lines, "\n"))
	}
	return b.String()
}

// dropIface 從 ifupdown 的設定檔移除指定介面的段落，其餘內容保留。
func dropIface(old, iface string) string {
	var out []string
	drop := false
	for l := range strings.Lines(old) {
		l = strings.TrimRight(l, "\n")
		f := strings.Fields(l)
		if len(f) > 0 && !strings.HasPrefix(f[0], "#") {
			switch {
			case f[0] == "iface" || f[0] == "mapping":
				drop = len(f) > 1 && f[1] == iface
			case f[0] == "auto" || strings.HasPrefix(f[0], "allow-"):
				drop = false
				keep := []string{f[0]}
				for _, x := range f[1:] {
					if x != iface {
						keep = append(keep, x)
					}
				}
				if len(keep) == 1 {
					continue
				}
				l = strings.Join(keep, " ")
			case strings.HasPrefix(f[0], "source"):
				drop = false
			}
		}
		if !drop {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// interfaces 在 ifupdown 的設定檔中取代指定介面的段落。
func (n NetConfig) interfaces(old string) string {
	s := dropIface(old, n.Iface)
	if n.Mode == ModeNone {
		return s
	}
	out := []string{"", "auto " + n.Iface}
	dns := func() {
		if len(n.DNS) > 0 {
			out = append(out, "    dns-nameservers "+words(n.DNS))
		}
	}
	if n.Mode == ModeDHCP {
		out = append(out, "iface "+n.Iface+" inet dhcp")
		dns()
	}
	first := true
	for _, v4 := range []bool{true, false} {
		family := map[bool]string{true: "inet", false: "inet6"}[v4]
		for i, a := range n.addrsOf(v4) {
			out = append(out, "iface "+n.Iface+" "+family+" static", "    address "+a.String())
			if g := of(n.Gateways, v4); i == 0 && len(g) > 0 {
				out = append(out, "    gateway "+g[0].String())
			}
			if first {
				dns()
				first = false
			}
		}
	}
	return s + strings.Join(out, "\n") + "\n"
}

// active 判斷服務是否執行中。
func active(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

// 各網路管理程式的設定檔位置。
const (
	networkdDir = "/etc/systemd/network/"
	ifupdown    = "/etc/network/interfaces"
	nmConf      = "/etc/NetworkManager/conf.d/"
	waitOnline  = "/etc/systemd/system/systemd-networkd-wait-online.service.d/90-scrubd.conf"
)

// networkdFile 是本系統為介面產生的設定檔。檔名以 05 開頭，優先於 netplan 產生的設定。
func networkdFile(iface string) string { return networkdDir + "05-scrubd-" + iface + ".network" }

// manager 回傳主機使用的網路管理程式；不認得時為空白。
func netManager() string {
	switch {
	case active("NetworkManager"):
		return "NetworkManager"
	case active("systemd-networkd"):
		return "systemd-networkd"
	case firstExisting(ifupdown) != "":
		return "ifupdown"
	}
	return ""
}

// Apply 依主機使用的網路管理程式寫入設定並立刻套用。
func (n NetConfig) Apply(log io.Writer) error {
	if err := n.Validate(); err != nil {
		return err
	}
	if _, err := net.InterfaceByName(n.Iface); err != nil {
		return fmt.Errorf("找不到介面 %s", n.Iface)
	}
	switch netManager() {
	case "NetworkManager":
		return n.applyNM(log)
	case "systemd-networkd":
		if err := writeSystem(networkdFile(n.Iface), n.networkd(currentNetworkd(n.Iface)), 0o644); err != nil {
			return err
		}
		if err := relaxWaitOnline(); err != nil {
			return err
		}
		if err := errors.Join(runLogged(log, "networkctl", "reload"), runLogged(log, "networkctl", "reconfigure", n.Iface)); err != nil && n.Mode != ModeNone {
			return err // 不管理的介面不能 reconfigure，因此 ModeNone 不視為失敗
		}
	case "ifupdown":
		if err := n.applyIfupdown(log); err != nil {
			return err
		}
	default:
		return errors.New("不認得這台主機的網路管理程式")
	}
	if n.Mode == ModeNone {
		return flushAddrs(n.Iface)
	}
	return nil
}

// currentNetworkd 讀取介面目前使用的 systemd-networkd 設定，沒有時回傳空白。
func currentNetworkd(iface string) string {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return ""
	}
	b, _ := os.ReadFile(fmt.Sprintf("/run/systemd/netif/links/%d", i.Index))
	for l := range strings.Lines(string(b)) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "NETWORK_FILE="); ok {
			b, _ := os.ReadFile(p)
			return string(b)
		}
	}
	return ""
}

// relaxWaitOnline 讓開機時只等任何一個介面連上，最多 30 秒。預設會等所有列出的介面，
// 只要有一張網卡沒接線，防護就會晚兩分鐘才啟動。
func relaxWaitOnline() error {
	bin := firstExisting("/usr/lib/systemd/systemd-networkd-wait-online", "/lib/systemd/systemd-networkd-wait-online")
	if bin == "" || firstExisting(waitOnline) != "" {
		return nil
	}
	if err := writeSystem(waitOnline, "# "+ownerMark+"\n[Service]\nExecStart=\nExecStart="+bin+" --any --timeout=30\n", 0o644); err != nil {
		return err
	}
	return exec.Command("systemctl", "daemon-reload").Run()
}

// applyIfupdown 修改 ifupdown 的設定並重新啟用介面。
func (n NetConfig) applyIfupdown(log io.Writer) error {
	b, err := os.ReadFile(ifupdown)
	if err != nil {
		return err
	}
	runIf(log, "ifdown", "--force", n.Iface)
	files, _ := filepath.Glob(ifupdown + ".d/*")
	for _, f := range files { // 同一個介面寫在兩個檔案時，兩邊的位址都會生效
		o, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if s := dropIface(string(o), n.Iface); s != string(o) {
			if err := writeSystem(f, s, 0o644); err != nil {
				return err
			}
		}
	}
	if err := writeSystem(ifupdown, n.interfaces(string(b)), 0o644); err != nil {
		return err
	}
	if n.Mode == ModeNone {
		return nil
	}
	return runIf(log, "ifup", n.Iface)
}

// runIf 以獨立的 systemd 服務執行 ifup 與 ifdown。它們會啟動長期執行的 DHCP 用戶端，
// 不能放在 scrubd-host 裡：那裡不能使用網路，而且服務重新啟動時會一起被結束。
func runIf(log io.Writer, args ...string) error {
	return runLogged(log, "systemd-run", append([]string{"--quiet", "--wait", "--collect", "--pipe", "-p", "KillMode=process"}, args...)...)
}

// nmName 回傳介面目前使用的 NetworkManager 連線名稱，沒有時為空白。
func nmName(iface string) string {
	out, _ := exec.Command("nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface).Output()
	if s := strings.TrimSpace(string(out)); s != "--" {
		return s
	}
	return ""
}

// applyNM 以 NetworkManager 套用設定；修改介面目前使用的連線設定檔。
func (n NetConfig) applyNM(log io.Writer) error {
	off := nmConf + "05-scrubd-" + n.Iface + ".conf"
	if n.Mode == ModeNone {
		if err := writeSystem(off, "# "+ownerMark+"\n[device-scrubd-"+n.Iface+"]\nmatch-device=interface-name:="+n.Iface+"\nmanaged=0\n", 0o644); err != nil {
			return err
		}
		if err := errors.Join(runLogged(log, "nmcli", "general", "reload", "conf"), runLogged(log, "nmcli", "device", "set", n.Iface, "managed", "no")); err != nil {
			return err
		}
		return flushAddrs(n.Iface)
	}
	if err := os.Remove(off); err == nil {
		if err := errors.Join(runLogged(log, "nmcli", "general", "reload", "conf"), runLogged(log, "nmcli", "device", "set", n.Iface, "managed", "yes")); err != nil {
			return err
		}
		time.Sleep(2 * time.Second) // 等待 NetworkManager 接手，才查得到它自動使用的連線
	}
	name := nmName(n.Iface)
	if name == "" {
		name = "scrubd-" + n.Iface
		if exec.Command("nmcli", "connection", "show", name).Run() != nil {
			if err := runLogged(log, "nmcli", "connection", "add", "type", "ethernet", "ifname", n.Iface, "con-name", name); err != nil {
				return err
			}
		}
	}
	if err := runLogged(log, "nmcli", n.nmArgs(name, func(fam string) string {
		out, _ := exec.Command("nmcli", "-g", fam+".method", "connection", "show", name).Output()
		return strings.TrimSpace(string(out))
	})...); err != nil {
		return err
	}
	if err := runLogged(log, "nmcli", "connection", "up", name); err != nil {
		if n.Mode == ModeDHCP && carrier(n.Iface) {
			return errNoLease
		}
		if carrier(n.Iface) { // 沒有接線時先保存設定，接上後自動生效
			return err
		}
	}
	return nil
}

// errNoLease 代表沒有 DHCP 伺服器回應。
var errNoLease = errors.New("沒有從 DHCP 取得 IP，請檢查線路，或改用固定 IP")

// nmArgs 產生修改連線的參數。method 查詢 ipv4 或 ipv6 目前的取得方式。
func (n NetConfig) nmArgs(name string, method func(string) string) []string {
	args := []string{"connection", "modify", name, "connection.autoconnect", "yes"}
	for _, v4 := range []bool{true, false} {
		fam := map[bool]string{true: "ipv4", false: "ipv6"}[v4]
		as, m := n.addrsOf(v4), method(fam)
		switch {
		case len(as) > 0:
			m = "manual"
		case v4 && n.Mode == ModeDHCP:
			m = "auto"
		case v4:
			m = "disabled"
		case m == "manual" || m == "": // 沒有指定 IPv6 時，關閉或自動取得都維持原樣
			m = "auto"
		}
		var list []string
		for _, a := range as {
			list = append(list, a.String())
		}
		ds, ignore := of(n.DNS, v4), "no"
		if len(n.DNS) > 0 {
			ignore = "yes"
		}
		if m == "disabled" || m == "ignore" {
			ds = nil
		}
		args = append(args, fam+".method", m, fam+".addresses", strings.Join(list, ","), fam+".gateway", words(of(n.Gateways, v4)), fam+".dns", words(ds), fam+".ignore-auto-dns", ignore)
	}
	return args
}
