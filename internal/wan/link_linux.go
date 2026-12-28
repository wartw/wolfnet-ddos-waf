package wan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"scrubd/internal/policy"
)

// metricBase 是加入 main 路由表的預設路由優先順序；數值大代表讓作業系統原有的預設路由優先。
// 這條路由讓選路功能關閉時線路仍然可用。
const metricBase = 20000

// ipnet 把 netip 的網段轉成 netlink 使用的型別。
func ipnet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// up 取得介面並確認已啟用。
func up(name string) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("找不到網路介面 %s", name)
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(l); err != nil {
			return nil, fmt.Errorf("無法啟用 %s：%w", name, err)
		}
	}
	return l, nil
}

// carrier 判斷線路是否已接上。
func carrier(name string) bool {
	l, err := netlink.LinkByName(name)
	return err == nil && l.Attrs().RawFlags&unix.IFF_LOWER_UP != 0
}

// defaultRoute 是一條線路在 main 路由表的預設路由。gw 無效時代表點對點介面。
func defaultRoute(index, id int, gw netip.Addr, v6 bool) *netlink.Route {
	r := &netlink.Route{LinkIndex: index, Priority: metricBase + id, Protocol: unix.RTPROT_STATIC, Table: unix.RT_TABLE_MAIN,
		Family: netlink.FAMILY_V4, Dst: ipnet(netip.PrefixFrom(netip.IPv4Unspecified(), 0))}
	if v6 {
		r.Family, r.Dst = netlink.FAMILY_V6, ipnet(netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	if gw.IsValid() {
		r.Gw = gw.AsSlice()
		r.Flags = int(netlink.FLAG_ONLINK) // 部分線路的閘道不在本機網段內
	} else {
		r.Scope = netlink.SCOPE_LINK
	}
	return r
}

// setAddrs 讓介面具備 want，並移除 old 中不再需要的位址。不更動其他程式設定的位址。
func setAddrs(l netlink.Link, want, old []netip.Prefix) error {
	have, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	on := map[string]bool{}
	for _, a := range have {
		on[a.IPNet.String()] = true
	}
	for _, p := range want {
		if n := ipnet(p); !on[n.String()] {
			if err := netlink.AddrAdd(l, &netlink.Addr{IPNet: n}); err != nil && !errors.Is(err, unix.EEXIST) {
				return fmt.Errorf("無法設定位址 %s：%w", p, err)
			}
		}
	}
	for _, p := range old {
		if n := ipnet(p); !slices.Contains(want, p) && on[n.String()] {
			if err := netlink.AddrDel(l, &netlink.Addr{IPNet: n}); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
				return err
			}
		}
	}
	return nil
}

// cleanup 移除先前的設定留下的位址與預設路由。
func cleanup(old Status, id int) {
	l, err := netlink.LinkByName(old.Iface)
	if err != nil {
		return // 介面已不存在，核心會一併移除位址與路由
	}
	for _, v6 := range []bool{false, true} {
		r := defaultRoute(l.Attrs().Index, id, netip.Addr{}, v6)
		r.Scope = netlink.SCOPE_UNIVERSE
		netlink.RouteDel(r) // 沒有這條路由時會失敗，不影響結果
	}
	if old.Type != TypePPPoE {
		setAddrs(l, nil, old.Addresses)
	}
}

// pause 等待一段時間；ctx 結束時回傳 false。
func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// static 維持固定 IP：定期確認位址與路由仍在，被其他程式移除時補回。
func (l *link) static(ctx context.Context) error {
	s := l.spec
	for {
		dev, err := up(s.Iface)
		if err != nil {
			return err
		}
		var old []netip.Prefix
		if st, ok := ReadStatus(l.dir, s.ID); ok {
			old = st.Addresses
		}
		if err := setAddrs(dev, s.Addresses, old); err != nil {
			return err
		}
		for i, g := range []netip.Addr{s.Gateway4, s.Gateway6} {
			if g.IsValid() {
				if err := netlink.RouteReplace(defaultRoute(dev.Attrs().Index, s.ID, g, i == 1)); err != nil {
					return fmt.Errorf("無法設定閘道 %s：%w", g, err)
				}
			}
		}
		st := Status{State: StateUp, Addresses: s.Addresses, Gateway: s.Gateway4}
		if !st.Gateway.IsValid() {
			st.Gateway = s.Gateway6
		}
		l.report(st)
		if !pause(ctx, 5*time.Second) {
			return nil
		}
	}
}

// lease 是從 DHCP 回應取出並檢查過的內容。
type lease struct {
	addr netip.Prefix
	gw   netip.Addr
	dns  []netip.Addr
	time time.Duration
}

// usable 判斷 DHCP 提供的位址能不能作為主機位址或閘道。
func usable(a netip.Addr) bool { return a.Is4() && a.IsGlobalUnicast() }

// parseLease 檢查 DHCP 回應。內容來自外部網路，不合理就拒絕。
func parseLease(m *dhcpv4.DHCPv4) (lease, error) {
	var x lease
	ip, ok := netip.AddrFromSlice(m.YourIPAddr.To4())
	if !ok || !usable(ip) {
		return x, errors.New("DHCP 伺服器提供的位址不合法")
	}
	ones, bits := m.SubnetMask().Size()
	if bits != 32 || ones < 1 { // 沒有提供或不合法時，只使用位址本身
		ones = 32
	}
	x.addr = netip.PrefixFrom(ip, ones)
	// 依 RFC 3442，有提供無類別路由時必須忽略一般的閘道選項。
	routes := m.ClasslessStaticRoute()
	for _, r := range routes {
		if n, _ := r.Dest.Mask.Size(); n == 0 && !x.gw.IsValid() {
			x.gw, _ = netip.AddrFromSlice(r.Router.To4())
		}
	}
	if len(routes) == 0 && len(m.Router()) > 0 {
		x.gw, _ = netip.AddrFromSlice(m.Router()[0].To4())
	}
	if !usable(x.gw) || x.gw == ip {
		return x, errors.New("DHCP 伺服器沒有提供可用的閘道")
	}
	for _, d := range m.DNS() {
		if a, ok := netip.AddrFromSlice(d.To4()); ok && len(x.dns) < 4 {
			x.dns = append(x.dns, a)
		}
	}
	x.time = min(max(m.IPAddressLeaseTime(time.Hour), time.Minute), 30*24*time.Hour)
	return x, nil
}

// dhcp 取得並續租位址。網路線重新接上時立即重新確認，因為可能已換到另一個網路。
func (l *link) dhcp(ctx context.Context) error {
	s := l.spec
	dev, err := up(s.Iface)
	if err != nil {
		return err
	}
	var held []netip.Prefix // 目前設定在介面上的位址
	if st, ok := ReadStatus(l.dir, s.ID); ok {
		held = st.Addresses
	}
	l.report(Status{State: StateConnecting, Addresses: held})
	for !carrier(s.Iface) {
		l.report(Status{State: StateError, Error: "網路線沒有接上", Addresses: held})
		if !pause(ctx, time.Second) {
			return nil
		}
	}
	// drop 放棄位址：租約到期或伺服器拒絕後不可繼續使用。
	drop := func() {
		cleanup(Status{Iface: s.Iface, Type: s.Type, Addresses: held}, s.ID)
		held = nil
	}
	c, err := nclient4.New(s.Iface, nclient4.WithTimeout(4*time.Second), nclient4.WithRetry(3))
	if err != nil {
		return fmt.Errorf("無法在 %s 收發 DHCP 封包：%w", s.Iface, err)
	}
	defer c.Close()
	cur, err := c.Request(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		drop()
		return errors.New("DHCP 伺服器沒有回應")
	}
	for {
		x, err := parseLease(cur.ACK)
		if err != nil {
			drop()
			return err
		}
		if err := setAddrs(dev, []netip.Prefix{x.addr}, held); err != nil {
			return err
		}
		held = []netip.Prefix{x.addr}
		got := time.Now()
		end := got.Add(x.time)
		// 租期過半開始續租，失敗時逐次縮短間隔重試，直到租約到期。
		next, plugged := got.Add(x.time/2), true
		for {
			// 路由可能因介面重新啟用而消失，因此持續補上。
			if err := netlink.RouteReplace(defaultRoute(dev.Attrs().Index, s.ID, x.gw, false)); err != nil {
				return fmt.Errorf("無法設定閘道 %s：%w", x.gw, err)
			}
			l.report(Status{State: StateUp, Addresses: held, Gateway: x.gw, DNS: x.dns, Expires: end.Truncate(time.Second)})
			if !pause(ctx, time.Second) {
				return nil
			}
			if on := carrier(s.Iface); on && !plugged {
				plugged, next = true, time.Now()
			} else {
				plugged = on
			}
			now := time.Now()
			if now.After(end) {
				drop()
				return errors.New("DHCP 租約已到期，伺服器沒有回應")
			}
			if now.Before(next) || !plugged {
				continue
			}
			renewed, err := c.Renew(ctx, cur)
			if err == nil {
				cur = renewed
				break
			}
			if ctx.Err() != nil {
				return nil
			}
			var nak *nclient4.ErrNak
			if errors.As(err, &nak) {
				drop()
				return errors.New("DHCP 伺服器要求重新取得位址")
			}
			next = time.Now().Add(max(time.Until(end)/4, 10*time.Second))
		}
	}
}

// pppPlugin 尋找 pppd 的 PPPoE 外掛；各發行版與版本的位置、名稱不同。
func pppPlugin() string {
	for _, pat := range []string{"/usr/lib/pppd/*/", "/usr/lib64/pppd/*/", "/usr/lib/*/pppd/*/"} {
		for _, n := range []string{"pppoe.so", "rp-pppoe.so"} {
			if m, _ := filepath.Glob(pat + n); len(m) > 0 {
				return m[len(m)-1]
			}
		}
	}
	return ""
}

// pppd 的位置。
var pppdPaths = []string{"/usr/sbin/pppd", "/sbin/pppd", "/usr/bin/pppd"}

// PPPReady 回報系統是否具備 PPPoE 撥號需要的程式。
func PPPReady() bool {
	return slices.ContainsFunc(pppdPaths, func(p string) bool { _, err := os.Stat(p); return err == nil }) && pppPlugin() != ""
}

// quote 依 pppd 選項檔的規則加上引號。內容已確認沒有控制字元。
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// pppOptions 產生 pppd 的選項檔內容。密碼只出現在檔案內，不放在命令列，避免被其他帳號從程序清單看到。
func pppOptions(s Spec, plugin string) string {
	return strings.Join([]string{
		"plugin " + plugin, "nic-" + s.Parent, "ifname " + s.Iface,
		"user " + quote(s.User), "password " + quote(s.Password), "hide-password",
		"noauth", "noipdefault", "ipcp-accept-local", "ipcp-accept-remote", "nodefaultroute", "noipv6",
		"noaccomp", "nopcomp", "nobsdcomp", "nodeflate", "novj",
		"mtu 1492", "mru 1492", "lcp-echo-interval 5", "lcp-echo-failure 4", "maxfail 1", "nopersist", "",
	}, "\n")
}

// noPPP 是核心缺少撥號模組時的說明。
const noPPP = "核心缺少 PPPoE 模組，請重新執行安裝腳本補裝；若剛更新過核心，請先重新開機"

// pppReasons 把常見的 pppd 結束代碼轉成說明。
var pppReasons = map[int]string{4: noPPP, 8: "無法使用網卡", 10: "無法完成 PPP 協商", 15: "對方沒有回應，連線已中斷",
	16: "連線中斷", 19: "帳號或密碼錯誤"}

// pppoe 撥號並監看，直到 pppd 結束。重撥由呼叫者負責。
func (l *link) pppoe(ctx context.Context) error {
	s := l.spec
	plugin := pppPlugin()
	bin := slices.IndexFunc(pppdPaths, func(p string) bool { _, err := os.Stat(p); return err == nil })
	if bin < 0 || plugin == "" {
		return &slowError{errors.New("系統沒有 PPPoE 撥號程式，請安裝 ppp 套件")}
	}
	if _, err := up(s.Parent); err != nil {
		return err
	}
	if !carrier(s.Parent) { // 沒有接線時撥號只會越等越久；重試迴圈會在接上後立刻撥號
		return errors.New("網路線沒有接上")
	}
	l.report(Status{State: StateConnecting})
	// 同一張網卡同時撥號時，回應可能互相混淆，因此輪流進行。
	l.dial.Lock()
	dialing := true
	release := func() {
		if dialing {
			dialing = false
			l.dial.Unlock()
		}
	}
	defer release()
	if ctx.Err() != nil {
		return nil
	}
	file := filepath.Join(l.dir, fmt.Sprintf("pppoe-%d.options", s.ID))
	if err := policy.WriteFileAtomic(file, []byte(pppOptions(s, plugin))); err != nil {
		return err
	}
	defer os.Remove(file)
	cmd := exec.Command(pppdPaths[bin], "nodetach", "file", file)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("無法執行 pppd：%w", err)
	}
	exited, last := make(chan error, 1), ""
	go func() {
		r := bufio.NewScanner(out)
		for r.Scan() {
			// 只保留最後幾行供說明用；設定了 hide-password，輸出不含密碼。
			if t := strings.TrimSpace(r.Text()); t != "" && !strings.HasPrefix(t, "Plugin ") && t != "Exit." {
				last = t
			}
		}
		exited <- cmd.Wait() // last 在此之後不再變動，由通道保證順序
	}()
	hangup := func() { // 先讓 pppd 通知對方結束，逾時才強制停止
		cmd.Process.Signal(unix.SIGTERM)
		select {
		case <-exited:
		case <-time.After(8 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
	}
	begin, plugged := time.Now(), time.Now()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			hangup()
			return nil
		case <-exited:
			code := cmd.ProcessState.ExitCode()
			why := pppReasons[code]
			switch {
			case strings.Contains(last, "kernel does not support"):
				code, why = 4, noPPP
			case strings.Contains(last, "PADO") || strings.Contains(last, "PADS") || strings.Contains(last, "PPPoE Discovery"):
				why = "找不到 PPPoE 伺服器，請檢查網路線與數據機"
			case why == "":
				why = fmt.Sprintf("撥號失敗（代碼 %d）：%s", code, last)
			}
			if code == 19 || code == 4 {
				return &slowError{errors.New(why)}
			}
			return errors.New(why)
		case <-tick.C:
		}
		if carrier(s.Parent) {
			plugged = time.Now()
		} else if time.Since(plugged) > 5*time.Second {
			// 不等 pppd 自行發現（約 20 秒），接回後才能立刻重撥。短暫的瞬斷則保留連線。
			hangup()
			return errors.New("網路線沒有接上")
		}
		if time.Since(begin) > 30*time.Second {
			release()
		}
		dev, err := netlink.LinkByName(s.Iface)
		if err != nil {
			continue
		}
		addrs, err := netlink.AddrList(dev, netlink.FAMILY_V4)
		if err != nil || len(addrs) == 0 || dev.Attrs().Flags&net.FlagUp == 0 {
			continue
		}
		release()
		st := Status{State: StateUp}
		for _, a := range addrs {
			if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
				st.Addresses = append(st.Addresses, netip.PrefixFrom(ip, 32))
			}
			if a.Peer != nil {
				st.Gateway, _ = netip.AddrFromSlice(a.Peer.IP.To4())
			}
		}
		if err := netlink.RouteReplace(defaultRoute(dev.Attrs().Index, s.ID, netip.Addr{}, false)); err != nil {
			continue // 介面可能剛好正在關閉，下一輪再試
		}
		l.report(st)
	}
}
