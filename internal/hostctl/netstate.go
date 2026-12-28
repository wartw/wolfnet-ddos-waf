package hostctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	netFile = stateDir + "/net.json" // 等待確認的網路設定；檔案存在就代表還沒確認
	netTime = 5 * time.Minute        // 沒有確認時，多久後換回原本的設定
)

// NetIface 是一個網路介面目前的狀態。
type NetIface struct {
	NetConfig
	MAC    string         `json:"mac"`
	Link   bool           `json:"link"`   // 有沒有接上網路線
	Kind   string         `json:"kind"`   // device、vlan、bond、bridge
	Master string         `json:"master"` // 所屬的 bond 或 bridge；有值時不能單獨設定位址
	Auto   []netip.Prefix `json:"auto"`   // 自動取得的位址
}

// NetStatus 是網路設定頁需要的內容。
type NetStatus struct {
	Manager  string     `json:"manager"` // 空白代表不支援
	Ifaces   []NetIface `json:"ifaces"`
	Pending  bool       `json:"pending"`
	Applied  bool       `json:"applied"` // 已套用完成，可以確認
	Iface    string     `json:"iface"`   // 等待確認的介面
	Deadline time.Time  `json:"deadline"`
	Notice   string     `json:"notice"` // 上一次修改沒有保留的原因
}

// savedFile 是修改之前的一個設定檔。
type savedFile struct {
	Path string      `json:"path"`
	Mode os.FileMode `json:"mode"`
	Body []byte      `json:"body"`
}

// netPending 是等待確認的網路設定，以及換回原狀需要的內容。
type netPending struct {
	Config   NetConfig   `json:"config"`
	By       string      `json:"by"`
	Boot     string      `json:"boot"`     // 開機識別碼；重新開機後一律換回
	Deadline float64     `json:"deadline"` // 開機後的秒數，不受校時影響
	Applied  bool        `json:"applied"`
	Manager  string      `json:"manager"`
	Conn     string      `json:"conn"` // 原本使用的 NetworkManager 連線
	None     bool        `json:"none"` // 原本就不由作業系統設定
	Files    []savedFile `json:"files"`
}

// uptime 回傳開機後的秒數。
func uptime() float64 {
	b, _ := os.ReadFile("/proc/uptime")
	s, _, _ := strings.Cut(string(b), " ")
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

// bootID 回傳這次開機的識別碼。
func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

// expired 判斷是否應該換回原本的設定。
func (p *netPending) expired(boot string, up float64) bool {
	return !p.Applied || p.Boot != boot || up >= p.Deadline
}

// loadNet 讀取等待確認的設定，沒有時回傳 nil。
func loadNet() (*netPending, error) {
	b, err := os.ReadFile(netFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p := new(netPending)
	return p, json.Unmarshal(b, p)
}

// lockNet 避免服務與主機操作畫面同時修改網路。
func lockNet() (func(), error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	return lockFile(netFile+".lock", true)
}

// keepNet 取消等待確認，保留目前的設定。
func keepNet() error {
	unlock, err := lockNet()
	if err != nil {
		return err
	}
	defer unlock()
	if err := os.Remove(netFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// netFiles 列出修改這個介面時可能變動的檔案。created 代表修改時會新增檔案，換回時要移除。
func netFiles(manager, iface string) (paths []string, created bool) {
	var globs []string
	switch manager {
	case "NetworkManager":
		globs = []string{nmConf + "05-scrubd-" + iface + ".conf", "/etc/NetworkManager/system-connections/*", "/etc/sysconfig/network-scripts/ifcfg-*", "/etc/netplan/*.yaml"}
	case "systemd-networkd":
		globs = []string{networkdFile(iface)}
	case "ifupdown":
		globs = []string{ifupdown, ifupdown + ".d/*"}
	}
	for _, g := range globs {
		m, _ := filepath.Glob(g)
		paths = append(paths, m...)
	}
	return paths, manager != "ifupdown"
}

// snapshot 保存設定檔的內容。
func snapshot(paths []string) ([]savedFile, error) {
	out := []savedFile{}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, savedFile{p, fi.Mode().Perm(), b})
	}
	return out, nil
}

// restoreFiles 換回保存的檔案，並移除之後新增的檔案。回傳有變動的路徑。
func restoreFiles(old []savedFile, now []string, created bool) ([]string, error) {
	var changed []string
	var errs []error
	for _, f := range old {
		if b, err := os.ReadFile(f.Path); err == nil && string(b) == string(f.Body) {
			continue
		}
		changed = append(changed, f.Path)
		errs = append(errs, writeSystem(f.Path, string(f.Body), f.Mode))
	}
	for _, p := range now {
		if created && !slices.ContainsFunc(old, func(f savedFile) bool { return f.Path == p }) {
			changed = append(changed, p)
			errs = append(errs, os.Remove(p))
		}
	}
	return changed, errors.Join(errs...)
}

// restore 換回修改之前的網路設定並立刻套用。呼叫者必須持有 lockNet。
func (p *netPending) restore(log io.Writer) error {
	iface := p.Config.Iface
	if p.Manager == "ifupdown" { // 必須在換回檔案之前停用，才會依新的設定清除
		runIf(log, "ifdown", "--force", iface)
	}
	now, created := netFiles(p.Manager, iface)
	changed, err := restoreFiles(p.Files, now, created)
	if err != nil {
		return err
	}
	switch p.Manager {
	case "systemd-networkd":
		err = runLogged(log, "networkctl", "reload")
		if e := runLogged(log, "networkctl", "reconfigure", iface); !p.None {
			err = errors.Join(err, e)
		}
	case "NetworkManager":
		if slices.ContainsFunc(changed, func(s string) bool { return strings.HasPrefix(s, "/etc/netplan/") }) {
			err = runLogged(log, "netplan", "generate")
		}
		err = errors.Join(err, runLogged(log, "nmcli", "general", "reload", "conf"), runLogged(log, "nmcli", "connection", "reload"),
			runLogged(log, "nmcli", "device", "set", iface, "managed", map[bool]string{true: "no", false: "yes"}[p.None]))
		if p.Conn != "" {
			err = errors.Join(err, runLogged(log, "nmcli", "connection", "up", p.Conn))
		}
	case "ifupdown":
		if !p.None {
			err = runIf(log, "ifup", iface)
		}
	}
	if p.None {
		err = errors.Join(err, flushAddrs(iface))
	}
	return err
}

// flushAddrs 移除介面上的位址；核心自動產生的 IPv6 鏈路位址保留。
func flushAddrs(iface string) error {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	as, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range as {
		if a.IP.IsLinkLocalUnicast() {
			continue
		}
		if err := netlink.AddrDel(l, &a); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// liveAddrs 讀取介面目前的位址，分成固定與自動取得兩種。
func liveAddrs(l netlink.Link) (fixed, auto []netip.Prefix) {
	fixed, auto = []netip.Prefix{}, []netip.Prefix{}
	as, _ := netlink.AddrList(l, netlink.FAMILY_ALL) // 介面剛好消失時視為沒有位址
	for _, a := range as {
		p, err := netip.ParsePrefix(a.IPNet.String())
		if err != nil || p.Addr().IsLinkLocalUnicast() && p.Addr().Is6() {
			continue
		}
		if a.Flags&unix.IFA_F_PERMANENT != 0 {
			fixed = append(fixed, p)
		} else {
			auto = append(auto, p)
		}
	}
	return fixed, auto
}

// carrier 判斷介面有沒有接上網路。
func carrier(iface string) bool {
	b, _ := os.ReadFile("/sys/class/net/" + iface + "/carrier")
	return strings.TrimSpace(string(b)) == "1"
}

// verify 等待新設定生效。沒有接線的介面不會生效，因此不檢查。
func (n NetConfig) verify() error {
	if n.Mode == ModeNone {
		return nil
	}
	wait := 15 * time.Second
	if n.Mode == ModeDHCP {
		wait = 45 * time.Second
	}
	for end := time.Now().Add(wait); ; time.Sleep(time.Second) {
		l, err := netlink.LinkByName(n.Iface)
		if err == nil {
			fixed, auto := liveAddrs(l)
			if n.Mode == ModeDHCP && len(auto) > 0 ||
				n.Mode == ModeStatic && !slices.ContainsFunc(n.Addrs, func(p netip.Prefix) bool { return !slices.Contains(fixed, p) }) {
				return nil
			}
		}
		if time.Now().After(end) {
			if !carrier(n.Iface) {
				return nil
			}
			if n.Mode == ModeDHCP {
				return errNoLease
			}
			return errors.New("IP 沒有生效")
		}
	}
}

// kindOf 判斷介面種類；容器、撥號與本系統自己建立的介面回傳空白，不提供設定。
func kindOf(l netlink.Link) string {
	name := l.Attrs().Name
	if l.Attrs().Flags&net.FlagLoopback != 0 || !nameRE.MatchString(name) {
		return ""
	}
	for _, p := range []string{"docker", "br-", "virbr", "vnet", "cni", "podman", "lxc", "lxdbr", "scrubd"} {
		if strings.HasPrefix(name, p) {
			return ""
		}
	}
	switch t := l.Type(); t {
	case "vlan", "bond", "bridge":
		return t
	}
	if _, err := os.Stat("/sys/class/net/" + name + "/device"); err == nil {
		return "device"
	}
	return ""
}

// configured 從設定檔讀取 DNS，並判斷介面是否指定為不由作業系統設定。
func configured(manager, iface string) (dns []netip.Addr, none bool) {
	var text string
	switch manager {
	case "NetworkManager":
		if firstExisting(nmConf+"05-scrubd-"+iface+".conf") != "" {
			return nil, true
		}
		if name := nmName(iface); name != "" {
			b, _ := exec.Command("nmcli", "-e", "no", "-g", "ipv4.dns,ipv6.dns", "connection", "show", name).Output()
			text = string(b)
		}
	case "systemd-networkd":
		for _, s := range sections(currentNetworkd(iface)) {
			if s.name == "Link" && s.has("Unmanaged", func(v string) bool { return v == "yes" || v == "true" }) {
				return nil, true
			}
			for _, l := range s.lines {
				if v, ok := strings.CutPrefix(l, "DNS="); ok && s.name == "Network" {
					text += " " + v
				}
			}
		}
	case "ifupdown":
		found := false
		files, _ := filepath.Glob(ifupdown + ".d/*")
		for _, f := range append(files, ifupdown) {
			b, _ := os.ReadFile(f)
			t, on := ifaceDNS(string(b), iface)
			text, found = text+" "+t, found || on
		}
		if !found {
			return nil, true
		}
	}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" ,|\n\t", r) }) {
		if a, err := netip.ParseAddr(f); err == nil && !slices.Contains(dns, a) {
			dns = append(dns, a)
		}
	}
	return dns, false
}

// ifaceDNS 從 ifupdown 的設定讀取介面的 DNS，並回傳有沒有這個介面的段落。
func ifaceDNS(text, iface string) (dns string, found bool) {
	in := false
	for l := range strings.Lines(text) {
		f := strings.Fields(l)
		switch {
		case len(f) < 2:
		case f[0] == "iface":
			in = f[1] == iface
			found = found || in
		case in && f[0] == "dns-nameservers":
			dns += " " + strings.Join(f[1:], " ")
		}
	}
	return dns, found
}

// gateways 讀取主要路由表中經由這個介面的預設閘道，每種 IP 版本只取優先的一個。
func gateways(l netlink.Link) []netip.Addr {
	out := []netip.Addr{}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rs, _ := netlink.RouteList(l, fam)
		best := -1
		var gw netip.Addr
		for _, r := range rs {
			def := r.Dst == nil || r.Dst.IP.IsUnspecified() && slices.Max(r.Dst.Mask) == 0
			a, ok := netip.AddrFromSlice(r.Gw)
			if def && ok && r.Table == unix.RT_TABLE_MAIN && r.Protocol != unix.RTPROT_RA && (best < 0 || r.Priority < best) {
				best, gw = r.Priority, a.Unmap()
			}
		}
		if best >= 0 {
			out = append(out, gw)
		}
	}
	return out
}

// interfaces 列出可以設定的網路介面。
func interfaces(manager string) ([]NetIface, error) {
	ls, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	for _, l := range ls {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	out := []NetIface{}
	for _, l := range ls {
		a := l.Attrs()
		x := NetIface{MAC: a.HardwareAddr.String(), Kind: kindOf(l), Link: carrier(a.Name), Master: names[a.MasterIndex]}
		if x.Kind == "" {
			continue
		}
		dns, none := configured(manager, a.Name)
		x.Iface, x.DNS = a.Name, append([]netip.Addr{}, dns...)
		x.Addrs, x.Auto = liveAddrs(l)
		x.Gateways = gateways(l)
		switch {
		case none || len(x.Addrs)+len(x.Auto) == 0:
			x.Mode = ModeNone
		case len(x.Addrs) > 0:
			x.Mode = ModeStatic
		default:
			x.Mode = ModeDHCP
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b NetIface) int { return strings.Compare(a.Iface, b.Iface) })
	return out, nil
}

// netStatus 整理網路介面與設定的狀態。
func (s *server) netStatus() (NetStatus, error) {
	x, err := s.netPendingStatus()
	if err != nil {
		return x, err
	}
	x.Manager = netManager()
	x.Ifaces, err = interfaces(x.Manager)
	return x, err
}

// netPendingStatus 只讀取等待確認的狀態。每一頁都會定期查詢，因此不執行其他程式。
func (s *server) netPendingStatus() (NetStatus, error) {
	x := NetStatus{Ifaces: []NetIface{}}
	s.mu.Lock()
	x.Notice = s.st.NetNotice
	s.mu.Unlock()
	p, err := loadNet()
	if err != nil || p == nil {
		return x, err
	}
	x.Pending, x.Applied, x.Iface = true, p.Applied, p.Config.Iface
	x.Deadline = time.Now().Add(time.Duration((p.Deadline - uptime()) * float64(time.Second)))
	return x, nil
}

// stageNet 檢查並保存新的網路設定，稍後才套用，讓瀏覽器先收到回應。
func (s *server) stageNet(n NetConfig, by string) error {
	if err := n.Validate(); err != nil {
		return err
	}
	if updating() != "" {
		return errors.New("更新正在執行，請等更新完成")
	}
	manager := netManager()
	if manager == "" {
		return errors.New("不認得這台主機的網路管理程式，無法從這裡修改")
	}
	unlock, err := lockNet()
	if err != nil {
		return err
	}
	defer unlock()
	if p, err := loadNet(); err != nil || p != nil {
		return errors.Join(err, errors.New("上一次的網路設定還沒有確認，請先確認或換回"))
	}
	ifs, err := interfaces(manager)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(ifs, func(x NetIface) bool { return x.Iface == n.Iface })
	if i < 0 {
		return fmt.Errorf("找不到介面 %s", n.Iface)
	}
	if ifs[i].Master != "" {
		return fmt.Errorf("%s 屬於 %s，請改設定 %s", n.Iface, ifs[i].Master, ifs[i].Master)
	}
	for _, x := range ifs {
		for _, p := range slices.Concat(x.Addrs, x.Auto) {
			if x.Iface != n.Iface && slices.ContainsFunc(n.Addrs, func(q netip.Prefix) bool { return q.Overlaps(p) }) {
				return fmt.Errorf("這個網段與 %s 的 %s 重疊，封包會不知道要從哪個介面送出", x.Iface, p)
			}
		}
	}
	p := &netPending{Config: n, By: by, Boot: bootID(), Deadline: uptime() + netTime.Seconds(), Manager: manager}
	if manager == "NetworkManager" {
		p.Conn = nmName(n.Iface)
	}
	_, p.None = configured(manager, n.Iface)
	paths, _ := netFiles(manager, n.Iface)
	if p.Files, err = snapshot(paths); err != nil {
		return err
	}
	s.mu.Lock()
	s.applying, s.st.NetNotice = true, ""
	s.save()
	s.mu.Unlock()
	if err := writeJSON(netFile, p); err != nil {
		s.applyDone()
		return err
	}
	time.AfterFunc(1500*time.Millisecond, func() { s.applyNet(p) })
	return nil
}

// applyDone 標記套用動作已經結束。
func (s *server) applyDone() {
	s.mu.Lock()
	s.applying = false
	s.mu.Unlock()
}

// applyNet 套用等待中的設定，失敗時立刻換回。
func (s *server) applyNet(p *netPending) {
	defer s.applyDone()
	unlock, err := lockNet()
	if err != nil {
		return // 由 watchNet 換回
	}
	defer unlock()
	if cur, err := loadNet(); err != nil || cur == nil {
		return // 主機操作畫面已經接手
	}
	var log strings.Builder
	err = p.Config.Apply(&log)
	if err == nil {
		err = p.Config.verify()
	}
	if err == nil {
		p.Applied = true
		if err = writeJSON(netFile, p); err == nil {
			record("warn", "host.net.applied", p.By, "%s 的網路設定已套用，等待確認", p.Config.Iface)
			return
		}
	}
	if d := strings.TrimSpace(log.String()); d != "" && !errors.Is(err, errNoLease) {
		err = fmt.Errorf("%w（%s）", err, clip(d, 300))
	}
	s.revertNet(p, fmt.Sprintf("新設定無法使用：%v", err))
}

// clip 把文字縮短到 n 個字元。
func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// revertNet 換回原本的設定並留下說明。呼叫者必須持有 lockNet。
func (s *server) revertNet(p *netPending, why string) {
	var log strings.Builder
	err := p.restore(&log)
	if err != nil {
		record("alert", "host.net.failed", "system", "%s 的網路設定無法完全換回：%v %s", p.Config.Iface, err, strings.TrimSpace(log.String()))
	} else {
		record("warn", "host.net.reverted", "system", "%s 的網路設定已換回原本的內容：%s", p.Config.Iface, why)
	}
	// 換回失敗也不重試：設定檔已經還原，反覆重設只會讓網路持續中斷。
	if err := os.Remove(netFile); err != nil {
		record("alert", "host.net.failed", "system", "無法清除等待確認的網路設定：%v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.NetNotice = fmt.Sprintf("%s 的網路設定沒有保留。%s", p.Config.Iface, why)
	s.save()
}

// watchNet 檢查等待確認的設定是否逾時。這裡不依賴主程式，主程式停止時仍會換回。
func (s *server) watchNet() {
	s.mu.Lock()
	busy := s.applying
	s.mu.Unlock()
	if busy {
		return
	}
	if p, err := loadNet(); err == nil && (p == nil || !p.expired(bootID(), uptime())) {
		return
	}
	unlock, err := lockNet()
	if err != nil {
		return
	}
	defer unlock()
	p, err := loadNet() // 取得鎖之後重新讀取，可能剛被確認
	switch {
	case err != nil:
		record("alert", "host.net.failed", "system", "等待確認的網路設定已損壞，無法換回：%v", err)
		os.Remove(netFile)
	case p != nil && p.expired(bootID(), uptime()):
		s.revertNet(p, "沒有在期限內確認")
	}
}

// answerNet 確認保留或立即換回。
func (s *server) answerNet(keep bool) error {
	p, err := loadNet()
	if err != nil {
		return err
	}
	if p == nil {
		return errors.New("沒有等待確認的網路設定，可能已經自動換回")
	}
	if !p.Applied {
		return errors.New("新設定還在套用，請稍候")
	}
	unlock, err := lockNet()
	if err != nil {
		return err
	}
	defer unlock()
	if p, err = loadNet(); err != nil || p == nil {
		return errors.Join(err, errors.New("沒有等待確認的網路設定，可能已經自動換回"))
	}
	if keep {
		if err := os.Remove(netFile); err != nil {
			return err
		}
		restartLater("scrubd.service") // 主程式啟動時讀取本機位址，用來避免封鎖自己
		return nil
	}
	s.mu.Lock()
	s.applying = true
	s.mu.Unlock()
	time.AfterFunc(1500*time.Millisecond, func() {
		defer s.applyDone()
		unlock, err := lockNet()
		if err != nil {
			return
		}
		defer unlock()
		if p, err := loadNet(); err == nil && p != nil {
			s.revertNet(p, "由管理者換回")
			s.mu.Lock()
			s.st.NetNotice = "" // 自己按的，不需要再提醒
			s.save()
			s.mu.Unlock()
		}
	})
	return nil
}
