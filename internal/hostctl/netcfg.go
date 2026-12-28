package hostctl

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
)

// NetConfig 是一個網路介面的位址設定。
type NetConfig struct {
	Iface   string
	DHCP    bool
	Addr    netip.Prefix
	Gateway netip.Addr // 可以空白
	DNS     []netip.Addr
}

// validate 檢查設定，並確認閘道在同一個網段。
func (n NetConfig) validate() error {
	if _, err := net.InterfaceByName(n.Iface); err != nil {
		return fmt.Errorf("找不到介面 %s", n.Iface)
	}
	if n.DHCP {
		return nil
	}
	if !n.Addr.IsValid() || n.Addr.Addr().IsLoopback() || n.Addr.Addr().IsMulticast() || n.Addr.Addr().IsUnspecified() {
		return errors.New("IP 不正確，格式應為 192.168.1.10/24")
	}
	if n.Gateway.IsValid() && (!n.Addr.Contains(n.Gateway) || n.Gateway == n.Addr.Addr()) {
		return errors.New("閘道必須在同一個網段，而且不可與本機相同")
	}
	return nil
}

// words 把位址清單轉成以空白分隔的文字。
func words(as []netip.Addr) string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return strings.Join(out, " ")
}

// networkd 產生 systemd-networkd 的設定。檔名以 05 開頭，優先於 netplan 產生的設定。
func (n NetConfig) networkd() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 由 scrubd 主機操作畫面產生\n[Match]\nName=%s\n\n[Network]\n", n.Iface)
	if n.DHCP {
		b.WriteString("DHCP=yes\n")
	} else {
		fmt.Fprintf(&b, "Address=%s\n", n.Addr)
		if n.Gateway.IsValid() {
			fmt.Fprintf(&b, "Gateway=%s\n", n.Gateway)
		}
	}
	for _, d := range n.DNS {
		fmt.Fprintf(&b, "DNS=%s\n", d)
	}
	return b.String()
}

// interfaces 在 ifupdown 的設定檔中取代指定介面的段落，其餘內容保留。
func (n NetConfig) interfaces(old string) string {
	var out []string
	drop := false
	for l := range strings.Lines(old) {
		l = strings.TrimRight(l, "\n")
		f := strings.Fields(l)
		if len(f) > 0 && !strings.HasPrefix(f[0], "#") {
			switch {
			case f[0] == "iface" || f[0] == "mapping":
				drop = len(f) > 1 && f[1] == n.Iface
			case f[0] == "auto" || strings.HasPrefix(f[0], "allow-"):
				drop = false
				keep := []string{f[0]}
				for _, x := range f[1:] {
					if x != n.Iface {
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
	family := "inet"
	if n.Addr.IsValid() && n.Addr.Addr().Is6() {
		family = "inet6"
	}
	out = append(out, "", "auto "+n.Iface)
	if n.DHCP {
		out = append(out, "iface "+n.Iface+" inet dhcp")
	} else {
		out = append(out, "iface "+n.Iface+" "+family+" static", "    address "+n.Addr.String())
		if n.Gateway.IsValid() {
			out = append(out, "    gateway "+n.Gateway.String())
		}
	}
	if len(n.DNS) > 0 {
		out = append(out, "    dns-nameservers "+words(n.DNS))
	}
	return strings.Join(out, "\n") + "\n"
}

// active 判斷服務是否執行中。
func active(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

// Apply 依主機使用的網路管理程式寫入設定並立刻套用。
func (n NetConfig) Apply(log io.Writer) error {
	if err := n.validate(); err != nil {
		return err
	}
	switch {
	case active("NetworkManager"):
		return n.applyNM(log)
	case active("systemd-networkd"):
		if err := writeSystem("/etc/systemd/network/05-scrubd-"+n.Iface+".network", n.networkd(), 0o644); err != nil {
			return err
		}
		return errors.Join(runLogged(log, "networkctl", "reload"), runLogged(log, "networkctl", "reconfigure", n.Iface))
	}
	const path = "/etc/network/interfaces"
	b, err := os.ReadFile(path)
	if err != nil {
		return errors.New("不認得這台主機的網路管理程式")
	}
	runLogged(log, "ifdown", "--force", n.Iface)
	if err := writeSystem(path, n.interfaces(string(b)), 0o644); err != nil {
		return err
	}
	return runLogged(log, "ifup", n.Iface)
}

// applyNM 以 NetworkManager 套用設定；修改介面目前使用的連線設定檔。
func (n NetConfig) applyNM(log io.Writer) error {
	out, _ := exec.Command("nmcli", "-g", "GENERAL.CONNECTION", "device", "show", n.Iface).Output()
	name := strings.TrimSpace(string(out))
	if name == "" || name == "--" {
		name = "scrubd-" + n.Iface
		if err := runLogged(log, "nmcli", "connection", "add", "type", "ethernet", "ifname", n.Iface, "con-name", name); err != nil {
			return err
		}
	}
	fam, gw := "ipv4", ""
	if n.Addr.IsValid() && n.Addr.Addr().Is6() {
		fam = "ipv6"
	}
	if n.Gateway.IsValid() {
		gw = n.Gateway.String()
	}
	args := []string{"connection", "modify", name, "connection.autoconnect", "yes"}
	if n.DHCP {
		args = append(args, "ipv4.method", "auto", "ipv4.addresses", "", "ipv4.gateway", "", "ipv4.dns", "", "ipv4.ignore-auto-dns", "no")
	} else {
		args = append(args, fam+".method", "manual", fam+".addresses", n.Addr.String(), fam+".gateway", gw)
	}
	for _, f := range []string{"ipv4", "ipv6"} {
		var ds []netip.Addr
		for _, d := range n.DNS {
			if d.Is4() == (f == "ipv4") {
				ds = append(ds, d)
			}
		}
		if len(ds) > 0 {
			args = append(args, f+".dns", words(ds), f+".ignore-auto-dns", "yes")
		}
	}
	if err := runLogged(log, "nmcli", args...); err != nil {
		return err
	}
	return runLogged(log, "nmcli", "connection", "up", name)
}
