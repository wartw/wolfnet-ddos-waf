package autoopen

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"
)

// firewalld 透過 D-Bus 加入暫時規則（rich rule）。暫時規則不寫入設定檔，firewalld 重新載入後會消失，由定期核對補回。
type firewalld struct{ conn *dbus.Conn }

const (
	fwdName = "org.fedoraproject.FirewallD1"
	fwdPath = "/org/fedoraproject/FirewallD1"
	fwdZone = fwdName + ".zone"
	// fwdMark 是本系統專用的優先序，用來辨識自己的規則。正數代表排在使用者的規則之後、區域的預設動作之前。
	fwdMark = `priority="31977"`
)

// fwdServices 是常見服務對應的連接埠；firewalld 的區域以服務名稱放行。
var fwdServices = map[string][]string{"dns": {"tcp/53", "udp/53"}, "http": {"tcp/80"}, "https": {"tcp/443"}, "syslog": {"udp/514"}, "syslog-tls": {"tcp/6514", "udp/6514"}}

// richPort 取出使用者的 rich rule 指名的連接埠。
var richPort = regexp.MustCompile(` port port="([0-9-]+)" protocol="(tcp|udp)"`)

// richService 取出使用者的 rich rule 指名的服務。
var richService = regexp.MustCompile(` service name="([^"]+)"`)

// name 回傳顯示名稱。
func (*firewalld) name() string { return "firewalld" }

// zoneInfo 是一個使用中的區域。
type zoneInfo struct {
	ifaces, sources []string
	fallback        bool // 預設區域，會處理所有沒有指定區域的介面
}

// sync 實作 firewall。
func (d *firewalld) sync(ctx context.Context, w Want) (kept, bool, error) {
	k, active, err := d.apply(ctx, w)
	if errors.Is(err, errReloaded) { // 重新載入會清掉暫時規則，立即重做一次，不等下次核對
		k, active, err = d.apply(ctx, w)
	}
	return k, active, err
}

// apply 執行一次同步。
func (d *firewalld) apply(ctx context.Context, w Want) (kept, bool, error) {
	if d.conn == nil || !d.conn.Connected() {
		c, err := dbus.ConnectSystemBus()
		if err != nil {
			return nil, false, nil // 沒有 D-Bus 就不會有 firewalld
		}
		d.conn = c
	}
	var running bool
	if err := d.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, fwdName).Store(&running); err != nil || !running {
		return nil, false, err
	}
	obj := d.conn.Object(fwdName, fwdPath)
	call := func(out any, method string, args ...any) error {
		c := obj.CallWithContext(ctx, method, 0, args...)
		if c.Err != nil || out == nil {
			return c.Err
		}
		return c.Store(out)
	}
	var all []string
	var def string
	var act map[string]map[string][]string
	if err := errors.Join(call(&all, fwdZone+".getZones"), call(&def, fwdName+".getDefaultZone"), call(&act, fwdZone+".getActiveZones")); err != nil {
		return nil, true, err
	}
	var transitErr error // 不影響連接埠的放行
	zones := map[string]zoneInfo{def: {fallback: true}}
	for z, x := range act {
		zones[z] = zoneInfo{x["interfaces"], x["sources"], z == def}
	}
	if err := d.syncTransit(ctx, call, w.Transit, zones, def); errors.Is(err, errReloaded) {
		return nil, true, err
	} else if err != nil {
		transitErr = fmt.Errorf("轉送流量：%w", err)
	}
	rich, user := map[string][]string{}, []string{}
	for _, z := range all {
		var rs, services []string
		var ports [][]string
		if err := call(&rs, fwdZone+".getRichRules", z); err != nil {
			return nil, true, err
		}
		rich[z] = rs
		if _, ok := zones[z]; !ok {
			continue
		}
		if err := errors.Join(call(&services, fwdZone+".getServices", z), call(&ports, fwdZone+".getPorts", z)); err != nil {
			return nil, true, err
		}
		user = append(user, claimed(rs, services, ports)...)
	}
	k := kept{}
	want := zoneRules(w.Ports, zones, systemIfaces(), user, k)
	errs := []error{transitErr}
	for _, z := range all {
		have := map[string]string{} // 正規化內容 → 原文
		for _, r := range rich[z] {
			if strings.Contains(r, fwdMark) {
				have[normal(r)] = r
			}
		}
		for _, r := range want[z] {
			if _, ok := have[normal(r)]; ok {
				delete(have, normal(r))
				continue
			}
			if err := call(nil, fwdZone+".addRichRule", z, r, int32(0)); err != nil && !strings.Contains(err.Error(), "ALREADY_ENABLED") {
				errs = append(errs, fmt.Errorf("區域 %s：%w", z, err))
			}
		}
		for _, r := range have {
			if err := call(nil, fwdZone+".removeRichRule", z, r); err != nil {
				errs = append(errs, fmt.Errorf("區域 %s：%w", z, err))
			}
		}
	}
	return k, true, errors.Join(errs...)
}

// normal 忽略欄位順序，不同版本的 firewalld 回傳的寫法才能互相比對。
func normal(rule string) string {
	f := strings.Fields(rule)
	slices.Sort(f)
	return strings.Join(f, " ")
}

// claimed 列出使用者在一個區域已指名的連接埠，格式為「協定/連接埠」或「協定/起-迄」。
func claimed(rich, services []string, ports [][]string) []string {
	var out []string
	for _, r := range rich {
		if strings.Contains(r, fwdMark) {
			continue
		}
		if m := richPort.FindStringSubmatch(r); m != nil {
			out = append(out, m[2]+"/"+m[1])
		}
		if m := richService.FindStringSubmatch(r); m != nil {
			out = append(out, fwdServices[m[1]]...)
		}
	}
	for _, s := range services {
		out = append(out, fwdServices[s]...)
	}
	for _, p := range ports {
		if len(p) == 2 {
			out = append(out, p[1]+"/"+p[0])
		}
	}
	return out
}

// systemIfaces 列出目前的網路介面，用來判斷預設區域會處理哪些介面。
func systemIfaces() []string {
	var out []string
	ifs, _ := net.Interfaces() // 讀不到時，預設區域一律視為混用，會改以來源限制
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 {
			out = append(out, i.Name)
		}
	}
	return out
}

// zoneRules 算出每個區域需要的規則。
func zoneRules(ports []Port, zones map[string]zoneInfo, system, user []string, k kept) map[string][]string {
	assigned := map[string]bool{}
	for _, z := range zones {
		for _, i := range z.ifaces {
			assigned[i] = true
		}
	}
	out := map[string][]string{}
	for _, p := range ports {
		if slices.ContainsFunc(user, func(u string) bool {
			proto, r, _ := strings.Cut(u, "/")
			return proto == p.Proto && portIn(r, "-", p.Port)
		}) {
			k[Key(p)] = true
			continue
		}
		for name, z := range zones {
			in := slices.Clone(z.ifaces)
			if z.fallback {
				for _, i := range system {
					if !assigned[i] {
						in = append(in, i)
					}
				}
			}
			q := p
			q.Ifaces = nil // rich rule 不能指定介面，由區域決定
			if len(p.Ifaces) > 0 {
				covers := slices.ContainsFunc(in, func(i string) bool { return slices.Contains(p.Ifaces, i) })
				if !covers && len(z.sources) == 0 {
					continue
				}
				outside := slices.ContainsFunc(in, func(i string) bool { return !slices.Contains(p.Ifaces, i) })
				// 區域也包含其他介面（例如對外介面）時，必須限制來源，不可對外開放。
				if (outside || len(in) == 0 || len(z.sources) > 0) && len(p.Src) == 0 {
					q.Src = p.Near
					if len(q.Src) == 0 {
						continue
					}
				}
			}
			for _, r := range richRules(q) {
				if !slices.Contains(out[name], r) {
					out[name] = append(out[name], r)
				}
			}
		}
	}
	return out
}

// richRules 產生 rich rule；沒有限制位址時一條規則同時適用兩種 IP 版本。
func richRules(p Port) []string {
	end := fmt.Sprintf(` port port="%d" protocol="%s" accept`, p.Port, p.Proto)
	if len(p.Src) == 0 && !p.Dst.IsValid() {
		return []string{"rule " + fwdMark + end}
	}
	var out []string
	for i, fam := range []string{"ipv4", "ipv6"} {
		for _, a := range p.atoms(i == 1) {
			s := fmt.Sprintf(`rule %s family="%s"`, fwdMark, fam)
			if a.src != "" {
				s += fmt.Sprintf(` source address="%s"`, a.src)
			}
			if a.dst != "" {
				s += fmt.Sprintf(` destination address="%s"`, a.dst)
			}
			out = append(out, s+end)
		}
	}
	return out
}
