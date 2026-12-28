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
type firewalld struct {
	conn   *dbus.Conn
	opened map[string]bool   // 由本系統開啟「同區域轉送」的區域；使用者原本就開啟的不在內，停止時也不會關閉
	bound  map[string]string // 由本系統明確指定區域的介面 → 區域
}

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
	zones := map[string]zoneInfo{def: {fallback: true}}
	for z, x := range act {
		zones[z] = zoneInfo{x["interfaces"], x["sources"], z == def}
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
	var errs []error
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
	errs = append(errs, d.forward(call, zones, systemIfaces(), w.Inside, w.Outside)...)
	return k, true, errors.Join(errs...)
}

// forward 讓內部網路可以經由同一個區域的介面上網。firewalld 1.0 以前預設不允許同區域的介面互相轉送。
// 同區域轉送只對明確指定區域的介面有效，因此由預設區域代管的介面要先指定到同一個區域，管制內容不變。
// 內外介面分屬不同區域時，代表使用者自己規劃過，不介入。
func (d *firewalld) forward(call func(out any, method string, args ...any) error, zones map[string]zoneInfo, system []string, in []Inside, outside []string) []error {
	var errs []error
	want := forwardZones(zones, system, in)
	set := func(zone string, on bool) error {
		return call(nil, fwdZone+".setZoneSettings2", zone, map[string]dbus.Variant{"forward": dbus.MakeVariant(on)})
	}
	for z := range d.opened {
		if slices.Contains(want, z) {
			continue
		}
		if err := set(z, false); err != nil && !strings.Contains(err.Error(), "INVALID_ZONE") {
			errs = append(errs, fmt.Errorf("區域 %s 的轉送沒有收回：%w", z, err))
			continue
		}
		delete(d.opened, z)
	}
	join := map[string]string{}
	for name, z := range zones {
		for _, i := range zoneIfaces(zones, system)[name] {
			used := slices.Contains(outside, i) || slices.ContainsFunc(in, func(x Inside) bool { return x.Iface == i })
			if z.fallback && used && slices.Contains(want, name) && (!slices.Contains(z.ifaces, i) || d.bound[i] == name) {
				join[i] = name
			}
		}
	}
	for i, z := range d.bound {
		if join[i] == z {
			continue
		}
		if err := call(nil, fwdZone+".removeInterface", z, i); err != nil && !strings.Contains(err.Error(), "UNKNOWN_INTERFACE") && !strings.Contains(err.Error(), "ZONE_CONFLICT") {
			errs = append(errs, fmt.Errorf("介面 %s 沒有從區域 %s 收回：%w", i, z, err))
			continue
		}
		delete(d.bound, i)
	}
	for i, z := range join {
		if slices.Contains(zones[z].ifaces, i) {
			continue
		}
		if err := call(nil, fwdZone+".addInterface", z, i); err != nil {
			errs = append(errs, fmt.Errorf("介面 %s 無法加入區域 %s：%w", i, z, err))
			continue
		}
		if d.bound == nil {
			d.bound = map[string]string{}
		}
		d.bound[i] = z
	}
	for _, z := range want {
		var now map[string]dbus.Variant
		if err := call(&now, fwdZone+".getZoneSettings2", z); err != nil {
			errs = append(errs, fmt.Errorf("區域 %s 無法允許內部網路上網（需要 firewalld 0.9 以上）：%w", z, err))
			continue
		}
		if on, _ := now["forward"].Value().(bool); on {
			continue
		}
		if err := set(z, true); err != nil {
			errs = append(errs, fmt.Errorf("區域 %s 無法允許內部網路上網：%w", z, err))
			continue
		}
		if d.opened == nil {
			d.opened = map[string]bool{}
		}
		d.opened[z] = true
	}
	return errs
}

// forwardZones 找出含有內部介面的區域。
func forwardZones(zones map[string]zoneInfo, system []string, in []Inside) []string {
	var out []string
	for name, ifs := range zoneIfaces(zones, system) {
		if slices.ContainsFunc(in, func(x Inside) bool { return slices.Contains(ifs, x.Iface) }) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// zoneIfaces 列出每個區域實際處理的介面；沒有指定區域的介面由預設區域處理。
func zoneIfaces(zones map[string]zoneInfo, system []string) map[string][]string {
	assigned := map[string]bool{}
	for _, z := range zones {
		for _, i := range z.ifaces {
			assigned[i] = true
		}
	}
	out := map[string][]string{}
	for name, z := range zones {
		in := slices.Clone(z.ifaces)
		if z.fallback {
			for _, i := range system {
				if !assigned[i] {
					in = append(in, i)
				}
			}
		}
		out[name] = in
	}
	return out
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
	handles := zoneIfaces(zones, system)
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
			in := handles[name]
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
