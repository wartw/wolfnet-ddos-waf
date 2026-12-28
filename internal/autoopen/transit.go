package autoopen

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"
)

// Transit 描述當閘道時可以經過本機的一般轉送流量。
//
// 主機防火牆放行後，仍由本系統的防火牆規則決定每條連線能不能通過。
// 本系統沒有設定預設封鎖時，只放行「內部網路連往外部」與它的回應，避免外部因此能直接連進內部網路。
type Transit struct {
	Inside  []string       // 內部網路介面
	Outside []string       // 對外介面
	Near    []netip.Prefix // 內部網段；firewalld 的區域混有對外介面時用來限制來源
	All     bool           // 本系統的規則預設封鎖，全部交由它逐條決定
	Guarded bool           // 本系統會擋下外部主動連入；firewalld 無法區分方向時需要
	Skip    []string       // 容器與虛擬機的介面，沿用建立它們的軟體的規則
}

// on 回報是否有需要放行的轉送流量。
func (t Transit) on() bool { return len(t.Outside) > 0 && (t.All || len(t.Inside) > 0) }

// pairs 列出可以由內往外的介面組合。
func (t Transit) pairs() [][2]string {
	var out [][2]string
	for _, i := range t.Inside {
		for _, o := range t.Outside {
			out = append(out, [2]string{i, o})
		}
	}
	return out
}

// iptablesTransit 產生 iptables 的轉送放行規則，寫法與 iptables -S 一致。
func iptablesTransit(t Transit, v6 bool) []string {
	if !t.on() {
		return nil
	}
	const reply = "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
	if !t.All {
		out := []string{reply}
		for _, p := range t.pairs() {
			rule := "-i " + p[0] + " -o " + p[1] + " -j ACCEPT"
			if p[0] != p[1] {
				out = append(out, rule)
				continue
			}
			for _, n := range family(t.Near, v6) { // 內外共用一張網卡，只能用來源區分
				out = append(out, "-s "+n+" "+rule)
			}
		}
		return out
	}
	var out []string
	for _, i := range t.Skip {
		out = append(out, "-i "+i+" -j RETURN", "-o "+i+" -j RETURN")
	}
	return append(out, "-j ACCEPT")
}

// nftTransit 產生 nftables 的轉送放行規則。
func nftTransit(t Transit, fam string) []string {
	if !t.on() {
		return nil
	}
	if !t.All {
		out := []string{"ct state established,related accept"}
		for _, p := range t.pairs() {
			rule := fmt.Sprintf("iifname %q oifname %q ", p[0], p[1])
			if p[0] != p[1] {
				out = append(out, rule+"accept")
				continue
			}
			for _, f := range nftFamilies(fam) {
				for _, n := range family(t.Near, f == "ip6") {
					out = append(out, rule+f+" saddr "+n+" accept")
				}
			}
		}
		return out
	}
	if len(t.Skip) == 0 {
		return []string{"accept"}
	}
	var q []string
	for _, i := range t.Skip {
		q = append(q, fmt.Sprintf("%q", i))
	}
	set := "{ " + strings.Join(q, ", ") + " }"
	return []string{"iifname != " + set + " oifname != " + set + " accept"}
}

const (
	fwdPolicy = fwdName + ".policy"
	fwdConfig = fwdName + ".config"
	// policyName 是本系統在 firewalld 建立的政策。永久設定中只有空的政策，沒有任何作用；放行內容都是暫時的。
	policyName = "scrubd-auto"
)

// transitPolicy 是要套用到 firewalld 政策的內容。
type transitPolicy struct {
	ingress, egress, rules []string
	shared                 bool // 內外介面在同一個區域，firewalld 分不出方向
}

// newTransitPolicy 依區域算出政策的內容。zones 是使用中的區域。
func newTransitPolicy(t Transit, zones map[string]zoneInfo, def string) transitPolicy {
	if !t.on() {
		return transitPolicy{}
	}
	if t.All {
		return transitPolicy{ingress: []string{"ANY"}, egress: []string{"ANY"}, rules: []string{"rule " + fwdMark + " accept"}}
	}
	of := func(iface string) string {
		for n, z := range zones {
			if slices.Contains(z.ifaces, iface) {
				return n
			}
		}
		return def
	}
	var p transitPolicy
	mixed := false
	for _, o := range t.Outside {
		if z := of(o); !slices.Contains(p.egress, z) {
			p.egress = append(p.egress, z)
		}
	}
	for _, i := range t.Inside {
		z := of(i)
		if !slices.Contains(p.ingress, z) {
			p.ingress = append(p.ingress, z)
		}
		p.shared = p.shared || slices.Contains(p.egress, z)
		mixed = mixed || p.shared || slices.ContainsFunc(zones[z].ifaces, func(x string) bool { return !slices.Contains(t.Inside, x) })
	}
	slices.Sort(p.ingress)
	slices.Sort(p.egress)
	if !mixed {
		p.rules = []string{"rule " + fwdMark + " accept"}
		return p
	}
	for _, n := range t.Near {
		fam := "ipv4"
		if n.Addr().Is6() {
			fam = "ipv6"
		}
		p.rules = append(p.rules, fmt.Sprintf(`rule %s family="%s" source address="%s" accept`, fwdMark, fam, n))
	}
	return p
}

// caller 呼叫 firewalld 的方法。
type caller func(out any, method string, args ...any) error

// syncTransit 讓 firewalld 的轉送政策與 t 一致。
func (d *firewalld) syncTransit(ctx context.Context, call caller, t Transit, zones map[string]zoneInfo, def string) error {
	var names []string
	if err := call(&names, fwdPolicy+".getPolicies"); err != nil {
		if !t.on() {
			return nil // 舊版沒有政策功能，也就不會有殘留
		}
		return errors.New("firewalld 太舊（需要 0.9 以上），請自行放行轉送流量")
	}
	if !slices.Contains(names, policyName) {
		if !t.on() {
			return nil
		}
		if err := d.createPolicy(ctx, call); err != nil {
			return err
		}
		return errReloaded
	}
	if t.on() { // 沒有指定區域的介面不受政策管制，先明確放進原本就會處理它的預設區域
		for _, i := range slices.Concat(t.Inside, t.Outside) {
			if !slices.ContainsFunc(mapValues(zones), func(z zoneInfo) bool { return slices.Contains(z.ifaces, i) }) {
				if err := call(nil, fwdZone+".addInterface", def, i); err != nil && !strings.Contains(err.Error(), "ALREADY") && !strings.Contains(err.Error(), "CONFLICT") {
					return fmt.Errorf("介面 %s：%w", i, err)
				}
				z := zones[def]
				z.ifaces = append(slices.Clone(z.ifaces), i)
				zones[def] = z
			}
		}
	}
	want := newTransitPolicy(t, zones, def)
	var blocked error
	if want.shared && !t.Guarded { // 這時放行等於讓上游網路也能連進來，因此收回
		want, blocked = transitPolicy{}, errors.New("內外介面在 firewalld 的同一個區域，而且沒有啟用「拒絕外部主動連入」，因此沒有放行轉送流量；請啟用它，或把對外介面移到其他區域")
	}
	var cur map[string]dbus.Variant
	if err := call(&cur, fwdPolicy+".getPolicySettings", policyName); err != nil {
		return err
	}
	list := func(k string) []string {
		v, _ := cur[k].Value().([]string)
		return v
	}
	same := func(a, b []string) bool {
		x, y := []string{}, []string{}
		for _, s := range a {
			x = append(x, normal(s))
		}
		for _, s := range b {
			y = append(y, normal(s))
		}
		slices.Sort(x)
		slices.Sort(y)
		return slices.Equal(x, y)
	}
	have := transitPolicy{ingress: list("ingress_zones"), egress: list("egress_zones"), rules: list("rich_rules")}
	if same(have.ingress, want.ingress) && same(have.egress, want.egress) && same(have.rules, want.rules) {
		return blocked
	}
	// 先清空再設定：ANY 不能與其他區域並存，直接改寫會被拒絕。
	set := func(p transitPolicy) error {
		m := map[string]dbus.Variant{}
		for k, v := range map[string][]string{"ingress_zones": p.ingress, "egress_zones": p.egress, "rich_rules": p.rules} {
			if v == nil {
				v = []string{}
			}
			m[k] = dbus.MakeVariant(v)
		}
		return call(nil, fwdPolicy+".setPolicySettings", policyName, m)
	}
	if err := set(transitPolicy{}); err != nil {
		return err
	}
	if !t.on() || blocked != nil {
		return blocked
	}
	return set(want)
}

// errReloaded 表示 firewalld 剛重新載入，需要重新同步。
var errReloaded = errors.New("firewalld 已重新載入")

// createPolicy 在永久設定建立空的政策。firewalld 只能從永久設定載入政策，因此需要重新載入一次；之後不會再發生。
func (d *firewalld) createPolicy(ctx context.Context, call caller) error {
	cfg := d.conn.Object(fwdName, fwdPath+"/config")
	var names []string
	if err := cfg.CallWithContext(ctx, fwdConfig+".getPolicyNames", 0).Store(&names); err != nil {
		return err
	}
	if !slices.Contains(names, policyName) {
		m := map[string]dbus.Variant{"description": dbus.MakeVariant("由 scrubd 自動管理轉送流量，請勿修改")}
		if err := cfg.CallWithContext(ctx, fwdConfig+".addPolicy", 0, policyName, m).Err; err != nil {
			return fmt.Errorf("建立轉送政策：%w", err)
		}
	}
	return call(nil, fwdName+".reload")
}

// dropPolicy 從永久設定刪除本系統建立的政策，供移除程式時使用。
func (d *firewalld) dropPolicy(ctx context.Context) error {
	if d.conn == nil {
		return nil // 沒有 firewalld
	}
	var path dbus.ObjectPath
	if err := d.conn.Object(fwdName, fwdPath+"/config").CallWithContext(ctx, fwdConfig+".getPolicyByName", 0, policyName).Store(&path); err != nil {
		return nil // 沒有建立過
	}
	return d.conn.Object(fwdName, path).CallWithContext(ctx, fwdConfig+".policy.remove", 0).Err
}

// mapValues 取出所有區域。
func mapValues(m map[string]zoneInfo) []zoneInfo {
	var out []zoneInfo
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
