package autoopen

import (
	"net/netip"
	"slices"
	"testing"
)

// TestTransit 確認轉送只開放由內往外；政策預設封鎖時才全部交由本系統決定，且不影響容器。
func TestTransit(t *testing.T) {
	near := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fc00::/7")}
	out := Transit{Inside: []string{"lan0", "lan1"}, Outside: []string{"wan0"}, Near: near, Skip: []string{"docker0"}}
	all, none := out, out
	all.All, none.Outside = true, nil
	const reply = "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
	for name, c := range map[string]struct {
		t        Transit
		ipt, nft []string
	}{
		"由內往外":    {out, []string{reply, "-i lan0 -o wan0 -j ACCEPT", "-i lan1 -o wan0 -j ACCEPT"}, []string{"ct state established,related accept", `iifname "lan0" oifname "wan0" accept`, `iifname "lan1" oifname "wan0" accept`}},
		"預設封鎖":    {all, []string{"-i docker0 -j RETURN", "-o docker0 -j RETURN", "-j ACCEPT"}, []string{`iifname != { "docker0" } oifname != { "docker0" } accept`}},
		"不知道對外介面": {none, nil, nil},
		"沒有設定":    {Transit{}, nil, nil},
		"只有對外介面":  {Transit{Outside: []string{"wan0"}}, nil, nil},
	} {
		if got := iptablesTransit(c.t, false); !slices.Equal(got, c.ipt) {
			t.Errorf("%s iptables：%q", name, got)
		}
		if got := nftTransit(c.t, "inet"); !slices.Equal(got, c.nft) {
			t.Errorf("%s nftables：%q", name, got)
		}
	}
}

// TestTransitPolicy 確認 firewalld 的政策：內外同一區域時要限制來源，否則外部也能轉送進來。
func TestTransitPolicy(t *testing.T) {
	tr := Transit{Inside: []string{"lan0"}, Outside: []string{"wan0"}, Near: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fc00::/7")}}
	strict := tr
	strict.All = true
	any4, any6 := `rule `+fwdMark+` family="ipv4" source address="10.0.0.0/8" accept`, `rule `+fwdMark+` family="ipv6" source address="fc00::/7" accept`
	for name, c := range map[string]struct {
		t     Transit
		zones map[string]zoneInfo
		want  transitPolicy
	}{
		"分開的區域":      {tr, map[string]zoneInfo{"internal": {ifaces: []string{"lan0"}}, "external": {ifaces: []string{"wan0"}}}, transitPolicy{ingress: []string{"internal"}, egress: []string{"external"}, rules: []string{"rule " + fwdMark + " accept"}}},
		"同一個區域":      {tr, map[string]zoneInfo{"public": {ifaces: []string{"lan0", "wan0"}}}, transitPolicy{ingress: []string{"public"}, egress: []string{"public"}, rules: []string{any4, any6}}},
		"都在預設區域":     {tr, map[string]zoneInfo{}, transitPolicy{ingress: []string{"public"}, egress: []string{"public"}, rules: []string{any4, any6}}},
		"內部區域混有其他介面": {tr, map[string]zoneInfo{"internal": {ifaces: []string{"lan0", "dmz0"}}, "external": {ifaces: []string{"wan0"}}}, transitPolicy{ingress: []string{"internal"}, egress: []string{"external"}, rules: []string{any4, any6}}},
		"預設封鎖":       {strict, map[string]zoneInfo{}, transitPolicy{ingress: []string{"ANY"}, egress: []string{"ANY"}, rules: []string{"rule " + fwdMark + " accept"}}},
		"沒有轉送":       {Transit{}, map[string]zoneInfo{}, transitPolicy{}},
	} {
		p := newTransitPolicy(c.t, c.zones, "public")
		if !slices.Equal(p.ingress, c.want.ingress) || !slices.Equal(p.egress, c.want.egress) || !slices.Equal(p.rules, c.want.rules) {
			t.Errorf("%s：%+v", name, p)
		}
	}
}

// TestTransitOneNIC 確認內外共用一張網卡時，只放行來自內部網段的流量。
func TestTransitOneNIC(t *testing.T) {
	near := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/64")}
	tr := Transit{Inside: []string{"eth0"}, Outside: []string{"eth0"}, Near: near}
	reply := "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
	if got := iptablesTransit(tr, false); !slices.Equal(got, []string{reply, "-s 192.168.1.0/24 -i eth0 -o eth0 -j ACCEPT"}) {
		t.Errorf("得到 %q", got)
	}
	if got := iptablesTransit(tr, true); !slices.Equal(got, []string{reply, "-s fd00::/64 -i eth0 -o eth0 -j ACCEPT"}) {
		t.Errorf("得到 %q", got)
	}
	want := []string{"ct state established,related accept", `iifname "eth0" oifname "eth0" ip saddr 192.168.1.0/24 accept`, `iifname "eth0" oifname "eth0" ip6 saddr fd00::/64 accept`}
	if got := nftTransit(tr, "inet"); !slices.Equal(got, want) {
		t.Errorf("得到 %q", got)
	}
	if !newTransitPolicy(tr, map[string]zoneInfo{}, "public").shared {
		t.Error("同一張網卡應視為同一個區域")
	}
}
