package autoopen

import (
	"net/netip"
	"slices"
	"testing"
)

// TestInsideRules 確認只放行從內部介面送出的連線與回程，沒有內部網路時不放行任何轉送。
func TestInsideRules(t *testing.T) {
	near := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/64")}
	lan := []Inside{{Iface: "lan0"}}
	one := []Inside{{Iface: "eth0", Src: near}}
	reply := "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
	for _, c := range []struct {
		fam  string
		in   []Inside
		want []string
	}{
		{"ip", nil, nil},
		{"ip", lan, []string{"-i lan0 -j ACCEPT", reply}},
		{"ip", one, []string{"-s 192.168.1.0/24 -i eth0 -j ACCEPT", reply}},
		{"ip6", one, []string{"-s fd00::/64 -i eth0 -j ACCEPT", reply}},
	} {
		if got := newIPTables(c.fam).insideRules(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%s %v 得到 %q", c.fam, c.in, got)
		}
	}
	if got := nftInside(nil, "inet"); got != nil {
		t.Errorf("沒有內部網路卻放行 %q", got)
	}
	want := []string{`iifname "eth0" ip saddr 192.168.1.0/24 accept`, `iifname "eth0" ip6 saddr fd00::/64 accept`, "ct state established,related accept"}
	if got := nftInside(one, "inet"); !slices.Equal(got, want) {
		t.Errorf("得到 %q", got)
	}
}

// TestForwardZones 確認只處理含有內部介面的區域，並計入由預設區域處理的介面。
func TestForwardZones(t *testing.T) {
	zones := map[string]zoneInfo{"public": {ifaces: []string{"wan0"}, fallback: true}, "dmz": {ifaces: []string{"dmz0"}}}
	system := []string{"wan0", "lan0", "dmz0"}
	if got := forwardZones(zones, system, []Inside{{Iface: "lan0"}}); !slices.Equal(got, []string{"public"}) {
		t.Errorf("得到 %q", got)
	}
	if got := forwardZones(zones, system, nil); len(got) != 0 {
		t.Errorf("沒有內部網路卻得到 %q", got)
	}
}
