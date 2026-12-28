package policy

import (
	"net/netip"
	"testing"
)

// TestDNSPolicy 確認拒絕會讓強制 DNS 失去作用、或可能注入核心規則的設定。
func TestDNSPolicy(t *testing.T) {
	all, lan := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for i, c := range []struct {
		d  DNSPolicy
		ok bool
	}{
		{DNSPolicy{}, true},
		{DNSPolicy{Enabled: true}, false},
		{DNSPolicy{Enabled: true, IfIn: []string{"lan0"}}, true},
		{DNSPolicy{Enabled: true, Src: lan}, true},
		{DNSPolicy{Enabled: true, Src: all}, false},
		{DNSPolicy{Enabled: true, Src: lan, ExemptSrc: all}, false},
		{DNSPolicy{Enabled: true, Src: lan, ExemptDst: all}, false},
		{DNSPolicy{Enabled: true, IfIn: []string{`x" }; flush ruleset`}}, false},
	} {
		p := Policy{Default: "accept", DNS: c.d}
		if err := p.Validate(); (err == nil) != c.ok {
			t.Errorf("第 %d 項：%v", i, err)
		}
	}
}
