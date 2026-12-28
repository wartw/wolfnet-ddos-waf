package policy

import (
	"net/netip"
	"testing"
)

// TestAppPolicyValidate 確認不合法的應用規則與解密設定會被拒絕。
func TestAppPolicyValidate(t *testing.T) {
	rule := func(apps, domains []string) AppPolicy {
		return AppPolicy{Rules: []AppRule{{Action: "drop", Apps: apps, Domains: domains}}}
	}
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	for i, p := range []Policy{
		{Apps: rule(nil, nil)}, {Apps: rule([]string{"X; drop"}, nil)}, {Apps: rule(nil, []string{"https://a.com"})},
		{Apps: rule(nil, []string{"a.com/<x>"})}, {Apps: rule(nil, []string{"com"})}, {Apps: rule(nil, []string{"10.0.0.1 "})},
		{Inspect: InspectPolicy{Enabled: true}}, {Inspect: InspectPolicy{Enabled: true, Src: all}},
		{Inspect: InspectPolicy{ExemptDomains: []string{"a.com/x"}}}, {Inspect: InspectPolicy{Ports: "0"}},
	} {
		p.Default = "accept"
		if err := p.Validate(); err == nil {
			t.Errorf("第 %d 組應拒絕：%+v", i, p)
		}
	}
	p := Policy{Default: "accept", Apps: rule([]string{"cat:video", "all"}, []string{" *.Example.COM. ", "a.com/Path/x"})}
	if err := p.Validate(); err != nil || p.Apps.Rules[0].Domains[0] != "example.com" || p.Apps.Rules[0].Domains[1] != "a.com/Path/x" {
		t.Fatal(err, p.Apps.Rules)
	}
}
