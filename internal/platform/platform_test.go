package platform

import (
	"net/netip"
	"strings"
	"testing"

	"scrubd/internal/policy"
)

// TestCountInbound 確認主動連出的連線不會被當成攻擊。
func TestCountInbound(t *testing.T) {
	ap := netip.MustParseAddrPort
	rows := []tcpRow{
		{local: ap("0.0.0.0:443"), listening: true},
		{local: ap("10.0.0.1:443"), remote: ap("203.0.113.5:1000")},
		{local: ap("10.0.0.1:443"), remote: ap("[::ffff:203.0.113.5]:1001")},
		{local: ap("10.0.0.1:443"), remote: ap("203.0.113.5:1002"), timeWait: true},
		{local: ap("10.0.0.1:50000"), remote: ap("198.51.100.7:5432")},
		{local: ap("127.0.0.1:443"), remote: ap("127.0.0.1:5000")},
	}
	c, total := countInbound(rows)
	if total != 2 || c[netip.MustParseAddr("203.0.113.5")] != 2 || len(c) != 1 {
		t.Fatalf("%v %d", c, total)
	}
}

// TestDryRunNeverDrops 確認觀察模式產生的規則不含任何丟棄動作。
func TestDryRunNeverDrops(t *testing.T) {
	o := Options{Scrub: true, DryRun: true, Gateway: true, Sampling: true, Limits: Limits{PPS: 1, SYN: 1, Mbps: 1, Conns: 1}}
	if s := nftSetup(o); strings.Contains(s, "drop") {
		t.Fatal(s)
	}
	o.DryRun = false
	if s := nftSetup(o); strings.Count(s, " drop\n") != 5 {
		t.Fatal(s)
	}
}

// TestNamesNeverReachCommands 確認使用者輸入的名稱不會出現在系統指令中。
func TestNamesNeverReachCommands(t *testing.T) {
	evil := `"; flush ruleset; #`
	p := policy.Policy{Default: "accept", Rules: []policy.Rule{{Name: evil, Enabled: true, Action: "drop", Proto: "tcp", Ports: "80"}},
		NAT: []policy.NAT{{Name: evil, Enabled: true, Mode: "full", Proto: "tcp", Ports: "80", Target: netip.MustParseAddr("10.0.0.5")}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if s, _ := nftPolicy(p, Options{Gateway: true, Sampling: true}, ruleObjs{}); strings.Contains(s, "flush ruleset") {
		t.Fatal(s)
	}
}

// TestMixedFamilies 確認只有一個 IP 版本同時有來源與目的時，不會為另一個版本產生不受限制的規則。
func TestMixedFamilies(t *testing.T) {
	m := addrMatches(side{ps: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}}, side{ps: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, inlineSet)
	if len(m) != 1 || strings.Contains(m[0], "ip6") {
		t.Fatal(m)
	}
}

// TestInspectedForwardRules 確認啟用 SSL 解密後，轉送規則仍會在 input 掛載點用原本的目的地比對。
func TestInspectedForwardRules(t *testing.T) {
	r := policy.Rule{Enabled: true, Action: "drop", Direction: policy.DirForward, Proto: "tcp", Ports: "443"}
	x := policy.Resolved{Services: []policy.Service{{Proto: "tcp", Ports: "443"}}}
	if m := ruleMatches(r, x, hookIn, Options{Gateway: true}, inlineSet); m != nil {
		t.Fatal("未啟用解密時，轉送規則不應影響進入本機的流量", m)
	}
	m := ruleMatches(r, x, hookIn, Options{Gateway: true, InspectPort: 8445}, inlineSet)
	if len(m) != 1 || !strings.HasPrefix(m[0], markIs("ct", markInspect, markInspect)) || !strings.Contains(m[0], "ct original proto-dst { 443 }") {
		t.Fatal(m)
	}
	r.Direction = policy.DirIn
	for _, s := range ruleMatches(r, x, hookIn, Options{Gateway: true, InspectPort: 8445}, inlineSet) {
		if !strings.HasPrefix(s, markIs("ct", markInspect, 0)) {
			t.Fatal("進入本機的規則不應影響被解密的轉送連線", s)
		}
	}
}

// TestForceDNSOrder 確認強制 DNS 排在解密導向之前，否則要封鎖的連線會先被解密代理接手。
func TestForceDNSOrder(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	p := policy.Policy{Default: "drop", DNS: policy.DNSPolicy{Enabled: true, IfIn: []string{"lan0"}, Src: lan}, Inspect: policy.InspectPolicy{Enabled: true, Src: lan}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	s, _ := nftPolicy(p, Options{Gateway: true, Firewall: true, InspectPort: 8445, DNSPort: 53}, ruleObjs{})
	if a, b := strings.Index(s, "jump dns_nat"), strings.Index(s, "redirect to :8445"); a < 0 || b < a {
		t.Fatal(a, b, s)
	}
	if strings.Count(s, "jump dns_check") != 2 || !strings.Contains(s, `fw_in iifname { "lan0" } meta l4proto { tcp, udp } th dport 53 accept`) {
		t.Fatal(s)
	}
	p.DNS.Enabled = false
	if s, _ = nftPolicy(p, Options{Gateway: true, Firewall: true, InspectPort: 8445, DNSPort: 53}, ruleObjs{}); strings.Contains(s, "jump dns_") {
		t.Fatal("停用後不應留下規則")
	}
}
