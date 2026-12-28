package autoopen

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"scrubd/internal/core"
)

// pfx 解析網段。
func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// TestIPTablesRules 確認位址版本不會混用，也不會因為篩選後是空的而變成不限制。
func TestIPTablesRules(t *testing.T) {
	ports := []Port{{Name: "a", Proto: "udp", Port: 514, Src: pfx("10.0.0.9/32")}, {Name: "b", Proto: "tcp", Port: 53, Ifaces: []string{"lan0"}},
		{Name: "c", Proto: "tcp", Port: 443, Dst: netip.MustParseAddr("192.0.2.1")}}
	k := kept{}
	got := newIPTables("ip").inRules(ports, parseSave(""), k)
	want := []string{"-s 10.0.0.9/32 -p udp -m udp --dport 514 -j ACCEPT", "-i lan0 -p tcp -m tcp --dport 53 -j ACCEPT", "-d 192.0.2.1/32 -p tcp -m tcp --dport 443 -j ACCEPT"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	if got := newIPTables("ip6").inRules(ports, parseSave(""), k); !slices.Equal(got, want[1:2]) {
		t.Fatalf("IPv6：%q", got)
	}
}

// TestMentions 確認使用者指名過的連接埠會被辨識，其他協定與轉送規則不算。
func TestMentions(t *testing.T) {
	rs := parseSave(`-P INPUT DROP
-P FORWARD DROP
-N mine
-N DOCKER
-A INPUT -j mine
-A mine -s 10.0.0.0/8 -p tcp -m multiport --dports 80,8000:8100 -j ACCEPT
-A mine -p udp -m udp --dport 53 -m comment --comment "a b" -j DROP
-A mine -p tcp -m tcp ! --dport 9444 -j LOG
-A INPUT -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A FORWARD -p tcp -m tcp --dport 443 -j ACCEPT
-A DOCKER -p tcp -m tcp --dport 2222 -j ACCEPT
`)
	for _, c := range []struct {
		proto string
		port  uint16
		want  bool
	}{{"tcp", 80, true}, {"tcp", 8050, true}, {"udp", 53, true}, {"tcp", 53, false}, {"tcp", 443, false}, {"tcp", 2222, false}, {"tcp", 9444, false}, {"udp", 80, false}, {"udp", 5353, false}} {
		if got := rs.mentions(c.proto, c.port); got != c.want {
			t.Errorf("%s %d = %v", c.proto, c.port, got)
		}
	}
	table := `table inet f {
  chain input {
    tcp dport { 22, 2200-2300 } accept
    th dport 53 accept
    ip6 daddr ff02::fb udp dport 5353 accept
    tcp dport 443 accept comment "scrubd-auto-1f"
  }
}`
	for _, c := range []struct {
		proto string
		port  uint16
		want  bool
	}{{"tcp", 2222, true}, {"udp", 22, false}, {"udp", 53, true}, {"tcp", 443, false}, {"udp", 5353, false}} {
		if got := nftMentions(table, c.proto, c.port); got != c.want {
			t.Errorf("nft %s %d = %v", c.proto, c.port, got)
		}
	}
}

// TestParseChain 確認只有真正無條件的封鎖才會被當成結尾，並能辨識自己的規則。
func TestParseChain(t *testing.T) {
	st := parseChain(`table inet f {
	chain input { # handle 1
		type filter hook input priority filter; policy accept;
		tcp dport 22 accept # handle 4
		tcp dport 443 accept comment "scrubd-auto-ab" # handle 9
		counter packets 3 bytes 180 log prefix "a drop " reject with icmpx admin-prohibited # handle 5
	}
}`)
	if !slices.Equal(st.ours, []string{"9"}) || st.hash != "ab" || st.tail != "5" {
		t.Fatalf("%+v", st)
	}
	for _, s := range []string{"ip saddr 1.2.3.4 drop # handle 5", "tcp dport 22 drop # handle 5", "jump x # handle 5"} {
		if st := parseChain(s); st.tail != "" {
			t.Errorf("%q 被當成無條件封鎖", s)
		}
	}
	c := nftChain{Family: "inet", Table: "f", Name: "input"}
	s := chainState{tail: "5"}.script(c, []string{"tcp dport 443 accept"})
	if !strings.HasPrefix(s, "insert rule inet f input handle 5 tcp dport 443 accept comment ") {
		t.Fatal(s)
	}
	h := strings.Split(strings.Split(s, nftMark)[1], `"`)[0]
	if s := (chainState{ours: []string{"9"}, hash: h, tail: "5"}).script(c, []string{"tcp dport 443 accept"}); s != "" {
		t.Fatalf("內容相同時不應更動：%s", s)
	}
	if s := (chainState{ours: []string{"9"}, hash: h}).script(c, nil); s != "delete rule inet f input handle 9\n" {
		t.Fatal(s)
	}
}

// TestParseChains 確認不會碰本系統、firewalld 與 iptables 的表，也拒絕奇怪的名稱。
func TestParseChains(t *testing.T) {
	cs, err := parseChains(`{"nftables":[{"metainfo":{}},
{"chain":{"family":"inet","table":"scrubd","name":"fw_in","type":"filter","hook":"input"}},
{"chain":{"family":"inet","table":"firewalld","name":"filter_INPUT","type":"filter","hook":"input"}},
{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input"}},
{"chain":{"family":"inet","table":"a b; flush","name":"x","type":"filter","hook":"input"}},
{"chain":{"family":"inet","table":"nat","name":"pre","type":"nat","hook":"input"}},
{"chain":{"family":"bridge","table":"b","name":"x","type":"filter","hook":"input"}},
{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}}]}`)
	if err != nil || len(cs) != 1 || cs[0].ref() != "inet filter input" {
		t.Fatalf("%v %v", cs, err)
	}
}

// TestZoneRules 確認內外網共用區域時，內部服務不會對外開放。
func TestZoneRules(t *testing.T) {
	dns := Port{Name: "DNS", Proto: "udp", Port: 53, Ifaces: []string{"lan0"}, Near: pfx("10.0.0.0/8")}
	open, limited := "rule "+fwdMark+` port port="53" protocol="udp" accept`, "rule "+fwdMark+` family="ipv4" source address="10.0.0.0/8" port port="53" protocol="udp" accept`
	sys := []string{"lan0", "wan0"}
	for name, c := range map[string]struct {
		zones map[string]zoneInfo
		want  map[string][]string
	}{
		"內外分開":  {map[string]zoneInfo{"in": {ifaces: []string{"lan0"}}, "out": {ifaces: []string{"wan0"}, fallback: true}}, map[string][]string{"in": {open}}},
		"同一區域":  {map[string]zoneInfo{"pub": {ifaces: sys, fallback: true}}, map[string][]string{"pub": {limited}}},
		"沒有指定":  {map[string]zoneInfo{"pub": {fallback: true}}, map[string][]string{"pub": {limited}}},
		"來源區域":  {map[string]zoneInfo{"in": {ifaces: []string{"lan0"}}, "src": {sources: []string{"10.1.0.0/16"}}}, map[string][]string{"in": {open}, "src": {limited}}},
		"外網為預設": {map[string]zoneInfo{"in": {ifaces: []string{"lan0"}}, "pub": {fallback: true}}, map[string][]string{"in": {open}}},
	} {
		got := zoneRules([]Port{dns}, c.zones, sys, nil, kept{})
		if len(got) != len(c.want) {
			t.Errorf("%s：%v", name, got)
		}
		for z, rs := range c.want {
			if !slices.Equal(got[z], rs) {
				t.Errorf("%s 的 %s：%v", name, z, got[z])
			}
		}
	}
	k := kept{}
	user := claimed([]string{`rule family="ipv4" source address="10.0.0.0/8" port port="2200-2300" protocol="tcp" accept`}, []string{"dns"}, [][]string{{"8080", "tcp"}})
	ports := []Port{dns, {Proto: "tcp", Port: 2222}, {Proto: "tcp", Port: 8080}, {Proto: "udp", Port: 8080}}
	if got := zoneRules(ports, map[string]zoneInfo{"pub": {fallback: true}}, sys, user, k); len(got["pub"]) != 1 || len(k) != 3 {
		t.Errorf("使用者已設定的連接埠不應更改：%v %v", got, k)
	}
}

// fakeFW 記錄收到的內容。
type fakeFW struct {
	got Want
	err error
}

func (*fakeFW) name() string { return "假防火牆" }
func (f *fakeFW) sync(_ context.Context, w Want) (kept, bool, error) {
	f.got = w
	return kept{"tcp/2222": true}, true, f.err
}

// TestManager 確認停用時只清除不放行、失敗會告警一次，結束時會收回。
func TestManager(t *testing.T) {
	ev, f := core.NewEvents(50), &fakeFW{err: errors.New("壞了")}
	w := Want{Ports: []Port{{Name: "堡壘機", Proto: "tcp", Port: 2222}}}
	m := New(true, func() Want { return w }, nil, ev)
	m.fws = []firewall{f}
	m.sync(t.Context(), w)
	m.sync(t.Context(), w)
	st := m.Status()
	if len(st.Errors) != 1 || !slices.Equal(st.Ports[0].Kept, []string{"假防火牆"}) {
		t.Fatalf("%+v", st)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.Run(ctx); err != nil || len(f.got.Ports) != 0 {
		t.Fatalf("結束時沒有收回：%v %v", err, f.got)
	}
	off := New(false, func() Want { t.Error("停用時不應讀取需求"); return w }, nil, ev)
	off.fws = []firewall{f}
	f.got = w
	if err := off.Run(ctx); err != nil || len(f.got.Ports) != 0 {
		t.Fatal("停用時應清除放行")
	}
}
