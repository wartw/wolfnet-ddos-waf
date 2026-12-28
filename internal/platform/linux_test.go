//go:build linux

package platform

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"scrubd/internal/policy"
)

// needRoot 略過沒有權限操作 nftables 的環境。請在隔離的網路命名空間執行。
func needRoot(t *testing.T) *nftBackend {
	t.Helper()
	if os.Getenv("SCRUBD_NFT_TEST") == "" {
		t.Skip("設定 SCRUBD_NFT_TEST=1 並在隔離的網路命名空間執行")
	}
	b, err := newNFT()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pfx 解析網段。
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// TestKernelAcceptsRules 確認所有會產生的規則組合，核心都能接受。
func TestKernelAcceptsRules(t *testing.T) {
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	limits := Limits{PPS: 1000, SYN: 100, Mbps: 100, Conns: 50}
	for _, o := range []Options{
		{Scrub: true},
		{Scrub: true, Firewall: true, DryRun: true, Limits: limits, Sampling: true},
		{Scrub: true, Firewall: true, Gateway: true, Limits: limits, Sampling: true,
			Allow: []netip.Prefix{pfx("192.0.2.0/24"), pfx("192.0.2.5/32"), pfx("2001:db8::/48")}},
	} {
		if err := b.Setup(ctx, o); err != nil {
			t.Fatalf("%+v: %v", o, err)
		}
		if _, err := b.Observe(ctx); err != nil {
			t.Fatal(err)
		}
	}
	p := policy.Policy{Default: "drop", Rules: []policy.Rule{
		{Enabled: true, Action: "drop", Proto: "any", Src: []netip.Prefix{pfx("203.0.113.0/24"), pfx("203.0.113.7/32"), pfx("2001:db8:5::/48")}, Sample: true},
		{Enabled: true, Action: "accept", Proto: "tcp+udp", Ports: "80,443,8000-8100", Dst: []netip.Prefix{pfx("10.0.0.0/8")}},
		{Enabled: true, Action: "accept", Proto: "icmp"},
		{Enabled: true, Action: "accept", Proto: "tcp", Ports: "22"},
	}, NAT: []policy.NAT{
		{Enabled: true, Mode: "dnat", Proto: "tcp", Ports: "8080", Target: netip.MustParseAddr("10.0.0.5"), TargetPort: 80, Src: []netip.Prefix{pfx("198.51.100.0/24")}},
		{Enabled: true, Mode: "full", Proto: "tcp+udp", Ports: "9000-9010", Target: netip.MustParseAddr("10.0.0.5"), SNAT: netip.MustParseAddr("10.0.0.1"), Listen: netip.MustParseAddr("198.51.100.1")},
		{Enabled: true, Mode: "full", Proto: "udp", Ports: "53", Target: netip.MustParseAddr("10.0.0.5")},
		{Enabled: true, Mode: "fullcone", Proto: "udp", Ports: "3000-3100", Target: netip.MustParseAddr("10.0.0.5")},
		{Enabled: true, Mode: "fullcone", Proto: "udp", Ports: "4000", Target: netip.MustParseAddr("10.0.0.6"), SNAT: netip.MustParseAddr("198.51.100.1")},
		{Enabled: true, Mode: "full", Proto: "tcp", Ports: "8080", Target: netip.MustParseAddr("fd00::5"), TargetPort: 80, SNAT: netip.MustParseAddr("fd00::1")},
		{Enabled: true, Mode: "fullcone", Proto: "udp", Ports: "5000-5001", Target: netip.MustParseAddr("fd00::5"), SNAT: netip.MustParseAddr("fd00::1")},
	}}
	p.DNS = policy.DNSPolicy{Enabled: true, IfIn: []string{"lan0"}, Src: []netip.Prefix{pfx("10.0.0.0/8"), pfx("fd00::/8")},
		ExemptSrc: []netip.Prefix{pfx("10.0.0.53/32"), pfx("fd00::53/128")}, ExemptDst: []netip.Prefix{pfx("192.0.2.53/32")}}
	p.Inspect = policy.InspectPolicy{Enabled: true, Src: []netip.Prefix{pfx("10.0.0.0/8"), pfx("fd00::/8")}, ExemptDst: []netip.Prefix{pfx("192.0.2.0/24")}, Ports: "443,8443"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	b.opts.InspectPort, b.opts.DNSPort = 8445, 53
	if err := b.Setup(ctx, b.opts); err != nil {
		t.Fatal(err)
	}
	for range 2 { // 重複套用必須得到相同結果
		script, objs := nftPolicy(p, b.opts, b.objs)
		if err := b.load(ctx, script); err != nil {
			t.Fatal(err)
		}
		b.objs = objs
	}
	for _, ps := range [][]netip.Prefix{{pfx("8.8.8.8/32"), pfx("2001:4860:4860::8888/128")}, {pfx("9.9.9.9/32")}, nil} {
		if err := b.SetResolvers(ctx, ps); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []Edge{
		{WANs: []string{"eth0", "ppp0"}, Drop: true, Share: []string{"eth0"}},
		{WANs: []string{"eth0"}, Drop: true, Near: []netip.Prefix{pfx("192.168.1.0/24"), pfx("fd00::/64")}},
		{WANs: []string{"eth0"}}, {},
	} {
		if err := b.SetEdge(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if a, err := b.DNSAttempts(ctx); err != nil || len(a) != 0 {
		t.Fatal(a, err)
	}
	if err := b.ApplyPolicy(ctx, policy.Policy{Default: "accept"}); err != nil {
		t.Fatal(err)
	}
}

// TestKernelACL 確認每一種 ACL 條件組合核心都能接受，且重複套用與縮減規則後計數器正確重建。
func TestKernelACL(t *testing.T) {
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	base := policy.Policy{Default: "drop",
		Addrs:    []policy.AddrGroup{{Name: "辦公室", Prefixes: []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.1.2.0/24"), pfx("fd00:1::/48")}}, {Name: "伺服器", Prefixes: []netip.Prefix{pfx("10.2.0.0/16")}}},
		Services: []policy.Service{{Name: "網頁", Proto: "tcp", Ports: "80,443"}, {Name: "DNS", Proto: "tcp+udp", Ports: "53"}, {Name: "ping", Proto: "icmp"}}}
	for _, o := range []Options{
		{Scrub: true, Firewall: true, Sampling: true},
		{Scrub: true, Firewall: true, Sampling: true, Gateway: true},
		{Scrub: true, Firewall: true, Sampling: true, Gateway: true, InspectPort: 8445},
	} {
		if err := b.Setup(ctx, o); err != nil {
			t.Fatal(err)
		}
		p := base
		for _, dir := range []string{policy.DirAny, policy.DirIn, policy.DirForward, policy.DirOut} {
			if dir == policy.DirForward && !o.Gateway {
				continue
			}
			for _, action := range []string{"accept", "drop", "reject"} {
				r := policy.Rule{Enabled: true, Action: action, Direction: dir, Proto: "any", SrcGroups: []string{"辦公室"}, DstGroups: []string{"伺服器"}, Services: []string{"網頁", "DNS", "ping"}, Sample: true}
				q := policy.Rule{Enabled: true, Action: action, Direction: dir, Proto: "tcp+udp", SrcPorts: "1024-65535", Ports: "22"}
				if dir != policy.DirOut {
					q.IfIn = []string{"eth0", "br-lan.10"}
				}
				if dir == policy.DirForward || dir == policy.DirOut {
					q.IfOut = []string{"wan@2"}
				}
				p.Rules = append(p.Rules, r, q)
			}
		}
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{len(p.Rules), len(p.Rules), 2, 0} {
			q := p
			q.Rules = p.Rules[:n]
			if err := b.ApplyPolicy(ctx, q); err != nil {
				t.Fatal(err)
			}
			if snap, err := b.Observe(ctx); err != nil || len(snap.RuleHits) != n {
				t.Fatal(len(snap.RuleHits), err)
			}
		}
		// 核心拒絕時必須維持原規則，且之後仍能正常套用。
		bad := p
		bad.Rules = []policy.Rule{{Enabled: true, Action: "drop", Proto: "any", IfIn: []string{"x\""}}}
		if b.ApplyPolicy(ctx, bad) == nil {
			t.Fatal("核心應拒絕不合法的規則")
		}
		if err := b.ApplyPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
}

// TestKernelManyRules 確認規則數量達到上限時仍可在合理時間內套用。
func TestKernelManyRules(t *testing.T) {
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	if err := b.Setup(ctx, Options{Scrub: true, Firewall: true, Gateway: true}); err != nil {
		t.Fatal(err)
	}
	g := policy.AddrGroup{Name: "g"}
	for i := range 40 {
		g.Prefixes = append(g.Prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 24))
	}
	p := policy.Policy{Default: "accept", Addrs: []policy.AddrGroup{g}}
	for range 1000 {
		p.Rules = append(p.Rules, policy.Rule{Enabled: true, Action: "drop", Proto: "tcp", Ports: "22", SrcGroups: []string{"g"}})
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		start := time.Now()
		if err := b.ApplyPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
		t.Logf("套用 1000 條規則耗時 %v", time.Since(start))
	}
	start := time.Now()
	if snap, err := b.Observe(ctx); err != nil || len(snap.RuleHits) != 1000 {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("單次觀測耗時 %v", d)
	}
}

// TestKernelAcceptsAppRules 確認應用程式控制的規則能被核心接受；需要 nft_queue 功能。
func TestKernelAcceptsAppRules(t *testing.T) {
	if os.Getenv("SCRUBD_QUEUE_TEST") == "" {
		t.Skip("設定 SCRUBD_QUEUE_TEST=1 並在有 nft_queue 的核心執行")
	}
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	for _, open := range []bool{false, true} {
		if err := b.Setup(ctx, Options{Scrub: true, Firewall: true, Gateway: true, AppControl: true, AppFailOpen: open, InspectPort: 8445}); err != nil {
			t.Fatal(err)
		}
		src := []netip.Prefix{pfx("10.0.0.0/8"), pfx("fd00::/8")}
		for _, p := range []policy.Policy{
			{Default: "accept", Apps: policy.AppPolicy{Enabled: true}},
			{Default: "drop", Apps: policy.AppPolicy{Enabled: true, Src: src, AllowQUIC: true}, Inspect: policy.InspectPolicy{Enabled: true, Src: src}},
			{Default: "accept"},
		} {
			if err := b.ApplyPolicy(ctx, p); err != nil {
				t.Fatalf("%+v: %v", p, err)
			}
		}
	}
}

// TestBlockLifecycle 確認封鎖、延長、合併、重建與名單替換都能在核心正確執行。
func TestBlockLifecycle(t *testing.T) {
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	if err := b.Setup(ctx, Options{Scrub: true}); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, v6 := pfx("203.0.113.9/32"), pfx("2001:db8:1:2::/64")
	must(b.UpdateBlocks(ctx, []Block{{a, time.Hour}, {v6, time.Hour}}, nil))
	must(b.UpdateBlocks(ctx, []Block{{a, 2 * time.Hour}}, []netip.Prefix{a})) // 延長：同一筆交易刪除再加入
	must(b.UpdateBlocks(ctx, []Block{{pfx("203.0.113.0/24"), time.Hour}}, []netip.Prefix{a}))
	if err := b.UpdateBlocks(ctx, nil, []netip.Prefix{a}); err == nil {
		t.Fatal("刪除不存在的項目應回報錯誤，由上層重建")
	}
	must(b.ResetBlocks(ctx, []Block{{a, time.Hour}}))
	must(b.ResetBlocks(ctx, nil))
	must(b.SetFeed(ctx, []netip.Prefix{pfx("192.0.2.0/24"), pfx("2001:db8:9::/48")}))
	must(b.SetFeed(ctx, nil))
	must(b.Close())
	if out, err := b.run(ctx, "", "list", "tables"); err != nil || strings.Contains(string(out), nftTable) {
		t.Fatalf("結束後不應留下規則：%s %v", out, err)
	}
}

// TestLargeFeed 確認十萬筆名單可以在合理時間內套用。
func TestLargeFeed(t *testing.T) {
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	if err := b.Setup(ctx, Options{Scrub: true}); err != nil {
		t.Fatal(err)
	}
	ps := make([]netip.Prefix, 100000)
	for i := range ps {
		ps[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(20 + i>>16), byte(i >> 8), byte(i), 1}), 32)
	}
	start := time.Now()
	if err := b.SetFeed(ctx, ps); err != nil {
		t.Fatal(err)
	}
	t.Logf("套用 %d 筆耗時 %v", len(ps), time.Since(start))
	start = time.Now()
	if _, err := b.Observe(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond { // 每個週期都會執行，不能隨名單變大而變慢
		t.Fatalf("單次觀測耗時 %v", d)
	}
}

// TestParseProcTCP 確認 /proc/net/tcp 的位元組順序解析正確。
func TestParseProcTCP(t *testing.T) {
	in := "  sl  local_address rem_address   st\n" +
		"   0: 0100007F:1F90 00000000:0000 0A 0\n" +
		"   1: 0100007F:1F90 0A0200C0:C350 01 0\n" +
		"   2: 0000000000000000FFFF00000100007F:0050 B80D0120000000000000000001000000:0001 01 0\n" +
		"   3: xx yy 01\n"
	rows := parseProcTCP([]byte(in))
	if len(rows) != 3 || !rows[0].listening || rows[1].remote.String() != "192.0.2.10:50000" || rows[2].remote.String() != "[2001:db8::1]:1" {
		t.Fatalf("%+v", rows)
	}
}

// FuzzParseNflog 確認畸形的 netlink 資料不會造成當機。
func FuzzParseNflog(f *testing.F) {
	f.Add(nflogConfig())
	msg := append([]byte{40, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0}, nlAttr(nfulaPayload, []byte{0x45, 0, 0, 40})...)
	f.Add(msg)
	f.Fuzz(func(t *testing.T, b []byte) {
		parseNflog(b, time.Now(), func(p Packet) {
			if p.OrigLen < len(p.Data) {
				t.Fatal("原始長度不應小於擷取長度")
			}
		})
	})
}

// FuzzParseCounters 確認異常的 netlink 內容不會造成當機。
func FuzzParseCounters(f *testing.F) {
	data := nlAttr(4, append(nlAttr(1, []byte{0, 0, 0, 0, 0, 0, 0, 9}), nlAttr(2, []byte{0, 0, 0, 0, 0, 0, 0, 3})...))
	body := append([]byte{1, 0, 0, 0}, nlAttr(1, []byte("t\x00"))...)
	body = append(append(body, nlAttr(2, []byte("c\x00"))...), data...)
	msg := append([]byte{byte(16 + len(body)), 0, 0, 0, 18, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, body...)
	out := map[string]counter{}
	if _, err := parseCounters(msg, "t", out); err != nil || out["c"] != (counter{packets: 3, bytes: 9}) {
		f.Fatal(err, out)
	}
	f.Add(msg)
	f.Fuzz(func(_ *testing.T, b []byte) { parseCounters(b, "t", map[string]counter{}) })
}

// FuzzParseQueue 確認異常的佇列訊息不會造成當機。
func FuzzParseQueue(f *testing.F) {
	f.Add(verdictMsg(4200, queued{id: 7}, VerdictBlock))
	msg := nfqMsg(nfqnlMsgPacket, 0, 4200, nlAttr(nfqaPacketHdr, []byte{0, 0, 0, 9, 8, 0, 2}), nlAttr(nfqaMark, be32(0x10)), nlAttr(nfqaPayload, []byte("data!")))
	var got queued
	if err := parseQueue(msg, func(q queued) error { got = q; return nil }); err != nil || got.id != 9 || got.mark != 0x10 || string(got.data) != "data!" {
		f.Fatal(err, got)
	}
	f.Add(msg)
	f.Fuzz(func(_ *testing.T, b []byte) { parseQueue(b, func(queued) error { return nil }) })
}

// TestKernelOpenings 確認自動放行的規則核心能接受，且重新套用防火牆規則後仍然保留。
func TestKernelOpenings(t *testing.T) {
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	if err := b.Setup(ctx, Options{Firewall: true}); err != nil {
		t.Fatal(err)
	}
	os := []Opening{{Proto: "tcp", Port: 443}, {Proto: "udp", Port: 53, Ifaces: []string{"lan0"}}, {Proto: "udp", Port: 514, Src: []netip.Prefix{pfx("10.0.0.9/32"), pfx("fd00::/8")}},
		{Proto: "tcp", Port: 22, Dst: netip.MustParseAddr("192.0.2.1"), Src: []netip.Prefix{pfx("fd00::/8")}}} // 位址版本不同，不可能符合
	if err := b.SetOpenings(ctx, os); err != nil {
		t.Fatal(err)
	}
	if err := b.ApplyPolicy(ctx, policy.Policy{Default: "drop"}); err != nil {
		t.Fatal(err)
	}
	out, err := b.run(ctx, "", "list", "chain", "inet", nftTable, "auto_in")
	if err != nil || strings.Count(string(out), " accept") != 4 || strings.Contains(string(out), "dport 22 ") {
		t.Fatalf("%s %v", out, err)
	}
	if err := b.SetOpenings(ctx, nil); err != nil {
		t.Fatal(err)
	}
}
