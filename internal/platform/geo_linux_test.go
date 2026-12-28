//go:build linux

package platform

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"scrubd/internal/geo"
	"scrubd/internal/policy"
)

// fakeGeo 是固定內容的對照資料；鍵為國家代碼。
type fakeGeo map[string][]policy.Range

// Ranges 回傳指定國家的範圍。
func (f fakeGeo) Ranges(g policy.Geo, v6 bool, extra []netip.Prefix) []policy.Range {
	var out []policy.Range
	for _, c := range g.Countries {
		for _, r := range f[c] {
			if r.From.Is6() == v6 {
				out = append(out, r)
			}
		}
	}
	for _, p := range extra {
		if p.Addr().Is6() == v6 {
			out = append(out, policy.Range{From: p.Addr(), To: p.Addr()})
		}
	}
	return out
}

// rng 解析「起-迄」。
func rng(s string) policy.Range {
	a, b, _ := strings.Cut(s, "-")
	return policy.Range{From: netip.MustParseAddr(a), To: netip.MustParseAddr(b)}
}

// TestGeoRuleNeverUnlimited 確認展開後沒有任何位址時，規則仍有位址條件，不會變成對所有人生效。
func TestGeoRuleNeverUnlimited(t *testing.T) {
	p := policy.Policy{Default: "accept", Rules: []policy.Rule{{Enabled: true, Action: "drop", Proto: "any", SrcGeo: policy.Geo{Countries: []string{"XK"}, ASNs: []uint32{64512}}}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, src := range []GeoSource{nil, fakeGeo{}} {
		s, _ := nftPolicy(p, Options{Gateway: true, Geo: src}, ruleObjs{})
		n := 0
		for line := range strings.Lines(s) {
			if strings.Contains(line, "add rule") && strings.Contains(line, "counter name r_0") {
				n++
				if !strings.Contains(line, "saddr @acl_") {
					t.Fatal(line)
				}
			}
		}
		if n != 4 || strings.Contains(s, "elements") {
			t.Fatal(n, s)
		}
	}
}

// TestKernelGeo 確認國家集合能建立、更新內容後不影響命中次數，且重新套用後不殘留。
func TestKernelGeo(t *testing.T) {
	b := needRoot(t)
	ctx := context.Background()
	defer b.Close()
	data := fakeGeo{"CN": {rng("1.0.1.0-1.0.3.255"), rng("2001:250::-2001:250:ffff:ffff:ffff:ffff:ffff:ffff")}}
	if err := b.Setup(ctx, Options{Scrub: true, Firewall: true, Gateway: true, InspectPort: 8445, Sampling: true, Geo: data}); err != nil {
		t.Fatal(err)
	}
	p := policy.Policy{Default: "accept", Addrs: []policy.AddrGroup{{Name: "g", Prefixes: []netip.Prefix{pfx("192.0.2.1/32")}, Geo: policy.Geo{Countries: []string{"CN", "RU"}}}},
		Rules: []policy.Rule{
			{Enabled: true, Action: "drop", Proto: "any", SrcGroups: []string{"g"}, Sample: true},
			{Enabled: true, Action: "reject", Direction: policy.DirOut, Proto: "tcp", Ports: "443", DstGeo: policy.Geo{Countries: []string{"RU"}}},
			{Enabled: true, Action: "drop", Direction: policy.DirForward, Proto: "tcp", Ports: "443", DstGroups: []string{"g"}, Src: []netip.Prefix{pfx("10.0.0.0/8")}},
		}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	list := func() string {
		out, err := b.run(ctx, "", "list", "table", "inet", nftTable)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for range 2 {
		if err := b.ApplyPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if s := list(); !strings.Contains(s, "1.0.1.0-1.0.3.255") || strings.Contains(s, "5.8.0.0") || !strings.Contains(s, "2001:250::") {
		t.Fatal(s)
	}
	handles := func() (n int) {
		out, _ := b.run(ctx, "", "-a", "list", "chain", "inet", nftTable, "fw_in")
		fmt.Sscanf(string(out[strings.LastIndex(string(out[:len(out)-3]), "# handle ")+9:]), "%d", &n)
		return n
	}
	before := handles()
	data["RU"], data["CN"] = []policy.Range{rng("5.8.0.0-5.8.0.255")}, nil
	for range 2 {
		if err := b.RefreshGeo(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if s := list(); strings.Contains(s, "1.0.1.0") || strings.Count(s, "5.8.0.0/24") != 2 || strings.Contains(s, "2001:250::") {
		t.Fatal(s)
	}
	if before == 0 || handles() != before {
		t.Fatal("更新資料不應重建規則")
	}
	if err := b.ApplyPolicy(ctx, policy.Policy{Default: "accept"}); err != nil || strings.Contains(list(), "acl_") {
		t.Fatal("不應殘留集合", err)
	}
	if err := b.RefreshGeo(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestKernelRealGeo 以實際資料量測套用時間；需要 SCRUBD_GEO_DATA。
func TestKernelRealGeo(t *testing.T) {
	dir := os.Getenv("SCRUBD_GEO_DATA")
	b := needRoot(t)
	if dir == "" {
		t.Skip("未設定 SCRUBD_GEO_DATA")
	}
	ctx := context.Background()
	defer b.Close()
	db := geo.New()
	for f, update := range map[string]func([]byte) (int, error){"user-country.csv": db.UpdateCountry, "origin-asn.csv": db.UpdateASN} {
		raw, err := os.ReadFile(dir + "/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := update(raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Setup(ctx, Options{Scrub: true, Firewall: true, Gateway: true, Geo: db}); err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, c := range db.Countries() {
		if c.Code != "TW" {
			all = append(all, c.Code)
		}
	}
	for name, g := range map[string]policy.Geo{"CN": {Countries: []string{"CN"}}, "US": {Countries: []string{"US"}}, "TW 以外": {Countries: all}, "AS16509": {ASNs: []uint32{16509}}} {
		p := policy.Policy{Default: "accept", Rules: []policy.Rule{{Enabled: true, Action: "drop", Proto: "any", SrcGeo: g}}}
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		if err := b.ApplyPolicy(ctx, p); err != nil {
			t.Fatal(name, err)
		}
		d1 := time.Since(at)
		at = time.Now()
		if err := b.RefreshGeo(ctx); err != nil {
			t.Fatal(name, err)
		}
		t.Logf("%s：%d 段，套用 %v，更新 %v", name, b.objs.ranges, d1, time.Since(at))
	}
	// 最差情況：每個國家各用一條規則，全部資料都進到核心。
	p := policy.Policy{Default: "accept"}
	for _, c := range all {
		p.Rules = append(p.Rules, policy.Rule{Enabled: true, Action: "drop", Proto: "any", SrcGeo: policy.Geo{Countries: []string{c}}})
	}
	at := time.Now()
	err := b.ApplyPolicy(ctx, p)
	t.Logf("逐國規則：%d 段，%v，%v", b.objs.ranges, time.Since(at), err)
	if err != nil {
		t.Fatal(err)
	}
}
