package platform

import (
	"fmt"
	"net/netip"
	"strings"

	"scrubd/internal/policy"
)

// 本檔產生「強制 DNS」的 nftables 規則。
//
// 一般 DNS（53 埠）在 nat_pre 導向本機，裝置不必更改設定，查詢外部伺服器也會由本機回答。
// 其餘改用外部 DNS 的方式在 dns_fwd 拒絕。該處檢查每個轉送封包、不看連線是否已建立，
// 因此啟用之前就存在的連線也無法繼續使用。

// counterRedirect 計算導向本機的查詢連線；它不是丟棄量。
const counterRedirect = "n_dns"

// dnsEvade 是加密 DNS 專用的連接埠：DoT 與 DoQ 使用 853，784 與 8853 是 DoQ 草案時期的連接埠。
const dnsEvade = "th dport 853"
const dnsEvadeUDP = "udp dport { 784, 8853 }"

// l4 限定有連接埠的協定；resolver4、resolver6 名單只擋這兩種，不影響 ping 等連線測試。
const l4 = "meta l4proto { tcp, udp } "

// nftDNSSetup 建立強制 DNS 使用的集合與鏈，內容由 nftDNS 填入。
func nftDNSSetup(w func(string, ...any)) {
	for _, f := range families {
		w(" set resolver%s { type %s; flags interval; auto-merge; }", f.n, f.typ)
		w(" set dnsby%s { type %s; size 4096; flags dynamic, timeout; timeout 1h; counter; }", f.n, f.typ)
	}
	w(" chain dns_deny {")
	// 記錄與拒絕必須分成不同規則：集合滿了只會少記錄，不會放行。
	for _, f := range families {
		w("  update @dnsby%s { %s saddr }", f.n, f.proto)
	}
	// 明確拒絕，裝置才會立刻改用一般 DNS，而不是等到逾時。限速後的多餘封包直接丟棄。
	w("  counter name c_dns\n  limit rate over 1000/second burst 1000 packets drop")
	w("  meta l4proto tcp reject with tcp reset\n  reject with icmpx type admin-prohibited\n }")
	w(" chain dns_check { }")
	w(" chain dns_nat { }")
	w(" chain dns_fwd { type filter hook forward priority filter - 5; policy accept; }")
}

// dnsScopes 產生「來自內部裝置」的條件；每一條都要各自成為一條規則。
func dnsScopes(d policy.DNSPolicy) []string {
	var out []string
	if len(d.IfIn) > 0 {
		out = append(out, ifaceMatch("iifname", d.IfIn))
	}
	for i, ps := range splitMerged(d.Src) {
		if len(ps) > 0 {
			out = append(out, fmt.Sprintf("%s saddr { %s } ", families[i].proto, joinPrefixes(ps)))
		}
	}
	return out
}

// splitMerged 合併重疊網段後，依 IPv4、IPv6 分開。
func splitMerged(ps []netip.Prefix) [2][]netip.Prefix {
	v4, v6 := policy.Split(policy.MergePrefixes(ps))
	return [2][]netip.Prefix{v4, v6}
}

// nftDNS 重建強制 DNS 的規則。必須在使用者的轉發規則之後、SSL 解密的導向之前呼叫。
func nftDNS(w func(string, ...any), t string, d policy.DNSPolicy, o Options) {
	for _, c := range []string{"dns_check", "dns_nat", "dns_fwd"} {
		w("flush chain %s %s", t, c)
	}
	if !d.Enabled {
		return
	}
	for _, chain := range []string{"dns_nat", "dns_check"} {
		add := func(s string) { w("add rule %s %s %s", t, chain, s) }
		for key, list := range map[string][]netip.Prefix{"saddr": d.ExemptSrc, "daddr": d.ExemptDst} {
			for i, ps := range splitMerged(list) {
				if len(ps) > 0 {
					add(fmt.Sprintf("%s %s { %s } return", families[i].proto, key, joinPrefixes(ps)))
				}
			}
		}
		act := "goto dns_deny"
		if chain == "dns_nat" {
			add(fmt.Sprintf("%sth dport 53 counter name %s redirect to :%d", l4, counterRedirect, o.DNSPort))
			act = "accept" // 不再往下比對，連線就不會交給解密代理，而是在轉送時被拒絕
		} else {
			// 外部連到內部伺服器的回應，以及管理者自行設定的轉發，都不是裝置在改用其他 DNS。
			add("ct direction reply return")
			add("ct status dnat return")
			add(l4 + "th dport 53 " + act)
		}
		add(l4 + dnsEvade + " " + act)
		add(dnsEvadeUDP + " " + act)
		for _, f := range families {
			add(fmt.Sprintf("%s%s daddr @resolver%s %s", l4, f.proto, f.n, act))
		}
	}
	for _, m := range dnsScopes(d) {
		w("add rule %s nat_pre %sjump dns_nat", t, m)
		w("add rule %s dns_fwd %sjump dns_check", t, m)
	}
}

// nftDNSInput 允許內部裝置查詢本機的 DNS，否則預設動作為封鎖時，強制 DNS 會讓所有人無法上網。
// 排在使用者的規則之後，仍可用規則封鎖特定裝置。
func nftDNSInput(add func(string), d policy.DNSPolicy, o Options) {
	if !d.Enabled {
		return
	}
	for _, m := range dnsScopes(d) {
		add(fmt.Sprintf("%s%sth dport %d accept", m, l4, o.DNSPort))
	}
}

// nftResolvers 產生取代外部加密 DNS 伺服器名單的交易內容。
func nftResolvers(ps []netip.Prefix) string {
	var b strings.Builder
	for i, list := range splitMerged(ps) {
		fmt.Fprintf(&b, "flush set inet %s resolver%s\n", nftTable, families[i].n)
		if len(list) > 0 {
			fmt.Fprintf(&b, "add element inet %s resolver%s { %s }\n", nftTable, families[i].n, joinPrefixes(list))
		}
	}
	return b.String()
}
