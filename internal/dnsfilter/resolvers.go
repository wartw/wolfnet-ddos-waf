package dnsfilter

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"scrubd/internal/appctl"
	"scrubd/internal/feed"
)

// 本檔處理「外部加密 DNS 伺服器」的名單。名單來自外部，內容一律檢查後才採用。

// maxResolvers 是單一名單的筆數上限；目前公開名單約 1,500 筆。
const maxResolvers = 20000

// prefixes 解析程式內建的網段。
func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// builtinResolvers 是最常見的公共 DNS。名單尚未下載或下載失敗時仍然有效，也不受 shared 排除。
var builtinResolvers = prefixes(
	// Google
	"8.8.8.8/32", "8.8.4.4/32", "2001:4860:4860::8888/128", "2001:4860:4860::8844/128", "2001:4860:4860::64/128", "2001:4860:4860::6464/128",
	// Cloudflare，包含瀏覽器內建的專用位址
	"1.1.1.1/32", "1.1.1.2/32", "1.1.1.3/32", "1.0.0.1/32", "1.0.0.2/32", "1.0.0.3/32", "104.16.248.249/32", "104.16.249.249/32",
	"162.159.61.3/32", "162.159.61.4/32", "172.64.41.3/32", "172.64.41.4/32",
	"2606:4700:4700::/48", "2606:4700::6810:f8f9/128", "2606:4700::6810:f9f9/128", "2803:f800:53::/48", "2a06:98c1:52::/48",
	// Quad9、OpenDNS、AdGuard、Control D、CleanBrowsing
	"9.9.9.9/32", "9.9.9.10/32", "9.9.9.11/32", "9.9.9.12/32", "149.112.112.0/24", "2620:fe::/48",
	"208.67.222.222/32", "208.67.220.220/32", "208.67.222.123/32", "208.67.220.123/32", "146.112.41.0/24", "2620:119:35::35/128", "2620:119:53::53/128",
	"94.140.14.0/24", "94.140.15.0/24", "2a10:50c0::/48", "76.76.2.0/24", "76.76.10.0/24", "2606:1a40::/48", "2606:1a40:1::/48",
	"185.228.168.0/24", "185.228.169.0/24",
)

// shared 是許多網站共用位址的網路。有人在上面架設 DoH，名單就會列出該位址，
// 但封鎖它會連帶擋掉大量無關網站，因此不依位址封鎖，改由網域與連線辨識處理。
var shared = prefixes(
	// Cloudflare：https://www.cloudflare.com/ips/
	"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
	"162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	// Amazon CloudFront、Fastly、GitHub Pages、Vercel、BunnyCDN
	"13.32.0.0/15", "13.224.0.0/14", "13.249.0.0/16", "18.64.0.0/14", "52.84.0.0/15", "54.192.0.0/16", "54.230.0.0/16", "99.84.0.0/16", "143.204.0.0/16", "2600:9000::/28",
	"151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/16", "2a04:4e40::/32", "185.199.108.0/22", "2606:50c0::/32", "76.76.21.0/24", "2400:52e0::/32",
	// Apple：同一批位址也提供系統更新與 App 下載
	"17.0.0.0/8", "2403:300::/32", "2620:149::/32", "2a01:b740::/32",
)

// Resolvers 保存目前的名單。只由動態名單的單一執行緒更新，不需要上鎖。
type Resolvers struct{ v4, v6 []netip.Prefix }

// Update 換上一份 IPv4 或 IPv6 名單，回傳採用的筆數。內容與 IP 版本不符時拒絕，沿用現有名單。
func (r *Resolvers) Update(b []byte, v6 bool) (int, error) {
	all, err := feed.ParseIPList(b, maxResolvers)
	if err != nil {
		return 0, err
	}
	out := slices.DeleteFunc(all, func(p netip.Prefix) bool {
		return p.Addr().Is6() != v6 || slices.ContainsFunc(shared, func(s netip.Prefix) bool { return s.Overlaps(p) })
	})
	if len(out) == 0 {
		return 0, errors.New("名單沒有任何可用的伺服器")
	}
	if v6 {
		r.v6 = out
	} else {
		r.v4 = out
	}
	return len(out), nil
}

// All 回傳內建與下載名單的合集。
func (r *Resolvers) All() []netip.Prefix { return slices.Concat(builtinResolvers, r.v4, r.v6) }

// ParseHosts 解析每行一個網域的名單。多數行無法解析時（例如抓到錯誤頁面）整份拒絕。
func ParseHosts(b []byte) ([]string, error) {
	seen, bad, total := map[string]bool{}, 0, 0
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		total++
		_, notIP := netip.ParseAddr(line)
		if h, err := NormalizeDomain(line); err == nil && notIP != nil { // IP 名單不是網域名單
			seen[h] = true
		} else {
			bad++
		}
	}
	switch {
	case sc.Err() != nil:
		return nil, sc.Err()
	case bad*10 > total:
		return nil, fmt.Errorf("%d 行中有 %d 行無法解析，疑似不是網域名單", total, bad)
	case len(seen) == 0:
		return nil, errors.New("名單沒有任何有效項目")
	case len(seen) > maxResolvers:
		return nil, fmt.Errorf("名單超過 %d 筆上限", maxResolvers)
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	slices.Sort(out)
	return out, nil
}

// forcedRules 產生要寫入 AdGuard Home 的規則。
func forcedRules(hosts []string) ([]string, error) {
	builtin, err := appctl.ResolverHosts()
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for h, exact := range builtin {
		if exact {
			set["|"+h+"^"] = true
		} else {
			set["||"+h+"^"] = true
		}
	}
	// 外部名單只比對完整名稱，名單有誤時不會連帶封鎖整個網域底下的網站。
	for _, h := range hosts {
		set["|"+h+"^"] = true
	}
	out := make([]string, 0, len(set)+len(canaries))
	for r := range set {
		out = append(out, r)
	}
	slices.Sort(out)
	for _, h := range canaries {
		out = append(out, "||"+h+"^$dnsrewrite=NXDOMAIN;;")
	}
	return out, nil
}

// canaries 是瀏覽器與系統用來詢問「這個網路是否允許加密 DNS」的網域，必須回答不存在才會停用：
// Firefox 的自動 DoH，以及 Apple 的 iCloud 私密轉送。
var canaries = []string{"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}
