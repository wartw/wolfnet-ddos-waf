package feed

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"scrubd/internal/config"
	"scrubd/internal/policy"
)

// isReserved 判斷網段是否與保留位址重疊。
func isReserved(p netip.Prefix) bool {
	for _, r := range policy.Reserved {
		if r.Overlaps(p) {
			return true
		}
	}
	return false
}

// ParseIPList 解析常見的免費名單格式：每行一個 IP 或網段（可帶 # 或 ; 註解），
// 或每行一個含有 cidr 欄位的 JSON（Spamhaus DROP 的格式）。
//
// 名單來自外部，因此不信任其內容：過大的網段、保留位址會剔除；
// 多數行無法解析時（例如抓到錯誤頁面）整份拒絕。
func ParseIPList(b []byte, limit int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	bad, total := 0, 0
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		var text string
		if line[0] == '{' {
			var rec struct{ CIDR, Type string }
			if json.Unmarshal([]byte(line), &rec) == nil && rec.CIDR == "" && rec.Type == "metadata" {
				continue
			}
			text = rec.CIDR
		} else {
			text = line
			if i := strings.IndexAny(line, " \t;#,"); i >= 0 {
				text = line[:i]
			}
		}
		total++
		p, err := netip.ParsePrefix(text)
		if err != nil {
			a, aerr := netip.ParseAddr(text)
			if aerr != nil || a.Zone() != "" {
				bad++
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = policy.NormalizePrefix(p)
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 19) || isReserved(p) {
			continue
		}
		if len(out) >= limit {
			return nil, fmt.Errorf("名單超過 %d 筆上限", limit)
		}
		out = append(out, p)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if bad*10 > total {
		return nil, fmt.Errorf("%d 行中有 %d 行無法解析，疑似不是 IP 名單", total, bad)
	}
	if len(out) == 0 {
		return nil, errors.New("名單沒有任何有效項目")
	}
	return out, nil
}

// Vuln 是一筆已遭利用的漏洞。
type Vuln struct {
	CVE        string `json:"cveID"`
	Vendor     string `json:"vendorProject"`
	Product    string `json:"product"`
	Name       string `json:"vulnerabilityName"`
	Added      string `json:"dateAdded"`
	Action     string `json:"requiredAction"`
	Due        string `json:"dueDate"`
	Ransomware string `json:"knownRansomwareCampaignUse"`
}

// ParseKEV 解析 CISA KEV 清單。
func ParseKEV(b []byte) ([]Vuln, error) {
	var doc struct {
		Vulnerabilities []Vuln `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("KEV 清單格式錯誤：%w", err)
	}
	out := doc.Vulnerabilities[:0]
	for _, v := range doc.Vulnerabilities {
		if cveRE.MatchString(v.CVE) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("KEV 清單沒有任何有效項目")
	}
	return out, nil
}

// MatchInventory 找出與自家產品有關的漏洞。比對不分大小寫，採部分符合，寧可多提醒。
func MatchInventory(vs []Vuln, inv []config.Asset) []Vuln {
	var out []Vuln
	for _, v := range vs {
		vendor, product := strings.ToLower(v.Vendor), strings.ToLower(v.Product)
		for _, a := range inv {
			if strings.Contains(vendor, strings.ToLower(strings.TrimSpace(a.Vendor))) &&
				strings.Contains(product, strings.ToLower(strings.TrimSpace(a.Product))) {
				out = append(out, v)
				break
			}
		}
	}
	return out
}
