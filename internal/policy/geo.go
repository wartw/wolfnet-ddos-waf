package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Geo 以國家與 ASN 指定位址；兩者任一符合即可。實際網段由每天更新的資料庫展開，
// 因此規則裡只保存代碼，資料更新後不必修改規則。
type Geo struct {
	Countries []string `json:"countries,omitempty"` // ISO 3166-1 兩碼大寫，例如 TW
	ASNs      []uint32 `json:"asns,omitempty"`
}

// Range 是一段連續位址，頭尾都包含，兩端必定是相同的 IP 版本。
type Range struct{ From, To netip.Addr }

const maxGeoRefs = 500 // 單一規則或群組的國家與 ASN 數量上限

// Reserved 是不會出現在公網的位址。外部名單常誤含這些範圍，套用後會擋掉內部網路。
var Reserved = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::/8", "fc00::/7", "fe80::/10", "ff00::/8")

// mustPrefixes 解析程式內建的網段。
func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Empty 回報是否沒有任何條件。
func (g Geo) Empty() bool { return len(g.Countries) == 0 && len(g.ASNs) == 0 }

// Key 是內容的固定寫法；內容相同的條件可以共用同一個核心集合。
func (g Geo) Key() string {
	var b strings.Builder
	b.WriteString(strings.Join(g.Countries, ","))
	for _, a := range g.ASNs {
		b.WriteString(",AS" + strconv.FormatUint(uint64(a), 10))
	}
	return b.String()
}

// merge 合併兩份條件，排序並移除重複，不會改動原本的內容。
func (g Geo) merge(o Geo) Geo {
	out := Geo{slices.Concat(g.Countries, o.Countries), slices.Concat(g.ASNs, o.ASNs)}
	slices.Sort(out.Countries)
	slices.Sort(out.ASNs)
	out.Countries, out.ASNs = slices.Compact(out.Countries), slices.Compact(out.ASNs)
	return out
}

// ValidCountry 檢查是否為兩碼大寫的國家代碼。
func ValidCountry(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// validate 檢查國家代碼與 ASN，並整理成排序後的內容。
func (g *Geo) validate() error {
	if len(g.Countries)+len(g.ASNs) > maxGeoRefs {
		return fmt.Errorf("國家與 ASN 合計最多 %d 項", maxGeoRefs)
	}
	for _, c := range g.Countries {
		if !ValidCountry(c) {
			return fmt.Errorf("國家代碼 %q 不合法，請使用兩碼大寫，例如 TW", c)
		}
	}
	if slices.Contains(g.ASNs, 0) {
		return errors.New("ASN 必須大於 0")
	}
	*g = g.merge(Geo{})
	return nil
}

// GeoUse 回報啟用中的規則是否用到國家與 ASN。
func (p *Policy) GeoUse() (country, asn bool) {
	for _, r := range p.Rules {
		if !r.Enabled {
			continue
		}
		if x, err := p.Resolve(r); err == nil {
			country = country || len(x.SrcGeo.Countries)+len(x.DstGeo.Countries) > 0
			asn = asn || len(x.SrcGeo.ASNs)+len(x.DstGeo.ASNs) > 0
		}
	}
	return country, asn
}
