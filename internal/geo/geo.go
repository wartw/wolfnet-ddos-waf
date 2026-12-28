// Package geo 保存 IP 對應的國家與 ASN，供防火牆規則展開網段，以及在畫面上標示來源。
//
// 資料一律來自外部下載，內容不可信任：格式不對、筆數過少或含有保留位址都會被剔除或拒絕。
package geo

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"scrubd/internal/policy"
)

// key 是位址的比較用格式。IPv4 只用 lo；兩種版本分開存放，不會互相比較。
type key struct{ hi, lo uint64 }

// less 比較大小。
func (k key) less(o key) bool { return k.hi < o.hi || (k.hi == o.hi && k.lo < o.lo) }

// next 回傳下一個位址；k 為最大值時會繞回零。
func (k key) next() key {
	k.lo++
	if k.lo == 0 {
		k.hi++
	}
	return k
}

// toKey 轉換位址。
func toKey(a netip.Addr) key {
	if a.Is4() {
		b := a.As4()
		return key{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return key{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// addr 還原位址。
func (k key) addr(v6 bool) netip.Addr {
	if !v6 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(k.lo))
		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], k.hi)
	binary.BigEndian.PutUint64(b[8:], k.lo)
	return netip.AddrFrom16(b)
}

// row4、row6 是一段範圍與它的值：國家為兩個字母合成的數字，ASN 為編號。
// 分成兩種型別，讓占多數的 IPv4 只用 12 個位元組。
type row4 struct{ from, to, val uint32 }
type row6 struct {
	from, to key
	val      uint32
}

// table 是一份不可變的對照表；更新時整份替換，因此讀取不需要鎖。
type table struct {
	v4 []row4
	v6 []row6
}

// lookup 以二分搜尋找出位址的值；找不到時回傳 0。
func (t *table) lookup(a netip.Addr) uint32 {
	if t == nil {
		return 0
	}
	a = a.Unmap()
	k := toKey(a)
	if a.Is4() {
		x := uint32(k.lo)
		i, ok := slices.BinarySearchFunc(t.v4, x, func(r row4, x uint32) int { return cmp.Compare(r.from, x) })
		if !ok {
			i--
		}
		if i >= 0 && x <= t.v4[i].to {
			return t.v4[i].val
		}
		return 0
	}
	i, ok := slices.BinarySearchFunc(t.v6, k, func(r row6, x key) int { return compare(r.from, x) })
	if !ok {
		i--
	}
	if i >= 0 && !t.v6[i].to.less(k) {
		return t.v6[i].val
	}
	return 0
}

// compare 是 key 的三向比較。
func compare(a, b key) int {
	switch {
	case a.less(b):
		return -1
	case b.less(a):
		return 1
	}
	return 0
}

// span 是展開過程中的一段範圍。
type span struct{ from, to key }

// collect 找出值符合 want 的所有範圍。
func (t *table) collect(out []span, want map[uint32]bool, v6 bool) []span {
	if t == nil || len(want) == 0 {
		return out
	}
	if v6 {
		for _, r := range t.v6 {
			if want[r.val] {
				out = append(out, span{r.from, r.to})
			}
		}
		return out
	}
	for _, r := range t.v4 {
		if want[r.val] {
			out = append(out, span{key{0, uint64(r.from)}, key{0, uint64(r.to)}})
		}
	}
	return out
}

// counts 是一個國家或 ASN 擁有的段數。
type counts struct {
	V4 int `json:"v4"`
	V6 int `json:"v6"`
}

// ASN 是一個自治系統。
type ASN struct {
	Number uint32 `json:"asn"`
	Name   string `json:"name"`
	counts
}

// Country 是一個國家或地區。
type Country struct {
	Code string `json:"code"`
	counts
}

// Info 是一個位址的歸屬；查不到的欄位為空。
type Info struct {
	Country string `json:"country"`
	ASN     uint32 `json:"asn"`
	Name    string `json:"name"`
}

type countryData struct {
	table
	list []Country // 依代碼排序
}
type asnData struct {
	table
	names map[uint32]*ASN
}

// DB 是目前生效的國家與 ASN 資料，可同時讀取與更新。
type DB struct {
	country atomic.Pointer[countryData]
	asn     atomic.Pointer[asnData]
}

// New 建立空的資料庫。
func New() *DB { return &DB{} }

// Ready 回報國家與 ASN 資料是否已經載入。
func (d *DB) Ready() (country, asn bool) { return d.country.Load() != nil, d.asn.Load() != nil }

// Ranges 展開國家與 ASN，並併入 extra；結果排序且互不重疊，相鄰的範圍會合併。
func (d *DB) Ranges(g policy.Geo, v6 bool, extra []netip.Prefix) []policy.Range {
	var out []span
	if c := d.country.Load(); c != nil {
		want := map[uint32]bool{}
		for _, s := range g.Countries {
			want[pack(s)] = true
		}
		out = c.collect(out, want, v6)
	}
	if a := d.asn.Load(); a != nil {
		want := map[uint32]bool{}
		for _, n := range g.ASNs {
			want[n] = true
		}
		out = a.collect(out, want, v6)
	}
	for _, p := range extra {
		if p.Addr().Is6() == v6 {
			out = append(out, prefixSpan(p))
		}
	}
	slices.SortFunc(out, func(a, b span) int { return compare(a.from, b.from) })
	merged := out[:0]
	for _, s := range out {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			if !last.to.less(s.from) || last.to.next() == s.from {
				if last.to.less(s.to) {
					last.to = s.to
				}
				continue
			}
		}
		merged = append(merged, s)
	}
	rs := make([]policy.Range, len(merged))
	for i, s := range merged {
		rs[i] = policy.Range{From: s.from.addr(v6), To: s.to.addr(v6)}
	}
	return rs
}

// prefixSpan 把網段換成頭尾位址。
func prefixSpan(p netip.Prefix) span {
	from := toKey(p.Masked().Addr())
	host, to := p.Addr().BitLen()-p.Bits(), from
	if host >= 64 {
		to.lo = ^uint64(0)
		to.hi |= 1<<(host-64) - 1
	} else {
		to.lo |= 1<<host - 1
	}
	return span{from, to}
}

// Lookup 查詢位址的國家與 ASN。
func (d *DB) Lookup(a netip.Addr) Info {
	var out Info
	if c := d.country.Load(); c != nil {
		out.Country = unpack(c.lookup(a))
	}
	if t := d.asn.Load(); t != nil {
		if out.ASN = t.lookup(a); out.ASN != 0 {
			out.Name = t.names[out.ASN].Name
		}
	}
	return out
}

// Countries 列出資料中的所有國家與段數。
func (d *DB) Countries() []Country {
	if c := d.country.Load(); c != nil {
		return c.list
	}
	return []Country{}
}

// ASNs 依編號查詢名稱與段數；資料中沒有的編號也會列出，讓使用者發現填錯。
func (d *DB) ASNs(ids []uint32) []ASN {
	t := d.asn.Load()
	out := make([]ASN, 0, len(ids))
	for _, n := range ids {
		if t != nil && t.names[n] != nil {
			out = append(out, *t.names[n])
		} else {
			out = append(out, ASN{Number: n})
		}
	}
	return out
}

// SearchASN 以編號或名稱搜尋；編號完全相同的排最前面，其餘由段數多到少。
func (d *DB) SearchASN(q string, limit int) []ASN {
	out := []ASN{}
	t := d.asn.Load()
	q = strings.ToLower(strings.TrimSpace(q))
	if t == nil || q == "" {
		return out
	}
	num, err := strconv.ParseUint(strings.TrimPrefix(q, "as"), 10, 32)
	for _, a := range t.names {
		if (err == nil && a.Number == uint32(num)) || strings.Contains(strings.ToLower(a.Name), q) {
			out = append(out, *a)
		}
	}
	slices.SortFunc(out, func(a, b ASN) int {
		if err == nil && a.Number != b.Number && (a.Number == uint32(num) || b.Number == uint32(num)) {
			if a.Number == uint32(num) {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.V4+b.V6, a.V4+a.V6), cmp.Compare(a.Number, b.Number))
	})
	return out[:min(limit, len(out))]
}

// pack、unpack 在兩碼國家代碼與數字之間轉換；0 代表沒有資料。
func pack(s string) uint32 {
	if len(s) != 2 {
		return 0
	}
	return uint32(s[0])<<8 | uint32(s[1])
}
func unpack(v uint32) string {
	if v == 0 {
		return ""
	}
	return string([]byte{byte(v >> 8), byte(v)})
}

// MaxAge 是改用不同資料集的備用來源之前，願意沿用舊資料的時間。
// 國家與 ASN 變動緩慢，沿用幾天前的資料比換成較不準確的資料集好。
const MaxAge = 72 * time.Hour
