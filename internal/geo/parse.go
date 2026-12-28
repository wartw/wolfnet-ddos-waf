package geo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"scrubd/internal/policy"
)

const (
	// MaxSize 是解壓縮後的大小上限，避免壓縮炸彈用盡記憶體。
	MaxSize = 128 << 20

	maxASNName = 120
)

// 可接受的最少筆數與國家數。正常資料有 30 萬筆以上，過少代表內容不完整；測試時會調低。
var minRows, minCountries = 50000, 150

// record 是一行資料。
type record struct {
	from, to netip.Addr
	fields   []string // 位址之後的欄位
}

// UpdateCountry 以新資料取代國家對照表，回傳筆數；內容有問題時維持原資料。
//
// 支援兩種格式：「起,迄,國家代碼」的 CSV，以及 iptoasn.com 的
// 「起、迄、ASN、國家代碼、名稱」TSV；是否以 gzip 壓縮會自動判斷。
func (d *DB) UpdateCountry(b []byte) (int, error) {
	n := map[string]*Country{}
	t, err := build(b, func(f []string) (uint32, bool) {
		code := f[0]
		if len(f) >= 3 {
			code = f[1]
		}
		if !policy.ValidCountry(code) || code == "ZZ" || code == "XX" { // 未分配或不明
			return 0, false
		}
		return pack(code), true
	}, func(v uint32, _ []string) *counts {
		c := unpack(v)
		if n[c] == nil {
			n[c] = &Country{Code: c}
		}
		return &n[c].counts
	})
	if err != nil {
		return 0, err
	}
	if len(n) < minCountries {
		return 0, fmt.Errorf("只有 %d 個國家，資料不完整", len(n))
	}
	c := &countryData{table: *t}
	for _, k := range slices.Sorted(maps.Keys(n)) {
		c.list = append(c.list, *n[k])
	}
	d.country.Store(c)
	return len(t.v4) + len(t.v6), nil
}

// UpdateASN 以新資料取代 ASN 對照表，回傳筆數。
// 支援「起,迄,ASN,名稱」的 CSV 與 iptoasn.com 的 TSV。
func (d *DB) UpdateASN(b []byte) (int, error) {
	a := &asnData{names: map[uint32]*ASN{}}
	t, err := build(b, func(f []string) (uint32, bool) {
		v, err := strconv.ParseUint(f[0], 10, 32)
		return uint32(v), err == nil && v != 0
	}, func(v uint32, f []string) *counts {
		x := a.names[v]
		if x == nil {
			x = &ASN{Number: v, Name: cleanName(f[len(f)-1])}
			a.names[v] = x
		}
		return &x.counts
	})
	if err != nil {
		return 0, err
	}
	a.table = *t
	d.asn.Store(a)
	return len(t.v4) + len(t.v6), nil
}

// cleanName 去除控制字元並限制長度；名稱來自外部，只用於顯示。
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > maxASNName {
		s = string(r[:maxASNName])
	}
	return strings.Clone(s) // 不要讓短字串留住整個下載內容
}

// build 解析內容並建立對照表。value 取出一行的值，回傳 false 代表沒有資料、略過該行；
// count 回傳該值的計數器。
func build(b []byte, value func([]string) (uint32, bool), count func(uint32, []string) *counts) (*table, error) {
	next, err := reader(b)
	if err != nil {
		return nil, err
	}
	t := &table{}
	total, bad := 0, 0
	for {
		r, err := next()
		if err == io.EOF {
			break
		}
		total++
		if err == errLine {
			bad++
			continue
		}
		if err != nil {
			return nil, err
		}
		v, ok := value(r.fields)
		if !ok || reserved(r.from, r.to) {
			continue
		}
		c := count(v, r.fields)
		if f, to := toKey(r.from), toKey(r.to); r.from.Is4() {
			t.v4 = append(t.v4, row4{uint32(f.lo), uint32(to.lo), v})
			c.V4++
		} else {
			t.v6 = append(t.v6, row6{f, to, v})
			c.V6++
		}
	}
	if bad*100 > total {
		return nil, fmt.Errorf("%d 行中有 %d 行無法解析，疑似不是位址資料", total, bad)
	}
	if n := len(t.v4) + len(t.v6); n < minRows || len(t.v4) == 0 {
		return nil, fmt.Errorf("只有 %d 筆有效資料，內容不完整", n)
	}
	slices.SortFunc(t.v4, func(a, b row4) int { return compare(key{0, uint64(a.from)}, key{0, uint64(b.from)}) })
	slices.SortFunc(t.v6, func(a, b row6) int { return compare(a.from, b.from) })
	// 查詢假設範圍互不重疊；少量重疊時保留先出現的，過多則代表資料有問題。
	before := len(t.v4) + len(t.v6)
	t.v4 = dropOverlaps(t.v4, func(a, b row4) bool { return b.from <= a.to })
	t.v6 = dropOverlaps(t.v6, func(a, b row6) bool { return !a.to.less(b.from) })
	if lost := before - len(t.v4) - len(t.v6); lost*100 > before {
		return nil, fmt.Errorf("有 %d 段範圍互相重疊", lost)
	}
	t.v4, t.v6 = slices.Clip(t.v4), slices.Clip(t.v6)
	return t, nil
}

// dropOverlaps 移除與前一筆重疊的項目。
func dropOverlaps[T any](rows []T, overlap func(a, b T) bool) []T {
	out := rows[:0]
	for _, r := range rows {
		if n := len(out); n > 0 && overlap(out[n-1], r) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// reserved 判斷範圍是否碰到保留位址。資料若被竄改，也不能用來擋掉內部網路。
func reserved(from, to netip.Addr) bool {
	for _, p := range policy.Reserved {
		if p.Addr().Is4() != from.Is4() {
			continue
		}
		if s := prefixSpan(p); !s.to.less(toKey(from)) && !toKey(to).less(s.from) {
			return true
		}
	}
	return false
}

// errLine 代表單行格式錯誤，可以略過。
var errLine = errors.New("格式錯誤")

// reader 判斷壓縮與分隔方式，回傳逐行讀取的函式。
func reader(b []byte) (func() (record, error), error) {
	var src io.Reader = bytes.NewReader(b)
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(src)
		if err != nil {
			return nil, err
		}
		src = z
	}
	limited := &io.LimitedReader{R: src, N: MaxSize + 1}
	in := bufio.NewReaderSize(limited, 64<<10)
	head, _ := in.Peek(512)
	line, _, _ := bytes.Cut(head, []byte("\n"))
	c := csv.NewReader(in)
	c.FieldsPerRecord, c.ReuseRecord, c.LazyQuotes = -1, true, true
	tabs := bytes.ContainsRune(line, '\t')
	sc := bufio.NewScanner(in)
	return func() (record, error) {
		var f []string
		if tabs { // TSV 的名稱可能含有單獨的引號，不能用 CSV 規則解析
			if !sc.Scan() {
				if sc.Err() != nil {
					return record{}, sc.Err()
				}
				return record{}, eof(limited)
			}
			f = strings.Split(sc.Text(), "\t")
		} else {
			var err error
			if f, err = c.Read(); err == io.EOF {
				return record{}, eof(limited)
			} else if err != nil {
				if _, isParse := errors.AsType[*csv.ParseError](err); isParse {
					return record{}, errLine
				}
				return record{}, err
			}
		}
		if len(f) < 3 {
			return record{}, errLine
		}
		from, err1 := netip.ParseAddr(f[0])
		to, err2 := netip.ParseAddr(f[1])
		if err1 != nil || err2 != nil || from.Zone() != "" || to.Zone() != "" || from.Is4() != to.Is4() || to.Less(from) || from.Is4In6() || to.Is4In6() {
			return record{}, errLine
		}
		return record{from, to, f[2:]}, nil
	}, nil
}

// eof 區分正常結束與超過大小上限。
func eof(l *io.LimitedReader) error {
	if l.N <= 0 {
		return errors.New("解壓縮後的內容過大")
	}
	return io.EOF
}
