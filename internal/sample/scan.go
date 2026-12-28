package sample

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/accel"
)

const (
	maxQueries = 100    // 一次最多自訂幾個字串
	maxTracked = 50_000 // 每個特徵最多記住幾個來源與連接埠，避免偽造來源耗盡記憶體
	topN       = 10
	snippetLen = 64
)

// Query 是使用者自訂的搜尋內容。
type Query struct {
	Name   string `json:"name"`
	Text   string `json:"text"`
	Hex    bool   `json:"hex"` // Text 是十六進位
	NoCase bool   `json:"nocase"`
}

// Counted 是排行中的一項。
type Counted struct {
	Key     string `json:"key"`
	Packets int    `json:"packets"`
}

// Finding 是一個特徵的掃描結果。
type Finding struct {
	Name    string    `json:"name"`
	Custom  bool      `json:"custom"`
	Packets int       `json:"packets"`
	Sources int       `json:"sources"` // 不同來源數
	Capped  bool      `json:"capped"`  // 來源或連接埠太多，後來出現的沒有列入排行
	Top     []Counted `json:"top"`
	Ports   []Counted `json:"ports"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	File    string    `json:"file"`    // 第一個命中所在的檔案
	Number  int       `json:"number"`  // 該封包在檔案中的編號，與 Wireshark 相同
	Snippet string    `json:"snippet"` // 命中處的內容，不可顯示的位元組以 . 代替
}

// ScanStatus 是掃描工作的狀態。
type ScanStatus struct {
	Running  bool      `json:"running"`
	Started  time.Time `json:"started"`
	Seconds  float64   `json:"seconds"`
	Total    int64     `json:"total"` // 位元組
	Done     int64     `json:"done"`
	Packets  int       `json:"packets"`
	GPU      bool      `json:"gpu"`
	Error    string    `json:"error"`
	Findings []Finding `json:"findings"`
}

// tally 累計一個特徵的命中。
type tally struct {
	Finding
	sig     *signature // 內建特徵；自訂字串為 nil
	size    int        // 字串長度
	sources map[netip.Addr]int
	ports   map[string]int
	last    int // 上一個命中的封包，同一個封包只算一次
}

// Scanner 在保留的封包樣本中搜尋攻擊特徵，同時只執行一個工作。
type Scanner struct {
	rec   *Recorder
	accel *accel.Accel

	mu     sync.Mutex
	st     ScanStatus
	cancel context.CancelFunc
}

// NewScanner 建立樣本掃描。
func NewScanner(r *Recorder, a *accel.Accel) *Scanner {
	return &Scanner{rec: r, accel: a, st: ScanStatus{Findings: []Finding{}}}
}

// ErrScanning 代表已有掃描正在進行。
var ErrScanning = errors.New("已有掃描正在進行")

// Status 回傳目前或上一次掃描的狀態。
func (s *Scanner) Status() ScanStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if st.Running {
		st.Seconds = time.Since(st.Started).Seconds()
	}
	return st
}

// Stop 取消進行中的掃描。
func (s *Scanner) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}

// parseQuery 檢查並轉換一個自訂字串。
func parseQuery(q Query) (accel.Pattern, error) {
	b := []byte(q.Text)
	if q.Hex {
		var err error
		if b, err = hex.DecodeString(strings.Join(strings.Fields(q.Text), "")); err != nil {
			return accel.Pattern{}, fmt.Errorf("「%.40s」不是正確的十六進位內容", q.Text)
		}
	}
	if len(b) < accel.MinPattern || len(b) > accel.MaxPattern {
		return accel.Pattern{}, fmt.Errorf("「%.40s」的長度必須介於 %d 與 %d 個位元組", q.Text, accel.MinPattern, accel.MaxPattern)
	}
	if len(q.Name) > 100 {
		return accel.Pattern{}, errors.New("名稱太長")
	}
	return accel.Pattern{Bytes: b, NoCase: q.NoCase && !q.Hex}, nil
}

// Start 在背景開始掃描：builtin 為 true 時包含內建特徵，qs 是自訂字串。輸入有誤或已在掃描時回傳錯誤。
func (s *Scanner) Start(ctx context.Context, builtin bool, qs []Query) error {
	if len(qs) > maxQueries {
		return fmt.Errorf("一次最多 %d 個自訂字串", maxQueries)
	}
	var ps []accel.Pattern
	var ts []*tally
	add := func(name string, sig *signature, p accel.Pattern) {
		ps = append(ps, p)
		ts = append(ts, &tally{Finding: Finding{Name: name, Custom: sig == nil}, sig: sig, size: len(p.Bytes), sources: map[netip.Addr]int{}, ports: map[string]int{}, last: -1})
	}
	if builtin {
		for i := range signatures {
			g := &signatures[i]
			add(g.Name, g, accel.Pattern{Bytes: []byte(g.Text), NoCase: g.NoCase})
		}
	}
	for _, q := range qs {
		p, err := parseQuery(q)
		if err != nil {
			return err
		}
		add(cmp.Or(q.Name, q.Text), nil, p)
	}
	if len(ps) == 0 {
		return errors.New("請選擇內建特徵或輸入要搜尋的內容")
	}
	set, err := accel.Compile(ps)
	if err != nil {
		return err
	}
	files, err := s.rec.List()
	if err != nil {
		return err
	}
	var total int64
	for _, f := range files {
		total += f.Size
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Running {
		return ErrScanning
	}
	ctx, s.cancel = context.WithCancel(ctx)
	s.st = ScanStatus{Running: true, Started: time.Now(), Total: total, Findings: []Finding{}}
	go func() {
		err := s.run(ctx, set, ts, files, total)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.cancel()
		s.st.Running, s.st.Seconds = false, time.Since(s.st.Started).Seconds()
		if errors.Is(err, context.Canceled) {
			s.st.Error = "已取消；以下是取消前的結果"
		} else if err != nil {
			s.st.Error = err.Error()
		}
		s.st.Findings = summarize(ts)
	}()
	return nil
}

// part 是緩衝區中的一段，來自同一個檔案。
type part struct {
	file       string
	from, to   int
	first      int // 第一個封包在檔案中的編號
	start, end int // 封包在 offsets 中的範圍
}

// run 依序讀取所有檔案，裝滿一個區塊就搜尋一次。
func (s *Scanner) run(ctx context.Context, set *accel.Set, ts []*tally, files []File, total int64) (err error) {
	defer func() { // 樣本內容由攻擊者決定，解析程式若有錯誤也不可以影響防護
		if r := recover(); r != nil {
			err = fmt.Errorf("掃描發生未預期錯誤：%v", r)
		}
	}()
	x := s.accel.Open(ctx, set, total)
	defer x.Close()
	var parts []part
	var offsets []int // 各封包在緩衝區的位置，指向 pcap 的封包標頭
	used, packets := 0, 0
	flush := func() error {
		if used == 0 {
			return nil
		}
		hits, err := x.Scan(ctx, used)
		if err != nil {
			return err
		}
		collect(x.Buf[:used], hits, parts, offsets, ts, packets)
		packets += len(offsets)
		s.mu.Lock()
		s.st.Done += int64(used)
		s.st.Packets, s.st.GPU = packets, x.UsingGPU()
		s.mu.Unlock()
		used, parts, offsets = 0, parts[:0], offsets[:0]
		return nil
	}
	for _, f := range files {
		r, err := s.rec.Open(f.Name)
		if errors.Is(err, fs.ErrNotExist) {
			continue // 掃描期間已因空間不足而刪除
		}
		if err != nil {
			return err
		}
		err = func() error {
			defer r.Close()
			if _, err := r.Seek(24, io.SeekStart); err != nil { // 略過檔案標頭
				return err
			}
			first := 1
			for {
				// 至少要放得下一個完整的封包。
				if len(x.Buf)-used < 16+snapLen {
					if err := flush(); err != nil {
						return err
					}
				}
				n, err := io.ReadFull(r, x.Buf[used:])
				if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
					return err
				}
				eof, start := err != nil, len(offsets)
				size := split(x.Buf[used:used+n], used, &offsets)
				parts = append(parts, part{f.Name, used, used + size, first, start, len(offsets)})
				first += len(offsets) - start
				used += size
				if eof || size == 0 {
					return nil // 結尾不完整的封包還在寫入，留待下次
				}
				if _, err := r.Seek(int64(size-n), io.SeekCurrent); err != nil {
					return err
				}
			}
		}()
		if err != nil {
			return err
		}
	}
	return flush()
}

// split 找出 b 中每個完整封包的位置，回傳它們合計的長度。
func split(b []byte, base int, offsets *[]int) int {
	at := 0
	for at+16 <= len(b) {
		size := binary.LittleEndian.Uint32(b[at+8:])
		if size > snapLen { // 先比較再轉換，否則 32 位元平台可能變成負數
			break
		}
		n := int(size)
		if at+16+n > len(b) {
			break
		}
		*offsets = append(*offsets, base+at)
		at += 16 + n
	}
	return at
}

// collect 把命中歸到所屬的封包與特徵。before 是先前區塊的封包數。
func collect(buf []byte, hits []accel.Hit, parts []part, offsets []int, ts []*tally, before int) {
	k, i := 0, -1 // 目前的檔案段與封包
	var pk packet
	valid := false
	for _, h := range hits {
		moved := i < 0
		for i+1 < len(offsets) && offsets[i+1] <= h.Offset {
			i++
			moved = true
		}
		if i < 0 {
			continue
		}
		at := offsets[i]
		if moved {
			n := int(binary.LittleEndian.Uint32(buf[at+8:]))
			pk, valid = parsePacket(buf[at+16 : at+16+n])
		}
		t := ts[h.Pattern]
		// 命中必須完全落在封包內容，不包含標頭，也不能跨到下一個封包。
		if from := h.Offset - at - 16; !valid || from < pk.from || from+t.size > pk.to {
			continue
		}
		if t.sig != nil && !t.sig.allows(pk) || t.last == before+i {
			continue
		}
		t.last = before + i
		when := time.Unix(int64(binary.LittleEndian.Uint32(buf[at:])), int64(binary.LittleEndian.Uint32(buf[at+4:]))*1000)
		if t.Packets == 0 {
			for parts[k].end <= i {
				k++
			}
			t.File, t.Number = parts[k].file, parts[k].first+i-parts[k].start
			t.Snippet = printable(buf[h.Offset:min(h.Offset+snippetLen, at+16+pk.to)])
			t.First, t.Last = when, when
		}
		if when.Before(t.First) {
			t.First = when
		}
		if when.After(t.Last) {
			t.Last = when
		}
		t.Packets++
		t.Capped = !count(t.sources, pk.src) || t.Capped
		t.Capped = !count(t.ports, fmt.Sprintf("%s %d", pk.name(), pk.dport)) || t.Capped
	}
}

// count 累計一個項目；項目太多時不再加入新的，並回傳 false。
func count[K comparable](m map[K]int, k K) bool {
	if _, known := m[k]; !known && len(m) >= maxTracked {
		return false
	}
	m[k]++
	return true
}

// ranking 取出最多的幾項。
func ranking[K comparable](m map[K]int) []Counted {
	out := make([]Counted, 0, len(m))
	for k, n := range maps.All(m) {
		out = append(out, Counted{fmt.Sprint(k), n})
	}
	slices.SortFunc(out, func(a, b Counted) int {
		return cmp.Or(cmp.Compare(b.Packets, a.Packets), cmp.Compare(a.Key, b.Key))
	})
	return out[:min(topN, len(out))]
}

// summarize 整理有命中的特徵，由多到少排列。
func summarize(ts []*tally) []Finding {
	out := []Finding{}
	for _, t := range ts {
		if t.Packets == 0 {
			continue
		}
		t.Sources, t.Top, t.Ports = len(t.sources), ranking(t.sources), ranking(t.ports)
		out = append(out, t.Finding)
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return cmp.Compare(b.Packets, a.Packets) })
	return out
}

// printable 把內容轉成可以安全顯示的文字。
func printable(b []byte) string {
	out := []byte(string(b))
	for i, c := range out {
		if c < 0x20 || c > 0x7e {
			out[i] = '.'
		}
	}
	return string(out)
}

// packet 是解析後的封包；from 與 to 是內容在封包中的範圍。
type packet struct {
	src          netip.Addr
	proto        byte
	sport, dport uint16
	from, to     int
}

// name 回傳協定名稱。
func (p packet) name() string {
	switch p.proto {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 1, 58:
		return "ICMP"
	}
	return fmt.Sprintf("IP %d", p.proto)
}

// allows 判斷封包的協定與連接埠是否符合特徵的條件。
func (g *signature) allows(p packet) bool {
	want := byte(6)
	if g.UDP {
		want = 17
	}
	return p.proto == want && (g.Port == 0 || p.sport == g.Port || p.dport == g.Port)
}

// parsePacket 解析從 IP 標頭開始的封包。樣本可能被截短，因此以實際保留的長度為準；標頭不完整時回傳 false。
func parsePacket(b []byte) (packet, bool) {
	var p packet
	be := binary.BigEndian
	if len(b) < 20 {
		return p, false
	}
	fragment := false
	switch b[0] >> 4 {
	case 4:
		p.from = int(b[0]&15) * 4
		p.to = min(len(b), int(be.Uint16(b[2:])))
		p.proto, p.src = b[9], netip.AddrFrom4([4]byte(b[12:16]))
		fragment = be.Uint16(b[6:])&0x1fff != 0
		if p.from < 20 {
			return p, false
		}
	case 6:
		if len(b) < 40 {
			return p, false
		}
		p.to = min(len(b), 40+int(be.Uint16(b[4:])))
		p.proto, p.src, p.from = b[6], netip.AddrFrom16([16]byte(b[8:24])), 40
		// 略過延伸標頭；數量有限，避免刻意串接。
		for range 8 {
			if p.proto != 0 && p.proto != 43 && p.proto != 44 && p.proto != 60 || fragment {
				break
			}
			if p.from+8 > p.to {
				return p, false
			}
			h := b[p.from:]
			size := 8
			if p.proto == 44 {
				fragment = be.Uint16(h[2:])&0xfff8 != 0
			} else {
				size += int(h[1]) * 8
			}
			p.proto = h[0]
			p.from += size
		}
	default:
		return p, false
	}
	if fragment { // 後續的分段沒有傳輸層標頭，全部都是內容
		return p, p.from <= p.to
	}
	head := 0
	switch p.proto {
	case 6:
		if p.from+20 > p.to {
			return p, false
		}
		if head = int(b[p.from+12]>>4) * 4; head < 20 {
			return p, false
		}
	case 17, 1, 58:
		head = 8
	}
	if p.proto == 6 || p.proto == 17 {
		if p.from+4 > p.to {
			return p, false
		}
		p.sport, p.dport = be.Uint16(b[p.from:]), be.Uint16(b[p.from+2:])
	}
	p.from += head
	return p, p.from <= p.to
}
