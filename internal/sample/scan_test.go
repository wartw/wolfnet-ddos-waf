package sample

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrubd/internal/accel"
	"scrubd/internal/platform"
)

// ip 組出一個封包；proto 為 6 或 17，支援 IPv4 與 IPv6。
func ip(src string, proto byte, sport, dport uint16, body string) []byte {
	l4 := make([]byte, 8)
	if proto == 6 {
		l4 = make([]byte, 20)
		l4[12] = 5 << 4
	}
	be := binary.BigEndian
	be.PutUint16(l4, sport)
	be.PutUint16(l4[2:], dport)
	l4 = append(l4, body...)
	a := netip.MustParseAddr(src)
	if a.Is4() {
		h := make([]byte, 20)
		h[0], h[9] = 0x45, proto
		be.PutUint16(h[2:], uint16(20+len(l4)))
		copy(h[12:], a.AsSlice())
		return append(h, l4...)
	}
	h := make([]byte, 40)
	h[0], h[6] = 0x60, proto
	be.PutUint16(h[4:], uint16(len(l4)))
	copy(h[8:], a.AsSlice())
	return append(h, l4...)
}

// setup 建立含有指定封包的記錄器與掃描器。
func setup(t *testing.T, pks ...[]byte) (*Recorder, *Scanner) {
	t.Helper()
	r, err := New(filepath.Join(t.TempDir(), "s"), 1<<30, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i, p := range pks {
		if err := r.write(platform.Packet{Time: base.Add(time.Duration(i) * time.Second), Data: p, OrigLen: len(p)}); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	r.closeLocked()
	r.mu.Unlock()
	return r, NewScanner(r, accel.New(accel.Off, "", nil))
}

// scan 執行掃描並等待結束。
func scan(t *testing.T, s *Scanner, builtin bool, qs ...Query) ScanStatus {
	t.Helper()
	if err := s.Start(t.Context(), builtin, qs); err != nil {
		t.Fatal(err)
	}
	for range 2000 {
		if st := s.Status(); !st.Running {
			return st
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("掃描沒有結束")
	return ScanStatus{}
}

func TestScanFindings(t *testing.T) {
	_, s := setup(t,
		ip("192.0.2.1", 17, 123, 4000, "\xd7\x00\x03\x2a\x00\x00"),
		ip("192.0.2.1", 17, 5000, 4000, "\xd7\x00\x03\x2a\x00\x00"), // 連接埠不對，不算 NTP
		ip("192.0.2.2", 6, 5555, 80, "GET /?x=${JNDI:ldap://a} ${jndi:ldap://b} HTTP/1.1"),
		ip("2001:db8::1", 6, 5555, 443, "GET /?x=${jndi:ldap://a} HTTP/1.1"),
		ip("192.0.2.2", 17, 5555, 80, "${jndi:"), // 不是 TCP
		ip("192.0.2.9", 17, 1, 2, "custom-VALUE"),
	)
	st := scan(t, s, true, Query{Name: "mine", Text: "CUSTOM-value", NoCase: true}, Query{Text: "de ad be ef", Hex: true})
	if st.Error != "" || st.Packets != 6 || st.Done == 0 {
		t.Fatalf("%+v", st)
	}
	got := map[string]Finding{}
	for _, f := range st.Findings {
		got[f.Name] = f
	}
	if len(got) != 3 {
		t.Fatalf("應有 3 個特徵：%+v", st.Findings)
	}
	l := got["Log4Shell（CVE-2021-44228）"]
	if l.Packets != 2 || l.Sources != 2 || l.Number != 3 || !strings.HasPrefix(l.Snippet, "${JNDI:ldap") || l.Last.Sub(l.First) != time.Second {
		t.Errorf("%+v", l)
	}
	if n := got["NTP monlist 回應（反射放大）"]; n.Packets != 1 || n.Ports[0].Key != "UDP 4000" || n.Top[0].Key != "192.0.2.1" {
		t.Errorf("%+v", n)
	}
	if m := got["mine"]; m.Packets != 1 || !m.Custom || m.Number != 6 {
		t.Errorf("%+v", m)
	}
}

// TestHeaderAndBoundary 確認標頭中的內容，以及跨越兩個封包的內容都不算命中。
func TestHeaderAndBoundary(t *testing.T) {
	_, s := setup(t, ip("65.66.67.68", 17, 1, 2, "xxxxNEED"), ip("192.0.2.1", 17, 1, 2, "LExx"))
	if st := scan(t, s, false, Query{Text: "ABCD"}, Query{Text: "NEEDLE"}); len(st.Findings) != 0 {
		t.Fatalf("%+v", st.Findings)
	}
}

// TestManyBlocks 用超過一個區塊的資料，確認跨檔案與跨區塊時沒有漏掉或重複計算。
func TestManyBlocks(t *testing.T) {
	var pks [][]byte
	pad := strings.Repeat("p", 60_000)
	for i := range 1500 {
		pks = append(pks, ip(fmt.Sprintf("10.0.%d.%d", i>>8, i&255), 17, 1, 2, pad+"needle"))
	}
	r, s := setup(t, pks...)
	files, _ := r.List()
	if len(files) < 5 {
		t.Fatal("測試資料應該分成多個檔案")
	}
	// 結尾不完整的封包（正在寫入）不可以影響結果。
	f, err := os.OpenFile(filepath.Join(r.dir, files[0].Name), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{1, 2, 3, 4, 5, 6, 7, 8, 0xff, 0, 0, 0, 0, 0, 0, 0, 'x'})
	f.Close()
	st := scan(t, s, false, Query{Text: "needle"})
	if st.Packets != 1500 || len(st.Findings) != 1 || st.Findings[0].Packets != 1500 || st.Findings[0].Sources != 1500 {
		t.Fatalf("%+v", st)
	}
}

func TestRejects(t *testing.T) {
	_, s := setup(t)
	for _, q := range [][]Query{nil, {{Text: "abc"}}, {{Text: "zz", Hex: true}}, {{Text: strings.Repeat("a", 300)}}, make([]Query, maxQueries+1)} {
		if s.Start(t.Context(), false, q) == nil {
			t.Errorf("應該拒絕 %v", q)
		}
	}
	if st := scan(t, s, true); st.Error != "" || len(st.Findings) != 0 {
		t.Fatalf("沒有樣本時應該正常結束：%+v", st)
	}
}

// FuzzParse 確認任何內容都不會讓解析程式越界。
func FuzzParse(f *testing.F) {
	f.Add(ip("192.0.2.1", 6, 1, 2, "abcd"))
	f.Add(ip("2001:db8::1", 17, 1, 2, "abcd"))
	x := ip("2001:db8::1", 44, 1, 2, "abcdefghijklmnop")
	f.Add(x)
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, ok := parsePacket(b); ok && (p.from < 0 || p.from > p.to || p.to > len(b)) {
			t.Fatalf("範圍不正確：%+v", p)
		}
		var at []int
		if n := split(b, 0, &at); n > len(b) {
			t.Fatal(n)
		}
	})
}

// FuzzCollect 以任意檔案內容執行完整的比對流程。
func FuzzCollect(f *testing.F) {
	h := make([]byte, 16)
	p := ip("192.0.2.1", 6, 1, 2, "needle")
	binary.LittleEndian.PutUint32(h[8:], uint32(len(p)))
	f.Add(append(h, p...))
	f.Fuzz(func(t *testing.T, b []byte) {
		var at []int
		n := split(b, 0, &at)
		var hits []accel.Hit
		for i := range max(0, n-3) {
			hits = append(hits, accel.Hit{Offset: i})
		}
		ts := []*tally{{size: 4, sources: map[netip.Addr]int{}, ports: map[string]int{}, last: -1}}
		collect(b[:n], hits, []part{{"f", 0, n, 1, 0, len(at)}}, at, ts, 0)
		if ts[0].Packets > len(at) {
			t.Fatal("同一個封包重複計算")
		}
	})
}
