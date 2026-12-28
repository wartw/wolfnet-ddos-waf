package dhcp

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrubd/internal/core"
)

// ip 解析測試用位址。
func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// mac 產生測試用網卡位址。
func mac(n int) hwAddr { return hwAddr{2, 0, 0, 0, byte(n >> 8), byte(n)} }

// bench 是不需要網路的測試環境。
type bench struct {
	*server
	t    *testing.T
	out  chan frame
	busy map[netip.Addr]hwAddr // 手動設定 IP 的裝置
	time time.Time
}

// newBench 建立 10.0.0.1/24 上的測試伺服器。
func newBench(t *testing.T, sc Scope) *bench {
	t.Helper()
	if sc.Interface == "" {
		sc.Interface = "lan"
	}
	if sc.LeaseMinutes == 0 {
		sc.LeaseMinutes = 60
	}
	if !sc.Start.IsValid() {
		sc.Start, sc.End = ip("10.0.0.100"), ip("10.0.0.109")
	}
	self := netip.MustParsePrefix("10.0.0.1/24")
	if err := (Config{Scopes: []Scope{sc}}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := sc.fit(self); err != nil {
		t.Fatal(err)
	}
	db, err := openLeases(filepath.Join(t.TempDir(), "l"))
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, out: make(chan frame, 1000), busy: map[netip.Addr]hwAddr{}, time: time.Now()}
	b.server = newServer(sc, hwAddr{2, 9, 9, 9, 9, 9}, self, db, core.NewEvents(100), func(x []byte) {
		f, ok := parseFrame(x)
		if !ok {
			t.Error("送出的封包格式錯誤")
		}
		b.out <- f
	}, func(a netip.Addr) (hwAddr, bool) { m, ok := b.busy[a]; return m, ok })
	b.now = func() time.Time { return b.time }
	return b
}

// ask 送出一則要求並等待回應；沒有回應時回傳 nil。
func (b *bench) ask(from hwAddr, kind byte, ci netip.Addr, opts ...option) *message {
	b.t.Helper()
	m := &message{op: 1, mac: from, ciaddr: ci}
	m.add(optType, []byte{kind})
	m.opts = append(m.opts, opts...)
	src := ci
	if !src.IsValid() {
		src = netip.IPv4Unspecified()
	}
	b.time = b.time.Add(time.Second)
	b.handle(frame{src: from, from: src, dport: serverPort, payload: m.marshal()})
	select {
	case f := <-b.out:
		r, err := parseMessage(f.payload)
		if err != nil {
			b.t.Fatal(err)
		}
		return r
	case <-time.After(60 * time.Millisecond):
		return nil
	}
}

// want 產生「要求這個 IP」的選項。
func want(a netip.Addr) option { return option{optRequested, ip4s(a)} }

// me 是指明本伺服器的選項。
var me = option{optServerID, []byte{10, 0, 0, 1}}

// join 走完整流程並回傳取得的位址。
func (b *bench) join(m hwAddr) netip.Addr {
	b.t.Helper()
	o := b.ask(m, msgDiscover, netip.Addr{})
	if o == nil || o.kind() != msgOffer {
		return netip.Addr{}
	}
	a := b.ask(m, msgRequest, netip.Addr{}, want(o.yiaddr), me)
	if a == nil || a.kind() != msgAck || a.yiaddr != o.yiaddr {
		b.t.Fatalf("沒有確認 %v", a)
	}
	return a.yiaddr
}

// expect 檢查回應類型；kind 為 0 代表不應回應。
func (b *bench) expect(r *message, kind byte) {
	b.t.Helper()
	if (r == nil) != (kind == 0) || r != nil && r.kind() != kind {
		b.t.Fatalf("回應 %+v，預期類型 %d", r, kind)
	}
}

// TestLifecycle 測試取得、續租、釋放與記住原本的位址。
func TestLifecycle(t *testing.T) {
	b := newBench(t, Scope{Domain: "lan", Options: []CustomOpt{{66, "text", "boot"}}})
	o := b.ask(mac(1), msgDiscover, netip.Addr{}, option{optParams, []byte{1, 3, 6, 15}})
	b.expect(o, msgOffer)
	if string(o.get(optMask)) != "\xff\xff\xff\x00" || o.addr(optRouter) != ip("10.0.0.1") || o.addr(optDNS) != ip("10.0.0.1") || string(o.get(optDomain)) != "lan" || o.get(66) != nil {
		t.Fatalf("網路設定錯誤：%+v", o)
	}
	a := b.join(mac(1))
	if a != o.yiaddr {
		t.Fatal("同一台裝置得到不同位址")
	}
	b.expect(b.ask(mac(1), msgRequest, a), msgAck)                               // 續租
	b.expect(b.ask(mac(1), msgRequest, netip.Addr{}, want(a)), msgAck)           // 重新開機
	b.expect(b.ask(mac(2), msgRequest, a), msgNak)                               // 冒用別人的位址
	b.expect(b.ask(mac(1), msgRequest, ip("192.168.9.9")), msgNak)               // 換了網段
	b.expect(b.ask(mac(3), msgRequest, netip.Addr{}, want(ip("10.0.0.105"))), 0) // 沒有紀錄的查詢保持沉默
	b.expect(b.ask(mac(1), msgRelease, a, me), 0)
	if l, _ := b.db.find("lan", mac(1)); b.now().Before(l.Expires) {
		t.Fatal("釋放後仍在使用中")
	}
	if b.join(mac(1)) != a {
		t.Fatal("沒有拿回原本的位址")
	}
	if r := b.ask(mac(1), msgInform, a); r == nil || r.kind() != msgAck || !zero(r.yiaddr) || r.get(optLease) != nil {
		t.Fatal("INFORM 回應錯誤")
	}
}

// TestPool 測試位址用完、到期後重新使用，以及不重複發放。
func TestPool(t *testing.T) {
	b := newBench(t, Scope{Router: ip("10.0.0.105")})
	got := map[netip.Addr]bool{}
	for i := range 9 {
		a := b.join(mac(i))
		if !a.IsValid() || got[a] || a == ip("10.0.0.105") {
			t.Fatalf("第 %d 台得到 %v", i, a)
		}
		got[a] = true
	}
	if a := b.join(mac(99)); a.IsValid() {
		t.Fatalf("位址用完仍發放 %v", a)
	}
	if u, n := b.usage(b.db.list()); u != 9 || n != 9 {
		t.Fatal(u, n)
	}
	b.time = b.time.Add(2 * time.Hour)
	if a := b.join(mac(99)); !got[a] {
		t.Fatal("到期的位址沒有重新使用")
	}
}

// TestReservations 測試固定 IP、只發給已登記裝置，以及固定位址不會自動發給別人。
func TestReservations(t *testing.T) {
	r := []Reservation{{mac(1), ip("10.0.0.100"), "a"}, {mac(2), ip("10.0.0.50"), "b"}}
	b := newBench(t, Scope{Reservations: r})
	if b.join(mac(1)) != r[0].IP || b.join(mac(2)) != r[1].IP {
		t.Fatal("沒有取得固定 IP")
	}
	for i := range 9 {
		if a := b.join(mac(10 + i)); a == r[0].IP || !a.IsValid() {
			t.Fatal("固定 IP 發給了別人", a)
		}
	}
	b = newBench(t, Scope{Reservations: r, KnownOnly: true})
	b.expect(b.ask(mac(9), msgDiscover, netip.Addr{}), 0)
	b.expect(b.ask(mac(9), msgRequest, ip("10.0.0.101")), 0)
	if b.join(mac(1)) != r[0].IP {
		t.Fatal("已登記的裝置被拒絕")
	}
}

// TestConflict 測試避開手動設定的 IP 與用戶端回報的衝突。
func TestConflict(t *testing.T) {
	b := newBench(t, Scope{})
	first := b.ask(mac(1), msgDiscover, netip.Addr{}).yiaddr
	b = newBench(t, Scope{})
	b.busy[first] = mac(77)
	a := b.join(mac(1))
	if a == first || !a.IsValid() {
		t.Fatal("發放了使用中的位址")
	}
	b.expect(b.ask(mac(2), msgDecline, netip.Addr{}, want(a), me), 0) // 別人不可代為回報
	if !b.promised(mac(1), a) {
		t.Fatal("租約被其他裝置取消")
	}
	b.expect(b.ask(mac(1), msgDecline, netip.Addr{}, want(a), me), 0)
	if x := b.join(mac(1)); x == a || x == first || !x.IsValid() {
		t.Fatal("衝突的位址再次發放", x)
	}
}

// TestHostile 測試假冒網卡位址、轉送代理、別台伺服器與洪水。
func TestHostile(t *testing.T) {
	b := newBench(t, Scope{Start: ip("10.0.0.2"), End: ip("10.0.0.254")})
	m := &message{op: 1, mac: mac(5)}
	m.add(optType, []byte{msgDiscover})
	b.handle(frame{src: mac(6), dport: serverPort, payload: m.marshal()})
	m.giaddr = ip("8.8.8.8")
	b.handle(frame{src: mac(5), dport: serverPort, payload: m.marshal()})
	b.expect(b.ask(mac(7), msgRequest, netip.Addr{}, want(ip("10.0.0.9")), option{optServerID, []byte{10, 0, 0, 2}}), 0)
	b.expect(b.ask(mac(7), msgRequest, netip.Addr{}, want(ip("10.0.0.9")), me), msgNak) // 沒有提供過
	m.giaddr = netip.Addr{}
	n := 0
	for i := range 2000 { // 同一瞬間的大量新裝置
		m.mac = mac(1000 + i)
		b.handle(frame{src: m.mac, dport: serverPort, payload: m.marshal()})
	}
	for {
		select {
		case <-b.out:
			n++
			continue
		case <-time.After(100 * time.Millisecond):
		}
		break
	}
	if n == 0 || n > newBurst {
		t.Fatalf("洪水時回應了 %d 次", n)
	}
}

// TestLeaseFile 測試重新載入、不完整的最後一行與檔案整理。
func TestLeaseFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	d, err := openLeases(p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := range 3000 { // 反覆續租不可讓檔案無限增長
		if err := d.put(Lease{Interface: "lan", MAC: mac(i % 3), IP: addrOf(num(ip("10.0.0.10")) + uint32(i%3)), Expires: now}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := d.drop("lan", mac(0)); !ok || err != nil {
		t.Fatal(ok, err)
	}
	d.close()
	b, _ := os.ReadFile(p)
	if n := strings.Count(string(b), "\n"); n > 1100 {
		t.Fatalf("檔案有 %d 行", n)
	}
	os.WriteFile(p, append(b, `{"interface":"lan","ma`...), 0o600)
	d, err = openLeases(p)
	if err != nil || len(d.list()) != 2 {
		t.Fatal(err, d.list())
	}
	d.close()
}

// TestValidate 測試不合理的設定都會被拒絕。
func TestValidate(t *testing.T) {
	base := Scope{Interface: "lan", Start: ip("10.0.0.10"), End: ip("10.0.0.20"), LeaseMinutes: 60}
	for name, f := range map[string]func(*Scope){
		"介面":   func(s *Scope) { s.Interface = "a b" },
		"順序":   func(s *Scope) { s.End = ip("10.0.0.1") },
		"過大":   func(s *Scope) { s.End = ip("10.9.0.1") },
		"IPv6": func(s *Scope) { s.Start = ip("fd00::1") },
		"未填":   func(s *Scope) { s.Start = netip.Addr{} },
		"租約":   func(s *Scope) { s.LeaseMinutes = 1 },
		"網域":   func(s *Scope) { s.Domain = "a b" },
		"DNS":  func(s *Scope) { s.DNS = []netip.Addr{ip("::1")} },
		"重複": func(s *Scope) {
			s.Reservations = []Reservation{{mac(1), ip("10.0.0.10"), ""}, {mac(1), ip("10.0.0.11"), ""}}
		},
		"受管理":  func(s *Scope) { s.Options = []CustomOpt{{54, "ip", "1.1.1.1"}} },
		"選項過長": func(s *Scope) { s.Options = []CustomOpt{{66, "text", strings.Repeat("a", 201)}} },
		"選項格式": func(s *Scope) { s.Options = []CustomOpt{{66, "hex", "zz"}} },
	} {
		s := base
		f(&s)
		if (Config{Scopes: []Scope{s}}).Validate() == nil {
			t.Errorf("%s：應該拒絕", name)
		}
	}
	if err := (Config{Scopes: []Scope{base}}).Validate(); err != nil {
		t.Error(err)
	}
	for _, p := range []string{"10.0.1.1/24", "10.0.0.1/28", "10.0.0.1/8"} {
		if base.fit(netip.MustParsePrefix(p)) == nil {
			t.Errorf("%s：應該拒絕", p)
		}
	}
}

// FuzzFrame 確認任意封包都不會造成當機，且解析結果重新編碼後一致。
func FuzzFrame(f *testing.F) {
	m := &message{op: 1, mac: mac(1)}
	m.add(optType, []byte{msgDiscover})
	m.add(optHostname, []byte("<b>pc"))
	f.Add(buildFrame(mac(1), broadcastMAC, netip.AddrPortFrom(netip.IPv4Unspecified(), 68), netip.MustParseAddrPort("255.255.255.255:67"), m.marshal()))
	f.Fuzz(func(t *testing.T, b []byte) {
		x, ok := parseFrame(b)
		if !ok {
			return
		}
		rival(x, netip.Addr{})
		p, err := parseMessage(x.payload)
		if err != nil {
			return
		}
		if n := cleanName(p.get(optHostname)); strings.ContainsAny(n, "<>\"' \n") || len(n) > 63 {
			t.Fatal(n)
		}
		if _, err := parseMessage((&message{op: 2, mac: p.mac, opts: append([]option{{optType, []byte{2}}}, p.opts...)}).marshal()); err != nil {
			t.Fatal(err)
		}
	})
}
