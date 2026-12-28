package appctl

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// clientHello 用 Go 的 TLS 用戶端產生真實的 ClientHello。
func clientHello(t testing.TB, name string, alpn ...string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		tls.Client(a, &tls.Config{ServerName: name, NextProtos: alpn, InsecureSkipVerify: true}).Handshake()
		a.Close()
	}()
	buf := make([]byte, 16<<10)
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := b.Read(buf[:5])
	if err != nil || n != 5 {
		t.Fatal(n, err)
	}
	size := int(binary.BigEndian.Uint16(buf[3:]))
	if _, err := io.ReadFull(b, buf[5:5+size]); err != nil {
		t.Fatal(err)
	}
	return buf[:5+size]
}

// TestParseHello 確認完整、切斷與分散在多個 TLS 紀錄的 ClientHello 都能正確處理。
func TestParseHello(t *testing.T) {
	b := clientHello(t, "WWW.YouTube.com", "h2", "http/1.1")
	h, st := ParseHello(b)
	if st != matched || h.Host != "www.youtube.com" || len(h.ALPN) != 2 {
		t.Fatal(h, st)
	}
	for i := range len(b) {
		if _, st := ParseHello(b[:i]); st != needMore {
			t.Fatalf("截斷到 %d 時應繼續等待，得到 %v", i, st)
		}
	}
	var split []byte // 每個紀錄只放 7 個位元組，常見的規避手法
	for body := b[5:]; len(body) > 0; {
		n := min(7, len(body))
		split = append(split, 22, 3, 1, 0, byte(n))
		split = append(split, body[:n]...)
		body = body[n:]
	}
	if h, st := ParseHello(split); st != matched || h.Host != "www.youtube.com" {
		t.Fatal(h, st)
	}
}

// TestClassify 確認各種協定的辨識結果。
func TestClassify(t *testing.T) {
	dns := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x07example\x03com\x00\x00\x01\x00\x01"...)
	for _, c := range []struct {
		client, server string
		port           uint16
		proto, host    string
	}{
		{"GET /a?b HTTP/1.1\r\nHost: WWW.Example.com:80\r\n\r\n", "", 80, "http", "www.example.com"},
		{"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", "", 80, "unknown", ""},
		{"CONNECT youtube.com:443 HTTP/1.1\r\n\r\n", "", 3128, "http-proxy", "youtube.com"},
		{"GET http://a.example.com/x HTTP/1.1\r\n\r\n", "", 3128, "http-proxy", "a.example.com"},
		{"SSH-2.0-x\r\n", "", 443, "ssh", ""},
		{"", "SSH-2.0-OpenSSH\r\n", 22, "ssh", ""},
		{"", "220 mx ESMTP\r\n", 25, "smtp", ""},
		{"", "220 ready\r\n", 21, "ftp", ""},
		{"\x13BitTorrent protocol\x00", "", 51413, "bittorrent", ""},
		{"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00", "", 3389, "rdp", ""},
		{"\x00\x00\x00\x45\xfeSMB\x40\x00", "", 445, "smb", ""},
		{"\x05\x01\x00", "", 1080, "socks", ""},
		{`{"id":1,"method":"mining.subscribe","params":[]}`, "", 3333, "mining", ""},
		{`{"id":7,"jsonrpc":"2.0","method":"mining.authorize"}`, "", 443, "mining", ""},
		{"\x00\x1d" + string(dns), "", 53, "dns", "example.com"},
		{"\x01\x02\x03\x04\x05\x06\x07\x08", "", 9999, "unknown", ""},
	} {
		r, st := classifyTCP([]byte(c.client), []byte(c.server), c.port)
		if st != matched || r.Proto != c.proto || r.Host != c.host {
			t.Errorf("%q %q：%+v %v", c.client, c.server, r, st)
		}
	}
	wg := make([]byte, 148)
	wg[0] = 1
	for _, c := range []struct {
		b     []byte
		port  uint16
		proto string
	}{
		{dns, 53, "dns"}, {wg, 51820, "wireguard"}, {[]byte("d1:ad2:id20:aaaa"), 6881, "bittorrent"},
		{append([]byte{0xc3, 0, 0, 0, 1, 8}, make([]byte, 1200)...), 8443, "quic"},
		{append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...), 3478, "stun"},
		{[]byte("hello"), 9, "unknown"}, {nil, 9, "unknown"},
	} {
		if r := classifyUDP(c.b, c.port); r.Proto != c.proto {
			t.Errorf("%x：%s，應為 %s", c.b[:min(8, len(c.b))], r.Proto, c.proto)
		}
	}
}

// newTestEngine 建立套用指定規則的引擎。
func newTestEngine(t testing.TB, p policy.AppPolicy) *Engine {
	t.Helper()
	e, err := NewEngine(core.NewEvents(50))
	if err != nil {
		t.Fatal(err)
	}
	full := policy.Policy{Default: "accept", Apps: p}
	if err := full.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := Compile(full.Apps)
	if err != nil {
		t.Fatal(err)
	}
	e.SetRules(c)
	return e
}

// TestCatalog 確認內附特徵的辨識結果，並拒絕殘缺的更新。
func TestCatalog(t *testing.T) {
	e := newTestEngine(t, policy.AppPolicy{Enabled: true})
	for host, id := range map[string]string{
		"r3---sn-abc.googlevideo.com": "youtube", "www.youtube.com": "youtube", "mail.google.com": "gmail", "www.google.com": "google",
		"gemini.google.com": "gemini", "chatgpt.com": "openai", "line-scdn.net": "line", "obs.line-scdn.net": "line", "www.tiktok.com": "tiktok",
		"scontent.cdninstagram.com": "instagram", "www.facebook.com": "facebook", "relay.anydesk.com": "anydesk", "www.netflix.com": "netflix",
		"dns.google": "doh", "www.esunbank.com": "bank-tw", "example.org": "tls", "notyoutube.com": "tls", "youtube.com.evil.example": "tls",
	} {
		if site, _ := e.Identify(Result{Proto: "tls", Host: host}); apps[site].ID != id {
			t.Errorf("%s：%s，應為 %s", host, apps[site].ID, id)
		}
	}
	before := e.Domains()
	if _, err := e.Update(builtinDomains[:len(builtinDomains)/3]); err == nil || e.Domains() != before {
		t.Fatal("殘缺的資料應拒絕並沿用現有內容")
	}
	if len(apps) > 256 {
		t.Fatal("應用數量超過集合容量")
	}
	for _, a := range apps {
		if _, err := NewSet([]string{"cat:" + a.Category, a.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewSet([]string{"no-such-app"}); err == nil {
		t.Fatal("不存在的應用應回報錯誤")
	}
}

// TestDecide 確認規則順序、來源限制、分類、路徑與 QUIC 的判定。
func TestDecide(t *testing.T) {
	kids, boss := netip.MustParseAddr("10.0.2.5"), netip.MustParseAddr("10.0.1.5")
	e := newTestEngine(t, policy.AppPolicy{Enabled: true, Rules: []policy.AppRule{
		{Enabled: true, Action: "accept", Src: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}, Apps: []string{"all"}},
		{Enabled: false, Action: "drop", Apps: []string{"all"}},
		{Enabled: true, Name: "影音", Action: "drop", Apps: []string{"cat:video"}, Domains: []string{"*.Bad.example", "news.example/Games"}},
	}})
	for _, c := range []struct {
		src   netip.Addr
		r     Result
		block bool
	}{
		{kids, Result{Proto: "tls", Host: "www.youtube.com"}, true},
		{boss, Result{Proto: "tls", Host: "www.youtube.com"}, false},
		{kids, Result{Proto: "tls", Host: "a.bad.example"}, true},
		{kids, Result{Proto: "tls", Host: "notbad.example"}, false},
		{kids, Result{Proto: "tls", Host: "news.example"}, false},
		{kids, Result{Proto: "tls", Host: "news.example", Path: "//x/../games/1"}, true},
		{kids, Result{Proto: "tls", Host: "news.example", Path: "/gamesroom"}, false},
		{kids, Result{Proto: "ssh"}, false},
		{boss, Result{Proto: "quic"}, true},
	} {
		if d := e.Decide(c.src, c.r); d.Block != c.block {
			t.Errorf("%v %+v：%+v", c.src, c.r, d)
		}
	}
}

// tcpPacket 組出一個 IPv4 TCP 封包。
func tcpPacket(src, dst string, seq uint32, data []byte) platform.QueuedPacket {
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	b := make([]byte, 40, 40+len(data))
	b[0], b[9] = 0x45, 6
	binary.BigEndian.PutUint16(b[2:], uint16(40+len(data)))
	copy(b[12:], s.Addr().AsSlice())
	copy(b[16:], d.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[20:], s.Port())
	binary.BigEndian.PutUint16(b[22:], d.Port())
	binary.BigEndian.PutUint32(b[24:], seq)
	b[32], b[33] = 0x50, 0x10
	return platform.QueuedPacket{Data: append(b, data...)}
}

// TestTracker 確認切碎、亂序、重送與序號繞回的連線仍能辨識，且不留下狀態。
func TestTracker(t *testing.T) {
	const c, s = "10.0.0.2:40000", "203.0.113.1:443"
	e := newTestEngine(t, policy.AppPolicy{Enabled: true, Rules: []policy.AppRule{{Enabled: true, Action: "drop", Apps: []string{"youtube"}}}})
	hello := clientHello(t, "www.youtube.com")
	for round := range 200 {
		tr := newTracker(e)
		base := uint32(0xffffff00) + uint32(round)
		tr.handle(tcpPacket(c, s, base, nil)) // 三向交握的 ACK
		type seg struct{ off, end int }
		var segs []seg
		for off := 0; off < len(hello); {
			end := min(len(hello), off+1+rand.IntN(len(hello)/3))
			segs = append(segs, seg{off, end})
			off = end
		}
		segs = append(segs, segs[rand.IntN(len(segs))])
		rand.Shuffle(len(segs), func(i, j int) { segs[i], segs[j] = segs[j], segs[i] })
		var last platform.Verdict
		for _, x := range segs {
			if last = tr.handle(tcpPacket(c, s, base+uint32(x.off), hello[x.off:x.end])); last != platform.VerdictMore {
				break
			}
		}
		if len(segs) <= maxOutOfOrder && (last != platform.VerdictBlock || len(tr.flows) != 0 || tr.bytes != 0) {
			t.Fatalf("第 %d 輪：判定 %v，剩餘 %d 條、%d 位元組，%v", round, last, len(tr.flows), tr.bytes, segs)
		}
	}
	tr := newTracker(e)
	for i := range maxFlows + 100 {
		tr.handle(tcpPacket(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 1).String(), s, 1, []byte("GET / HTTP/1.1\r\nX: "+strings.Repeat("a", 1000))))
	}
	if len(tr.flows) > maxFlows || tr.bytes > maxFlowBytes+maxInspect {
		t.Fatal("追蹤狀態沒有上限", len(tr.flows), tr.bytes)
	}
	if v := tr.handle(platform.QueuedPacket{Data: []byte{0x45, 0}}); v != platform.VerdictBlock {
		t.Fatal("異常封包應封鎖")
	}
}

// FuzzInputs 確認任意內容都不會造成當機。
func FuzzInputs(f *testing.F) {
	f.Add(clientHello(f, "a.example"), []byte("SSH-2.0"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), []byte("220 x"))
	f.Add([]byte{0, 20, 1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}, []byte{0xff, 0xfd, 1, 1, 1})
	f.Add(tcpPacket("1.1.1.1:1", "2.2.2.2:2", 5, []byte("abc")).Data, []byte{})
	e := newTestEngine(f, policy.AppPolicy{Enabled: true, Rules: []policy.AppRule{{Enabled: true, Action: "drop", Domains: []string{"a.example/x"}}}})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		if r, _ := classifyTCP(a, b, 443); r.Host != CleanHost(r.Host) {
			t.Fatal("主機名稱必須已正規化")
		}
		if _, ok := appIndex[classifyUDP(a, 53).Proto]; !ok {
			t.Fatal("不存在的協定代號")
		}
		tr := newTracker(e)
		tr.handle(platform.QueuedPacket{Data: a})
		tr.handle(platform.QueuedPacket{Data: b})
		ParseLists(a, Lists())
	})
}

// BenchmarkDecide 量測辨識並判定一條 TLS 連線的時間。
func BenchmarkDecide(b *testing.B) {
	hello := clientHello(b, "r3---sn-abc.googlevideo.com", "h2")
	e := newTestEngine(b, policy.AppPolicy{Enabled: true, Rules: []policy.AppRule{{Enabled: true, Action: "drop", Apps: []string{"cat:adult"}}}})
	tr, pkt := newTracker(e), tcpPacket("10.0.0.2:40000", "203.0.113.1:443", 1, bytes.Clone(hello))
	b.ReportAllocs()
	for b.Loop() {
		if tr.handle(pkt) != platform.VerdictAllow {
			b.Fatal("應放行")
		}
	}
}

// TestForceDNS 確認強制 DNS 找得出各種改用外部 DNS 的連線，且不影響範圍外、例外與一般連線。
func TestForceDNS(t *testing.T) {
	e := newTestEngine(t, policy.AppPolicy{Enabled: true, Rules: []policy.AppRule{{Enabled: true, Action: "accept", Apps: []string{"all"}}}})
	pfx := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	p := policy.Policy{Default: "accept", DNS: policy.DNSPolicy{Enabled: true, Src: pfx("10.0.0.0/8"), ExemptSrc: pfx("10.0.0.53/32"), ExemptDst: pfx("192.0.2.53/32")}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	e.SetResolverHosts([]string{"my-doh.example"})
	in, out, dst := netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.1")
	if e.DecideFlow(in, dst, Result{Proto: "dns"}).Block {
		t.Fatal("未啟用時不應封鎖")
	}
	e.SetDNS(p.DNS)
	for _, c := range []struct {
		src, dst netip.Addr
		r        Result
		block    bool
	}{
		{in, dst, Result{Proto: "dns"}, true}, // 即使有放行所有應用的規則也要封鎖
		{in, dst, Result{Proto: "tls", Host: "dns.google"}, true},
		{in, dst, Result{Proto: "tls", Host: "my-doh.example"}, true},
		{in, dst, Result{Proto: "tls", Host: "www.my-doh.example"}, false},
		{in, dst, Result{Proto: "doh", Host: "www.example.com"}, true},
		{in, dst, Result{Proto: "tls", Host: "www.example.com"}, false},
		{out, dst, Result{Proto: "dns"}, false},
		{netip.MustParseAddr("10.0.0.53"), dst, Result{Proto: "dns"}, false},
		{in, netip.MustParseAddr("192.0.2.53"), Result{Proto: "dns"}, false},
	} {
		if d := e.DecideFlow(c.src, c.dst, c.r); d.Block != c.block {
			t.Errorf("%v→%v %+v：%v", c.src, c.dst, c.r, d.Block)
		}
	}
	e.SetDNS(policy.DNSPolicy{})
	if e.ForcesDNS(in, dst) {
		t.Fatal("停用後不應再管制")
	}
}

// TestDNSContent 確認由內容辨識 DNS 時夠嚴格，不會把其他協定當成 DNS。
func TestDNSContent(t *testing.T) {
	q := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x07example\x03com\x00\x00\x01\x00\x01"...)
	edns := append(append([]byte{}, q...), 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0)
	edns[11] = 1
	if !isQuery(q) || !isQuery(edns) || classifyUDP(q, 5300).Proto != "dns" || !IsDNSStream(append([]byte{0, byte(len(q))}, q...)) {
		t.Fatal("應辨識為 DNS")
	}
	reply := append([]byte{}, q...)
	reply[2] |= 0x80
	for _, b := range [][]byte{nil, q[:20], append(append([]byte{}, q...), 0), reply, []byte("hello, this is not dns at all"), make([]byte, 64)} {
		if isQuery(b) || IsDNSStream(b) {
			t.Errorf("%x 不應辨識為 DNS", b)
		}
	}
	for path, want := range map[string]bool{
		"/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(q): true, "/x?dns=8.8.8.8": false, "/search?q=dns": false,
	} {
		r, _ := http.NewRequest("GET", "https://a.example"+path, nil)
		if IsDoHRequest(r) != want {
			t.Error(path)
		}
	}
	h, err := ResolverHosts()
	if err != nil || len(h) < 50 || h["cloudflare-dns.com"] {
		t.Fatal(len(h), err)
	}
}

// FuzzIsQuery 確認任意內容都不會造成當機。
func FuzzIsQuery(f *testing.F) {
	f.Add([]byte("\x00\x1d\x01\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"))
	f.Fuzz(func(_ *testing.T, b []byte) { isQuery(b); IsDNSStream(b); classifyUDP(b, 9) })
}
