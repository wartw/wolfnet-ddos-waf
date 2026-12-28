package syslogd

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/scrub"
)

// TestParse 確認常見格式的主機、程式與內容都能正確取出。
func TestParse(t *testing.T) {
	for in, want := range map[string]Message{
		"<38>Dec 27 16:00:01 web01 sshd[123]: Failed password for root from 192.0.2.1 port 22 ssh2": {Host: "web01", App: "sshd", Severity: 6, Text: "Failed password for root from 192.0.2.1 port 22 ssh2"},
		"<38>2026-12-27T16:00:01.123456+08:00 web01 sshd[1]: hi":                                    {Host: "web01", App: "sshd", Severity: 6, Text: "hi"},
		"<165>1 2026-12-27T16:00:01Z web01 app 9 ID47 [x@1 a=\"b]\\\"c\"][y@1] \ufeffhello world":   {Host: "web01", App: "app", Severity: 5, Text: `hello world [x@1 a="b]\"c"][y@1]`},
		"<165>1 - - - - - -":                                  {Severity: 5},
		"<165>1 2026-12-27T16:00:01Z h a - - [broken":         {Host: "h", App: "a", Severity: 5, Text: "[broken"},
		"<189>date=2026-12-27 devname=\"FG\" logid=\"1\"":     {Severity: 5, Text: "date=2026-12-27 devname=\"FG\" logid=\"1\""},
		"<166>Dec 27 2026 16:00:01: %ASA-6-106015: Deny":      {Severity: 6, Text: "%ASA-6-106015: Deny"},
		"<166>Dec 27 2026 16:00:01 fw1 : %ASA-6-106015: Deny": {Host: "fw1", Severity: 6, Text: ": %ASA-6-106015: Deny"},
		"no header":                {Severity: 5, Text: "no header"},
		"<999>x":                   {Severity: 5, Text: "<999>x"},
		"<13>a\x1b[31mb\x00\u202e": {Severity: 5, Text: "a [31mb"},
		"":                         {Severity: 5},
		"<":                        {Severity: 5, Text: "<"},
	} {
		got := parse([]byte(in))
		got.sd = "" // 另由 TestADEvents 檢查
		if got != want {
			t.Errorf("%q\n得到 %+v\n應為 %+v", in, got, want)
		}
	}
}

// TestDetect 確認各種設備的攻擊紀錄能辨識出正確來源，而且無法用自選文字嫁禍給別人。
func TestDetect(t *testing.T) {
	ssh := "<38>Dec 27 16:00:01 h sshd[1]: "
	forti := `<189>date=2026-12-27 time=16:00:00 devname="FG" devid="F" logid="0419016384" `
	for _, c := range []struct{ in, kind, src, target string }{
		{ssh + "Failed password for root from 198.51.100.7 port 22 ssh2", core.KindHostLogin, "198.51.100.7/32", "root"},
		{ssh + "Failed password for invalid user bob from 198.51.100.7 port 22 ssh2", "", "", ""},
		{ssh + "Invalid user bob from 2001:db8::7 port 5555", core.KindHostLogin, "2001:db8::/64", "bob"},
		{ssh + "Invalid user x from 8.8.8.8 port 22 from 198.51.100.7 port 5555", core.KindHostLogin, "198.51.100.7/32", "x from 8.8.8.8 port 22"},
		{ssh + "Accepted publickey for ops from 198.51.100.7 port 22 ssh2: ED25519 SHA256:abc", core.KindLoginOK, "198.51.100.7/32", "ops"},
		{ssh + "Connection closed by 198.51.100.7", "", "", ""},
		{forti + `type="utm" subtype="ips" severity="critical" srcip=198.51.100.7 dstip=10.0.0.5 action="dropped" attack="Log4j.RCE"`, core.KindDeviceIDS, "198.51.100.7/32", "10.0.0.5"},
		{forti + `type="event" subtype="system" user="x" srcip=8.8.8.8 a="" srcip=198.51.100.7 action="login" status="failed"`, "", "", ""},
		{forti + `type="event" subtype="system" user="admin" srcip=198.51.100.7 action="login" status="failed"`, core.KindHostLogin, "198.51.100.7/32", "admin"},
		{forti + `type="traffic" subtype="local" srcip=198.51.100.7 action="deny"`, core.KindDeviceDeny, "198.51.100.7/32", ""},
		{"<13>CEF:0|V|P|1|100|SQL \\| Injection|9|src=198.51.100.7 dst=10.0.0.5 request=http://x/?a=1 b=2 act=blocked", core.KindDeviceIDS, "198.51.100.7/32", "10.0.0.5"},
		{"<13>CEF:0|V|P|1|100|x|9|src=198.51.100.7 request=/ src=8.8.8.8", "", "", ""},
		{"<13>CEF:0|V|P|1|100|x|2|src=198.51.100.7", "", "", ""},
		{"<164>Dec 27 2026 16:00:01: %ASA-4-106023: Deny tcp src outside:198.51.100.7/1234 dst inside:10.0.0.5/22 by access-group \"a\"", core.KindDeviceDeny, "198.51.100.7/32", ""},
		{"<166>Dec 27 2026 16:00:01: %ASA-6-605004: Login denied from 198.51.100.7/1234 to outside:192.0.2.1/ssh for user \"root\"", core.KindHostLogin, "198.51.100.7/32", "root"},
		{"<4>Dec 27 16:00:01 h kernel: [ 12.5] [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=198.51.100.7 DST=10.0.0.5 LEN=40", core.KindDeviceDeny, "198.51.100.7/32", ""},
		{"<4>Dec 27 16:00:01 h kernel: ACCEPT IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.0.5", "", "", ""},
		{ssh + "Failed password for root from 127.0.0.1 port 22 ssh2", "", "", ""},
	} {
		f, ok := detect(parse([]byte(c.in)))
		if c.kind == "" {
			if ok {
				t.Errorf("不應辨識：%s\n%+v", c.in, f)
			}
			continue
		}
		if !ok || f.Kind != c.kind || f.Source.String() != c.src || f.Target != c.target {
			t.Errorf("%s\n得到 %v %q %v %q", c.in, ok, f.Kind, f.Source, f.Target)
		}
	}
}

// TestFrame 確認兩種切分方式都正確，且過長的內容不會影響下一則。
func TestFrame(t *testing.T) {
	rd := bufio.NewReaderSize(strings.NewReader("5 hello<1>a\n12 角b\n123456 x\n"+strings.Repeat("z", 3*maxFrame)+"\nend"), maxFrame)
	var got []string
	for {
		b, err := frame(rd)
		if len(b) > 0 {
			got = append(got, strings.TrimSpace(string(b[:min(len(b), 12)])))
		}
		if err != nil {
			break
		}
	}
	if len(got) < 2 || got[0] != "hello" || got[1] != "<1>a" || got[len(got)-1] != "end" {
		t.Fatalf("%q", got)
	}
	if _, err := frame(bufio.NewReader(strings.NewReader("99999 x"))); err == nil {
		t.Fatal("過長的訊息應拒絕")
	}
}

// guardStub 記錄收到的訊號。
type guardStub struct {
	mu   sync.Mutex
	list []scrub.Signal
}

// Report 記錄訊號。
func (g *guardStub) Report(_ context.Context, s scrub.Signal) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.list = append(g.list, s)
}

// count 回傳訊號數。
func (g *guardStub) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.list)
}

// freePort 找一個可用的連接埠。
func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// waitFor 等待條件成立。
func waitFor(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for range 300 {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("逾時：" + what)
}

// TestReceive 以真正的 UDP、TCP、TLS 連線確認接收、保存、搜尋與計分；UDP 預設不可計分。
func TestReceive(t *testing.T) {
	yes := true
	g := &guardStub{}
	cfg := config.Syslog{UDP: freePort(t), TCP: freePort(t), TLS: freePort(t), Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, QuotaMB: 50, Score: &yes}
	dir := t.TempDir()
	s, err := New(cfg, dir, g, core.NewEvents(10), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	line := func(ip string) string {
		return "<38>Dec 27 16:00:01 web01 sshd[1]: Failed password for root from " + ip + " port 22 ssh2"
	}
	var c net.Conn
	waitFor(t, "TCP", func() bool { c, err = net.Dial("tcp", cfg.TCP); return err == nil })
	l := line("198.51.100.1")
	fmt.Fprintf(c, "%d %s%s\n", len(l), l, line("198.51.100.2"))
	tc, err := tls.Dial("tcp", cfg.TLS, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(tc, line("198.51.100.3"))
	fmt.Fprintln(tc, line("10.1.1.1")) // 內部來源不計分
	u, _ := net.Dial("udp", cfg.UDP)
	fmt.Fprint(u, line("198.51.100.4"))
	waitFor(t, "五則日誌", func() bool { return s.received.Load() == 5 && len(s.queue) == 0 })
	waitFor(t, "三個訊號", func() bool { return g.count() == 3 })
	waitFor(t, "寫入磁碟", func() bool {
		r, err := s.Search(ctx, Query{Text: "FAILED", Severity: 7})
		return err == nil && len(r.Messages) == 5 && !r.Partial
	})
	r, _ := s.Search(ctx, Query{Text: "198.51.100.4", Sender: "WEB01", Severity: 7})
	if len(r.Messages) != 1 || r.Messages[0].From != "127.0.0.1" {
		t.Fatal("搜尋結果不正確", r)
	}
	if st := s.Status(); len(st.Senders) != 1 || st.Senders[0].Count != 5 || st.Senders[0].Hits != 5 || st.Finger == "" {
		t.Fatalf("%+v", st)
	}
	fmt.Fprintln(c, line("198.51.100.9"))
	waitFor(t, "最後一則", func() bool { return s.received.Load() == 6 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Search(context.Background(), Query{Severity: 7}); len(r.Messages) != 6 || !strings.Contains(r.Messages[0].Text, "100.9") {
		t.Fatal("停止前收到的日誌應全部保存，且由新到舊", len(r.Messages))
	}
}

// TestRefuse 確認不在允許清單的來源無法送入日誌。
func TestRefuse(t *testing.T) {
	no := false
	cfg := config.Syslog{UDP: freePort(t), TCP: freePort(t), Allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, QuotaMB: 50, Score: &no}
	s, err := New(cfg, t.TempDir(), &guardStub{}, core.NewEvents(10), nil)
	if err != nil {
		t.Fatal(err)
	}
	go s.Run(t.Context())
	waitFor(t, "拒絕", func() bool {
		if c, err := net.Dial("tcp", cfg.TCP); err == nil {
			fmt.Fprintln(c, "x")
			c.Close()
		}
		if u, err := net.Dial("udp", cfg.UDP); err == nil {
			fmt.Fprint(u, "x")
			u.Close()
		}
		return s.refused.Load() > 3
	})
	if s.received.Load() != 0 {
		t.Fatal("不應收到任何日誌")
	}
}

// TestQuota 確認超過空間上限時刪除最舊的檔案。
func TestQuota(t *testing.T) {
	s := store{dir: t.TempDir(), quota: 40 << 10}
	now := time.Now()
	for i := range 400 {
		now = now.Add(time.Minute)
		var noise strings.Builder
		for j := range 40 {
			fmt.Fprintf(&noise, "%x", uint64(i*1000+j)*0x9E3779B97F4A7C15)
		}
		if err := s.write(Message{Time: now, Text: noise.String()}); err != nil {
			t.Fatal(err)
		}
		if err := s.flush(now); err != nil {
			t.Fatal(err)
		}
	}
	s.close()
	r, err := s.search(context.Background(), Query{Severity: 7})
	if err != nil || len(r.Messages) < 20 || len(r.Messages) > 200 || !r.Messages[0].Time.Equal(now) {
		t.Fatal("應保留最新的部分", len(r.Messages), err)
	}
}

// FuzzMessage 確認任何內容都不會造成當機，且結果符合長度限制。
func FuzzMessage(f *testing.F) {
	for _, s := range []string{"<13>CEF:0|a|b|c|d|e|9|src=1.2.3.4 x=\\", `<13>devname= logid= a="\`, "<1>1 a b c d e [x \"\\", "<34>Oct 11 22:14:15 h sshd[: x", "<4>kernel: DROP IN= SRC=::1 ", `<13>{"EventID":4732,"MemberName":"CN=a\\"}`, "<1>EventID=4771 Status=0x18 TargetUserName=a@b IpAddress=1.2.3.4", "12 abc"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m := parse(b)
		if len(m.Text) > maxText || len(m.Host) > 255 || len(m.App) > 100 || strings.ContainsAny(m.Text, "\x00\x1b\n") {
			t.Fatalf("%+v", m)
		}
		if x, ok := detect(m); ok && !x.Source.IsValid() {
			t.Fatal("來源不合法")
		}
		newADTracker(nil).handle(m)
		rd := bufio.NewReaderSize(strings.NewReader(string(b)), 64)
		for range 100 {
			if _, err := frame(rd); err != nil {
				break
			}
		}
	})
}

// BenchmarkMessage 量測每則日誌的處理成本。
func BenchmarkMessage(b *testing.B) {
	in := []byte("<38>Dec 27 16:00:01 h sshd[1]: Failed password for root from 198.51.100.7 port 22 ssh2")
	s := store{dir: b.TempDir(), quota: 1 << 30}
	defer s.close()
	for b.Loop() {
		m := parse(in)
		m.Time = time.Now()
		detect(m)
		if err := s.write(m); err != nil {
			b.Fatal(err)
		}
	}
}
