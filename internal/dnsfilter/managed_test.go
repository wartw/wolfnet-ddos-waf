package dnsfilter

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"scrubd/internal/adguard"
	"scrubd/internal/core"
)

// answer 是測試用的上游 DNS，任何 A 查詢都回答 192.0.2.1。
func answer(t *testing.T) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			if q := m.Questions[0]; q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
			}
			if out, err := m.Pack(); err == nil {
				c.WriteTo(out, from)
			}
		}
	}()
	return c.LocalAddr().String()
}

// TestManaged 以真正的 AdGuard Home 走過每一項操作，並用 DNS 查詢確認真的有效。
// 以環境變數 SCRUBD_AGH_BUNDLE 指定放有官方壓縮檔的目錄；沒有指定時略過。
func TestManaged(t *testing.T) {
	bundle := os.Getenv("SCRUBD_AGH_BUNDLE")
	if bundle == "" {
		t.Skip("沒有設定 SCRUBD_AGH_BUNDLE")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	sock := filepath.Join(dir, "s")
	done := make(chan struct{}, 2)
	go func() {
		if err := adguard.Run(ctx, adguard.Options{Dir: dir, Socket: sock, Bundled: bundle, Port: port, UID: os.Getuid()}); err != nil {
			t.Error(err)
		}
		done <- struct{}{}
	}()
	defer func() { cancel(); <-done; <-done }()
	c := NewManaged(adguard.NewLink(sock), core.NewEvents(100), func() Scope { return Scope{Listen: []string{}, Allow: []string{"127.0.0.0/8"}} }, func() {})
	c.cfg.Interval, c.cfg.DNSPort = 200*time.Millisecond, port
	go func() { c.Run(ctx); done <- struct{}{} }()
	// must 要求操作成功。
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for end := time.Now().Add(10 * time.Second); c.Service(ctx).Phase != adguard.Off; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("服務沒有回應")
		}
	}
	if c.Ready(ctx) == nil {
		t.Fatal("停用時不應允許強制 DNS")
	}
	yes := true
	must(c.Control(ctx, adguard.Change{Enabled: &yes}))
	for end := time.Now().Add(60 * time.Second); c.Service(ctx).Phase != adguard.Running; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%+v", c.Service(ctx))
		}
	}
	u := Upstream{Upstream: []string{answer(t)}, Mode: "load_balance", RateLimit: 500, Cache: false}
	must(u.Check())
	bad := u
	bad.Upstream = []string{"127.0.0.1:1"}
	if err := c.SetUpstream(ctx, bad); err == nil {
		t.Error("連不上的上游不應儲存")
	}
	must(c.SetUpstream(ctx, u))
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}}
	// expect 確認網域的查詢結果；空白代表被封鎖。
	expect := func(what, host, want string) {
		t.Helper()
		got := ""
		if a, err := r.LookupNetIP(ctx, "ip4", host+"."); err == nil && len(a) > 0 && !a[0].IsUnspecified() {
			got = a[0].String()
		}
		if got != want {
			t.Errorf("%s：%s 得到 %q，預期 %q", what, host, got, want)
		}
	}
	const up = "192.0.2.1"
	expect("上游", "www.ok.example", up)
	must(c.SetDomain(ctx, "bad.example", "block"))
	expect("封鎖", "x.bad.example", "")
	must(c.SetRules(ctx, []string{"||adv.example^$dnstype=A"}))
	expect("進階規則", "adv.example", "")
	expect("進階規則保留封鎖", "bad.example", "")
	must(c.SetDomain(ctx, "bad.example", "allow"))
	expect("放行", "bad.example", up)
	must(c.SetDomain(ctx, "bad.example", ""))
	must(c.SetRewrite(ctx, Rewrite{"nas.example", "10.0.0.5"}, true))
	expect("自訂解析", "nas.example", "10.0.0.5")
	must(c.SetRewrite(ctx, Rewrite{"nas.example", "10.0.0.5"}, false))
	expect("移除自訂解析", "nas.example", up)
	must(c.SetServices(ctx, []string{"facebook"}))
	expect("封鎖服務", "www.facebook.com", "")
	if c.SetServices(ctx, []string{"nope"}) == nil {
		t.Error("不存在的服務不應接受")
	}
	must(c.SetDevice(ctx, "", Device{Name: "測試機", IDs: []string{"127.0.0.1"}, OwnBlock: true, Services: []string{"youtube"}, Own: true, Filter: true}))
	expect("裝置：不受整體封鎖", "www.facebook.com", up)
	expect("裝置：自己的封鎖", "www.youtube.com", "")
	must(c.SetDevice(ctx, "測試機", Device{Name: "改名", IDs: []string{"127.0.0.1"}, Own: true}))
	expect("裝置：不過濾", "adv.example", up)
	must(c.SetProtect(ctx, Protect{Safe: true, Search: true}))
	must(c.SetHistory(ctx, History{Enabled: true, Days: 3, Anonymize: true}))
	must(c.SetListHours(ctx, 72))
	s, err := c.Settings(ctx)
	must(err)
	if !slices.Equal(s.DNS.Upstream, u.Upstream) || s.DNS.RateLimit != 500 || !slices.Equal(s.Services, []string{"facebook"}) || len(s.Devices) != 1 || s.Devices[0].Name != "改名" ||
		s.History != (History{true, 3, true}) || s.Hours != 72 || s.Protect != (Protect{Safe: true, Search: true}) || !slices.Equal(s.Rules, []string{"||adv.example^$dnstype=A"}) || len(s.Catalog) < 20 {
		s.Catalog = nil
		t.Errorf("%+v", s)
	}
	for _, f := range s.Block {
		must(c.SetList(ctx, f.Name, f.URL, false, false))
		must(c.RemoveList(ctx, f.URL, false))
	}
	must(c.RemoveDevice(ctx, "改名"))
	qs, err := c.Queries(ctx, "adv.example", false)
	must(err)
	if len(qs) == 0 {
		t.Error("沒有查詢紀錄")
	}
	must(c.ClearHistory(ctx))
	if err := c.Ready(ctx); err == nil || !strings.Contains(err.Error(), "內部網路介面") {
		t.Errorf("只聽本機時不應允許強制 DNS：%v", err)
	}
}

// TestInputs 確認不正確的輸入會被拒絕。
func TestInputs(t *testing.T) {
	for _, u := range []string{"/etc/passwd", "file:///etc/passwd", "http://127.0.0.1/x", "https://[::1]/x", "https://localhost/x", "https://a:b@example.com/", "https://[::ffff:127.0.0.1]/x", ""} {
		if _, err := ListURL(u); err == nil {
			t.Errorf("接受了 %q", u)
		}
	}
	if _, err := ListURL("https://example.com/list.txt"); err != nil {
		t.Error(err)
	}
	for _, r := range []Rewrite{{"a b", "1.1.1.1"}, {"*.example.com", "x y"}, {"", "1.1.1.1"}} {
		if r.Check() == nil {
			t.Errorf("接受了 %+v", r)
		}
	}
	if _, err := CheckRules([]string{markBegin}); err == nil {
		t.Error("接受了強制 DNS 的標記")
	}
	if u := (Upstream{Upstream: []string{"1.1.1.1"}, Bootstrap: []string{"dns.example"}, Mode: "parallel", RateLimit: 20}); u.Check() == nil {
		t.Error("啟動用 DNS 接受了網域")
	}
}
