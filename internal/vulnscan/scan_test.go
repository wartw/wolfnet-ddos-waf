package vulnscan

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"scrubd/internal/config"
	"scrubd/internal/core"
)

// serve 在本機開一個 TCP 服務，每個連線交給 fn。
func serve(t *testing.T, fn func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				fn(c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// newProber 建立連到本機的探測器。
func newProber() *prober {
	d := net.Dialer{Timeout: time.Second}
	return &prober{addr: netip.MustParseAddr("127.0.0.1"), now: time.Now(), community: []string{"public", "private"}, defaults: 2,
		dial: func(ctx context.Context, n string, ap netip.AddrPort) (net.Conn, error) {
			return d.DialContext(ctx, n, ap.String())
		}}
}

// ids 列出弱點編號。
func ids(s Service) []string {
	var out []string
	for _, f := range s.Issues {
		out = append(out, f.ID)
	}
	return out
}

// TestServices 以模擬的服務確認辨識結果與危險設定。
func TestServices(t *testing.T) {
	say := func(s string) func(net.Conn) {
		return func(c net.Conn) { io.WriteString(c, s); io.Copy(io.Discard, c) }
	}
	reply := func(s string) func(net.Conn) {
		return func(c net.Conn) { c.Read(make([]byte, 4096)); io.WriteString(c, s) }
	}
	for _, c := range []struct {
		name    string
		fn      func(net.Conn)
		service string
		product string
		issues  string
	}{
		{"telnet", say("\xff\xfd\x18\xff\xfd\x20login: "), "telnet", "", "telnet"},
		{"ssh1", say("SSH-1.99-Cisco-1.25\r\n"), "ssh", "Cisco SSH ", "ssh1"},
		{"dropbear", say("SSH-2.0-dropbear_2019.78\r\n"), "ssh", "Dropbear SSH 2019.78", ""},
		{"ubuntu ssh", say("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"), "ssh", "OpenSSH 8.2p1 發行版", ""},
		{"proftpd", func(c net.Conn) {
			io.WriteString(c, "220 ProFTPD 1.3.5 Server ready.\r\n")
			c.Read(make([]byte, 100))
			io.WriteString(c, "230 ok\r\n")
			c.Read(make([]byte, 100))
			io.WriteString(c, "500 no\r\n")
		}, "ftp", "ProFTPD 1.3.5", "ftp-anonymous ftp"},
		{"exim", say("220 mx.example ESMTP Exim 4.90 Mon\r\n"), "smtp", "Exim 4.90", ""},
		{"mysql", say("\x4a\x00\x00\x00\x0a5.7.29-log\x00abcdef"), "mysql", "MySQL 5.7.29", ""},
		{"mariadb", say("\x4a\x00\x00\x00\x0a5.5.5-10.3.22-MariaDB-1\x00abcdef"), "mysql", "MariaDB 10.3.22", ""},
		{"vnc", func(c net.Conn) {
			io.WriteString(c, "RFB 003.008\n")
			c.Read(make([]byte, 12))
			c.Write([]byte{2, 1, 2})
		}, "vnc", "", "vnc-open"},
		{"vnc 有密碼", func(c net.Conn) { io.WriteString(c, "RFB 003.008\n"); c.Read(make([]byte, 12)); c.Write([]byte{1, 2}) }, "vnc", "", ""},
		{"redis", reply("-ERR unknown command 'GET'\r\nredis_version:6.0.5\r\nos:x\r\n"), "redis", "Redis 6.0.5", "redis-open"},
		{"http 登入", reply("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/7.4.3\r\nConnection: close\r\n\r\n<title>Login\x1b[31m</title><input name=p type=\"password\">"), "http", "nginx 1.18.0,PHP 7.4.3", "http-login"},
		{"沒有反應", func(c net.Conn) {}, "unknown", "", ""},
		{"超長亂碼", say(strings.Repeat("\x00\xfe\xff\xfa", 5000)), "unknown", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newProber().service(context.Background(), serve(t, c.fn))
			var ps []string
			for _, p := range s.Products {
				x := p.Name + " " + p.Version
				if p.Distro {
					x += " 發行版"
				}
				ps = append(ps, x)
			}
			if s.Name != c.service || strings.Join(ps, ",") != c.product || strings.Join(ids(s), " ") != c.issues {
				t.Errorf("得到 %q %q %q", s.Name, ps, ids(s))
			}
			if strings.ContainsAny(s.Banner, "\x1b\x00\n") || len([]rune(s.Banner)) > maxBanner+1 {
				t.Errorf("說明沒有清理：%q", s.Banner)
			}
		})
	}
}

// TestTLS 確認舊版協定、弱憑證，以及不會跟隨到其他主機的重新導向。
func TestTLS(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("不可連到其他位址") }))
	defer other.Close()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) }))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	p := newProber()
	if s := p.service(context.Background(), port); s.Name != "https" || !s.TLS || !slices.Contains(ids(s), "tls-old") {
		t.Errorf("%+v %v", s, ids(s))
	}
	p.now = time.Date(2199, 1, 1, 0, 0, 0, 0, time.UTC)
	if s := p.service(context.Background(), port); !slices.Contains(ids(s), "cert-expired") {
		t.Errorf("應回報憑證過期：%v", ids(s))
	}
}

// TestSNMP 確認編碼、解析與各廠牌版本，並以損壞的回應確認不會當機。
func TestSNMP(t *testing.T) {
	q := snmpGet("public", 300, oidDescr, oidForti)
	body, _, _ := want(q, 0x30)
	_, body, _ = want(body, 2)
	name, body, _ := want(body, 4)
	pdu, _, err := want(body, 0xa0)
	if err != nil || string(name) != "public" {
		t.Fatal(err)
	}
	// 由查詢組出回應：把空值換成文字。
	null := string(tlv(6, encodeOID(oidDescr))) + "\x05\x00"
	val := func(o, v string) []byte { return tlv(0x30, append(tlv(6, encodeOID(o)), tlv(4, []byte(v))...)) }
	if !strings.Contains(string(pdu), null) {
		t.Fatal("查詢內容不正確")
	}
	binds := append(val(oidDescr, "Fortinet\x00\x1b"), val(oidForti, "v7.0.5,build0304,220208 (GA.F)")...)
	rp := append(tlv(2, []byte{1, 44}), 2, 1, 0, 2, 1, 0)
	resp := tlv(0x30, append(append([]byte{2, 1, 1}, tlv(4, []byte("public"))...), tlv(0xa2, append(rp, tlv(0x30, binds)...))...))
	vs, err := parseSNMP(resp, 300, 2)
	if err != nil || vs[0] != "Fortinet" || versionRE.FindString(vs[1]) != "7.0.5" {
		t.Fatal(vs, err)
	}
	if _, err := parseSNMP(resp, 301, 2); err == nil {
		t.Error("編號不符必須拒絕")
	}
	for i := range resp {
		parseSNMP(resp[:i], 300, 2)
		x := slices.Clone(resp)
		x[i] ^= 0xff
		parseSNMP(x, 300, 2)
	}
	for text, want := range map[string]string{
		"Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)":             "Cisco IOS 15.2(7)E3",
		"Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)": "Cisco IOS XE 17.3.4",
		"Juniper Networks, Inc. ex2300-24t internet router, kernel JUNOS 20.4R3-S2.6, Build date":                           "Juniper Junos 20.4R3-S2.6",
		"Cisco Adaptive Security Appliance Version 9.8(4)15":                                                                "Cisco ASA 9.8(4)15",
	} {
		ps := identify("snmp", text)
		if len(ps) != 1 || ps[0].Name+" "+ps[0].Version != want {
			t.Errorf("%s：得到 %+v", want, ps)
		}
	}
}

// TestAddresses 確認排除、去除重複與位址上限。
func TestAddresses(t *testing.T) {
	ps := func(s ...string) (out []netip.Prefix) {
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	if n := len(addresses(ps("10.0.0.0/24", "10.0.0.0/25"), ps("10.0.0.8/29"))); n != 246 {
		t.Error(n)
	}
	if n := len(addresses(ps("10.0.0.5/32", "10.0.0.6/31", "fd00::/126", "255.255.255.255/32"), nil)); n != 8 {
		t.Error(n)
	}
	if size(netip.MustParsePrefix("::/0")) <= MaxAddresses || size(netip.MustParsePrefix("10.0.0.0/16")) != 65536 {
		t.Error("位址數計算錯誤")
	}
}

// watcher 記錄收到的事件。
type watcher struct{ got []core.Incident }

// OnEvent 不需處理。
func (w *watcher) OnEvent(core.Event) {}

// OnIncident 記錄事件。
func (w *watcher) OnIncident(i core.Incident) { w.got = append(w.got, i) }

// TestScanner 走完整個流程：範圍限制、比較前後結果、接受、重新啟動後的狀態，以及新漏洞的重新比對。
func TestScanner(t *testing.T) {
	dir := t.TempDir()
	ev, w := core.NewEvents(50), &watcher{}
	ev.Observe(w)
	cfg := config.VulnScan{Targets: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/30")}, Rate: 1000}
	kev := map[string]bool{}
	open := func() *Scanner {
		s, err := New(cfg, dir, ev, http.DefaultClient, func(c string) bool { return kev[c] })
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	for _, bad := range []string{"10.0.0.1/32", "127.0.0.0/29", "0.0.0.0/0", "::ffff:10.0.0.1/128"} {
		if err := s.Start([]netip.Prefix{netip.MustParsePrefix(bad)}, false, "x"); err == nil {
			t.Error("不可掃描", bad)
		}
	}
	a := netip.MustParseAddr("127.0.0.1")
	mk := func(issues ...Finding) *Host {
		v := Service{Port: 22, Proto: "tcp", Name: "ssh", Products: []Product{{ID: "fortios", Name: "FortiOS", Version: "7.0.5"}}}
		for _, f := range issues {
			v.add(f)
		}
		far := Service{Port: 60000, Proto: "tcp", Name: "redis"}
		far.add(fRedis)
		return &Host{Addr: a, Services: []Service{v, far}, Findings: []Finding{}}
	}
	added, _ := s.apply(a, mk(fTelnet), true)
	if len(added) != 2 {
		t.Fatal("應有兩項新弱點", len(added))
	}
	s.report(added)
	if len(w.got) != 2 || w.got[0].Kind != core.KindVuln || w.got[0].Severity != 1 {
		t.Errorf("%+v", w.got)
	}
	// 快速掃描沒檢查 60000，不可視為已修復；Telnet 真的關閉了。
	quick := mk()
	quick.Services = quick.Services[:1]
	if added, gone := s.apply(a, quick, false); len(added) != 0 || gone != 1 || len(s.st.Hosts["127.0.0.1"].Findings) != 1 {
		t.Error(added, gone)
	}
	// 設備暫時拒絕檢查時，先前確認的弱點不可消失，也不可重複。
	busy := mk()
	busy.Services[1].Issues, busy.Services[1].Unsure = nil, true
	if added, gone := s.apply(a, busy, true); len(added) != 0 || gone != 0 || len(s.st.Hosts["127.0.0.1"].Findings) != 1 {
		t.Error(added, gone)
	}
	// 新的漏洞資料出現後，不必重新掃描就能發現，而且只提醒一次。
	s.db.install(saved{Entries: map[string]*Entry{"CVE-2022-40684": {ID: "CVE-2022-40684", Score: 9.8, Affected: map[string][]Range{"fortios": {{From: "7.0.0", To: "7.0.7", ToEx: true}}}}}})
	w.got = nil
	s.rematch()
	s.rematch()
	if len(w.got) != 1 || w.got[0].Rule != "cve-fortios" {
		t.Errorf("%+v", w.got)
	}
	// 開始遭到利用時升級並再次提醒。
	kev["CVE-2022-40684"] = true
	s.rematch()
	if len(w.got) != 2 || w.got[1].Severity != 1 {
		t.Errorf("%+v", w.got)
	}
	k := Key(a, Finding{ID: "cve-fortios", Port: 22, Proto: "tcp"})
	if s.SetAccept(k, "", "admin", 30) == nil || s.SetAccept("x", "原因", "admin", 30) == nil {
		t.Error("必須有原因與存在的弱點")
	}
	if err := s.SetAccept(k, "已限制來源", "admin", 30); err != nil {
		t.Fatal(err)
	}
	s.apply(a, nil, false)
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	s = open()
	v := s.View()
	if len(v.Findings) != 2 || v.Counts[Critical] != 1 || !v.Hosts[0].Offline || len(s.Open()) != 1 {
		t.Errorf("%+v", v)
	}
	if _, err := s.CSV(); err != nil {
		t.Error(err)
	}
	// 從設定檔移除網段後不再列出。
	cfg.Targets = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	if v := open().View(); len(v.Hosts) != 0 {
		t.Error("不在範圍內的設備應移除")
	}
}

// TestNext 確認排程時間。
func TestNext(t *testing.T) {
	s := &Scanner{}
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local) // 星期三
	for _, c := range []struct {
		s    Schedule
		want time.Time
	}{
		{Schedule{Every: "off"}, time.Time{}},
		{Schedule{Every: "daily", Hour: 11}, now.Add(time.Hour)},
		{Schedule{Every: "daily", Hour: 10}, now.AddDate(0, 0, 1)},
		{Schedule{Every: "weekly", Weekday: 3, Hour: 10}, now.AddDate(0, 0, 7)},
		{Schedule{Every: "weekly", Weekday: 0, Hour: 10}, now.AddDate(0, 0, 4)},
		{Schedule{Every: "monthly", Day: 1, Hour: 10}, time.Date(2027, 1, 1, 10, 0, 0, 0, time.Local)},
	} {
		s.st.Schedule = c.s
		if got := s.next(now); !got.Equal(c.want) {
			t.Errorf("%+v：%v", c.s, got)
		}
	}
}

// FuzzProbe 以任意內容確認解析函式不會當機。
func FuzzProbe(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x20\x04\x14"))
	f.Fuzz(func(t *testing.T, b []byte) {
		sshAlgorithms(b)
		telnetText(b)
		parseSNMP(b, 300, 6)
		field(b, "a")
		identify("page", string(b))
		dnsProduct(string(b))
		splitCPE(string(b))
		compareVersions(string(b), "1.2b")
	})
}
