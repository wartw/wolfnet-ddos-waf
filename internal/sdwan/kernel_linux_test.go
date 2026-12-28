package sdwan

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"

	"scrubd/internal/appctl"
	"scrubd/internal/core"
	"scrubd/internal/wan"
)

// 整合測試需要 root 與隔離的命名空間，才不會更動主機的網路：
//
//	go test -c -o /tmp/sdwan.test ./internal/sdwan
//	sudo unshare -nm sh -c 'mount -t tmpfs t /run; mkdir /run/netns; mount -t sysfs s /sys; SCRUBD_NET_TEST=1 /tmp/sdwan.test -test.v -test.run TestNet'

// TestMain 讓測試執行檔同時擔任測試網路中的伺服器與用戶端。
func TestMain(m *testing.M) {
	switch os.Getenv("SDWAN_HELPER") {
	case "server": // 回報看到的來源位址，然後把收到的每一行原樣送回
		l, err := net.Listen("tcp", ":80")
		if err != nil {
			panic(err)
		}
		for {
			c, err := l.Accept()
			if err != nil {
				panic(err)
			}
			go func() {
				defer c.Close()
				host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
				fmt.Fprintln(c, host)
				io.Copy(c, c)
			}()
		}
	case "dhcp": // 依檔案內容提供位址；用戶端要求其他位址時拒絕
		srv, err := server4.NewServer("eth0", nil, func(c net.PacketConn, _ net.Addr, m *dhcpv4.DHCPv4) {
			b, _ := os.ReadFile(os.Args[1])
			ip := net.ParseIP(strings.TrimSpace(string(b)))
			typ := dhcpv4.MessageTypeOffer
			if m.MessageType() == dhcpv4.MessageTypeRequest {
				typ = dhcpv4.MessageTypeAck
				if want := m.RequestedIPAddress(); want != nil && !want.Equal(ip) || want == nil && !m.ClientIPAddr.Equal(ip) {
					typ, ip = dhcpv4.MessageTypeNak, net.IPv4zero
				}
			}
			r, err := dhcpv4.NewReplyFromRequest(m, dhcpv4.WithMessageType(typ), dhcpv4.WithYourIP(ip), dhcpv4.WithServerIP(net.IPv4(203, 0, 113, 1)),
				dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IPv4(203, 0, 113, 1))), dhcpv4.WithNetmask(net.CIDRMask(24, 32)),
				dhcpv4.WithRouter(net.IPv4(203, 0, 113, 1)), dhcpv4.WithDNS(net.IPv4(203, 0, 113, 1)), dhcpv4.WithLeaseTime(120))
			if err != nil {
				panic(err)
			}
			c.WriteTo(r.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 68})
		})
		if err != nil {
			panic(err)
		}
		panic(srv.Serve())
	case "client": // 連線後印出伺服器看到的來源；之後每收到一行就送出並等待回應
		c, err := net.DialTimeout("tcp", os.Args[1], 3*time.Second)
		if err != nil {
			fmt.Println("失敗")
			return
		}
		r, in := bufio.NewReader(c), bufio.NewReader(os.Stdin)
		for {
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			s, err := r.ReadString('\n')
			if err != nil {
				fmt.Println("中斷")
				return
			}
			fmt.Print(s)
			if s, err = in.ReadString('\n'); err != nil {
				return
			}
			io.WriteString(c, s)
		}
	}
	os.Exit(m.Run())
}

// sh 執行指令，失敗時中止測試。
func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("bash", "-ec", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%.80s\n%v\n%s", script, err, out)
	}
	return string(out)
}

// topology 建立測試網路：用戶端 — 本機 — 兩家業者 — 伺服器。本機就是目前的網路命名空間。
const topology = `
for n in cli isp1 isp2 srv; do ip netns add $n; ip -n $n link set lo up; done
ip link set lo up
ip link add lan type veth peer name eth0 netns cli
ip link add w1 type veth peer name eth0 netns isp1
ip link add w2 type veth peer name eth0 netns isp2
ip addr add 10.0.0.1/24 dev lan; ip link set lan up
ip addr add 198.51.100.2/24 dev w1; ip link set w1 up
ip addr add 203.0.113.2/24 dev w2; ip link set w2 up
ip -n cli addr add 10.0.0.2/24 dev eth0; ip -n cli addr add 10.0.0.3/24 dev eth0; ip -n cli link set eth0 up; ip -n cli route add default via 10.0.0.1
ip -n isp1 addr add 198.51.100.1/24 dev eth0; ip -n isp1 link set eth0 up
ip -n isp2 addr add 203.0.113.1/24 dev eth0; ip -n isp2 link set eth0 up
i=1; for n in isp1 isp2; do
 ip -n $n link add net0 type veth peer name $n netns srv; ip -n $n link set net0 up; ip -n srv link set $n up
 ip -n $n addr add 192.0.2.$((i*4+1))/30 dev net0; ip -n srv addr add 192.0.2.$((i*4+2))/30 dev $n
 ip -n $n route add default via 192.0.2.$((i*4+2)); ip netns exec $n sysctl -qw net.ipv4.ip_forward=1; i=$((i+1)); done
ip -n srv route add 198.51.100.0/24 via 192.0.2.5; ip -n srv route add 203.0.113.0/24 via 192.0.2.9
for a in 1.1.1.1 8.8.8.8 9.9.9.9; do ip -n srv addr add $a/32 dev lo; done
ip route add default via 198.51.100.1 dev w1 metric 100; ip route add default via 203.0.113.1 dev w2 metric 200
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.w1.rp_filter=1 net.ipv4.conf.w2.rp_filter=1 net.ipv4.conf.all.src_valid_mark=1 net.ipv4.ping_group_range="0 0"
`

// lab 是一套執行中的測試環境。
type lab struct {
	t *testing.T
	m *Manager
}

// newLab 建立測試網路並啟動多線路模組。
func newLab(t *testing.T) *lab {
	if os.Getenv("SCRUBD_NET_TEST") == "" {
		t.Skip("設定 SCRUBD_NET_TEST=1 並在隔離的網路與掛載命名空間執行")
	}
	sh(t, "nft flush ruleset; for n in cli isp1 isp2 srv; do ip netns del $n 2>/dev/null || true; done; for i in lan w1 w2; do ip link del $i 2>/dev/null || true; done")
	sh(t, topology)
	srv := exec.Command("ip", "netns", "exec", "srv", os.Args[0])
	srv.Env = append(os.Environ(), "SDWAN_HELPER=server")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	apps, err := appctl.NewEngine(core.NewEvents(10))
	if err != nil {
		t.Fatal(err)
	}
	ev := core.NewEvents(100)
	m, err := Open(t.TempDir(), apps, ev, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if out := sh(t, "ip rule; nft list tables; ip route show table all | grep 'table 70' || true"); strings.Contains(out, "200") || strings.Contains(out, table) || strings.Contains(out, "table 70") {
			t.Error("結束後有殘留：", out)
		}
		if t.Failed() {
			for _, e := range ev.Recent() {
				t.Log(e.Level, e.Text)
			}
		}
	})
	time.Sleep(100 * time.Millisecond)
	return &lab{t, m}
}

// use 套用並確認設定。
func (l *lab) use(c Config) {
	l.t.Helper()
	if err := l.m.Try(c); err != nil {
		l.t.Fatal(err)
	}
	if err := l.m.Confirm(); err != nil {
		l.t.Fatal(err)
	}
}

// fast 縮短檢查間隔，讓測試較快完成。
func fast() Config {
	c := two()
	c.Check.IntervalMS, c.Check.TimeoutMS, c.Check.Recover, c.Check.HoldSec = 200, 300, 3, 2
	return c
}

// dial 從用戶端連線，回傳伺服器看到的來源位址。
func (l *lab) dial(src, dst string) string {
	l.t.Helper()
	sh(l.t, "ip -n cli route replace default via 10.0.0.1 src "+src)
	cmd := exec.Command("ip", "netns", "exec", "cli", os.Args[0], dst)
	cmd.Env = append(os.Environ(), "SDWAN_HELPER=client")
	out, err := cmd.Output()
	if err != nil {
		l.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// expect 重複檢查直到符合或逾時，回傳所需時間。
func (l *lab) expect(what string, limit time.Duration, fn func() bool) time.Duration {
	l.t.Helper()
	begin := time.Now()
	for !fn() {
		if time.Since(begin) > limit {
			l.t.Log(sh(l.t, "ip rule; for i in 7000 7001 7002; do echo t $i; ip route show table $i || true; done; nft list table inet scrubd_wan"))
			b, _ := json.Marshal(l.m.Get().Lines)
			l.t.Fatalf("逾時：%s；%s", what, b)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return time.Since(begin)
}

const wan1, wan2 = "198.51.100.2", "203.0.113.2"

// TestNetFailover 確認主線中斷時自動切換，既有連線立即結束而不是卡住，恢復後切回。
func TestNetFailover(t *testing.T) {
	l := newLab(t)
	l.use(fast())
	if got := l.dial("10.0.0.2", "9.9.9.9:80"); got != wan1 {
		t.Fatal(got)
	}
	// 建立一條持續的連線。
	cmd := exec.Command("ip", "netns", "exec", "cli", os.Args[0], "9.9.9.9:80")
	cmd.Env = append(os.Environ(), "SDWAN_HELPER=client")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(out)
	if s, _ := r.ReadString('\n'); s != wan1+"\n" {
		t.Fatal(s)
	}
	io.WriteString(in, "a\n")
	if s, _ := r.ReadString('\n'); s != "a\n" {
		t.Fatal(s)
	}
	// 業者端故障：網路線仍接著，只有健康檢查能發現。
	sh(t, "ip -n isp1 link set net0 down")
	t.Log("業者故障後切換：", l.expect("切換到備援", 5*time.Second, func() bool { return l.dial("10.0.0.2", "9.9.9.9:80") == wan2 }))
	begin := time.Now()
	io.WriteString(in, "b\n")
	if s, _ := r.ReadString('\n'); s != "中斷\n" || time.Since(begin) > 2*time.Second {
		t.Fatal("舊連線沒有立即結束：", s, time.Since(begin))
	}
	cmd.Wait()
	sh(t, "ip -n isp1 link set net0 up; ip -n isp1 route add default via 192.0.2.6")
	l.expect("切回主線", 6*time.Second, func() bool { return l.dial("10.0.0.2", "9.9.9.9:80") == wan1 })
	// 介面中斷：由核心通知立即得知。
	sh(t, "ip -n isp1 link set eth0 down")
	t.Log("拔線後切換：", l.expect("拔線切換", 2*time.Second, func() bool { return l.m.Get().Lines[0].State == "down" && l.dial("10.0.0.2", "9.9.9.9:80") == wan2 }))
	// 兩條都無法通過檢查時，仍沿用有出口的線路。
	sh(t, "ip -n srv addr del 1.1.1.1/32 dev lo; ip -n srv addr del 8.8.8.8/32 dev lo")
	l.expect("檢查失敗", 5*time.Second, func() bool { return l.m.Get().Lines[1].State == "down" })
	if got := l.dial("10.0.0.2", "9.9.9.9:80"); got != wan2 {
		t.Fatal("檢查目標故障不應造成斷線：", got)
	}
}

// TestNetRules 確認依來源、目的與已辨識應用選路，以及指定線路中斷時不會改走其他線路。
func TestNetRules(t *testing.T) {
	l := newLab(t)
	c := fast()
	c.Rules = []Rule{
		{Name: "固定備援", Enabled: true, Proto: "any", Src: []netip.Prefix{netip.MustParsePrefix("10.0.0.3/32")}, Strict: true, Use: Strategy{Mode: ModeFailover, Lines: []int{2}}},
		{Name: "目的", Enabled: true, Proto: "tcp", Ports: "80", Dst: []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}, Use: Strategy{Mode: ModeFailover, Lines: []int{2, 1}}},
		{Name: "網域", Enabled: true, Proto: "any", Domains: []string{"example.com"}, Use: Strategy{Mode: ModeFailover, Lines: []int{2}}},
	}
	l.use(c)
	for _, x := range [][3]string{{"10.0.0.2", "9.9.9.9:80", wan1}, {"10.0.0.3", "9.9.9.9:80", wan2}, {"10.0.0.2", "8.8.8.8:80", wan2}} {
		if got := l.dial(x[0], x[1]); got != x[2] {
			t.Fatal(x, got)
		}
	}
	// 從備援線路連入的連線，即使主線正常也必須由備援線路回覆。
	sh(t, "nft 'table ip t { chain p { type nat hook prerouting priority dstnat; tcp dport 8080 dnat to 10.0.0.2:80; }; }'")
	inside := exec.Command("ip", "netns", "exec", "cli", os.Args[0])
	inside.Env = append(os.Environ(), "SDWAN_HELPER=server")
	if err := inside.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { inside.Process.Kill(); inside.Wait() }()
	time.Sleep(200 * time.Millisecond)
	for _, w := range []string{wan1, wan2} {
		cmd := exec.Command("ip", "netns", "exec", "srv", os.Args[0], w+":8080")
		cmd.Env = append(os.Environ(), "SDWAN_HELPER=client")
		if out, _ := cmd.Output(); !strings.HasPrefix(string(out), "192.0.2.") {
			t.Fatal("從外部連入失敗：", w, string(out))
		}
	}
	// 模擬辨識完成後，連到同一個目的地改走指定的線路。
	l.m.appMu.Lock()
	for i, a := range l.m.match {
		if a != nil {
			l.m.known[i][learned{netip.MustParseAddrPort("9.9.9.9:80"), false}] = time.Now().Add(learnFor)
			l.m.newDsts[i][learned{netip.MustParseAddrPort("9.9.9.9:80"), false}] = true
		}
	}
	l.m.appMu.Unlock()
	l.expect("網域選路", 3*time.Second, func() bool { return l.dial("10.0.0.2", "9.9.9.9:80") == wan2 })
	if h := l.m.Get().Hits; len(h) != 3 || h[0] == 0 || h[1] == 0 || h[2] == 0 {
		t.Fatal(h)
	}
	sh(t, "ip -n isp2 link set net0 down")
	l.expect("備援中斷", 5*time.Second, func() bool { return l.m.Get().Lines[1].State == "down" })
	if got := l.dial("10.0.0.3", "9.9.9.9:80"); got != "失敗" {
		t.Fatal("嚴格規則洩漏到其他線路：", got)
	}
	if got := l.dial("10.0.0.2", "8.8.8.8:80"); got != wan1 {
		t.Fatal(got)
	}
}

// TestNetBalance 確認負載平衡的比例、同一來源固定走同一條，以及品質優先會避開變差的線路。
func TestNetBalance(t *testing.T) {
	l := newLab(t)
	c := fast()
	c.Lines[0].Weight, c.Lines[1].Weight = 3, 1
	c.Default = Strategy{Mode: ModeBalance, Stick: StickSession}
	l.use(c)
	n := map[string]int{}
	for range 200 {
		n[l.dial("10.0.0.2", "9.9.9.9:80")]++
	}
	if n[wan1]+n[wan2] != 200 || n[wan1] < 125 || n[wan1] > 175 {
		t.Fatal("比例不正確：", n)
	}
	c.Default.Stick = StickSource
	l.use(c)
	seen := map[string]bool{}
	for i := 10; i < 40; i++ {
		src := fmt.Sprintf("10.0.0.%d", i)
		sh(t, "ip -n cli addr add "+src+"/24 dev eth0")
		a := l.dial(src, "9.9.9.9:80")
		if b := l.dial(src, "9.9.9.9:80"); a != b {
			t.Fatal("同一來源走了不同線路", a, b)
		}
		seen[a] = true
	}
	if len(seen) != 2 {
		t.Fatal(seen)
	}
	c.Default = Strategy{Mode: ModeQuality}
	l.use(c)
	cur := func() int {
		for _, x := range l.m.Get().Lines {
			if x.Primary {
				return x.ID
			}
		}
		return 0
	}
	time.Sleep(4 * time.Second) // 累積樣本
	first := cur()
	// 核心沒有 netem 時無法模擬延遲，改以直接寫入量測結果確認切換會生效。
	l.m.mu.Lock()
	st := l.m.lines[first]
	st.cancel()
	for i := range st.health[0].targets {
		for range windowSize {
			st.health[0].targets[i].add(80*time.Millisecond, true)
		}
	}
	l.m.mu.Unlock()
	if cur() != first {
		t.Fatal("不應立即切換")
	}
	took := l.expect("品質切換", 8*time.Second, func() bool { return cur() == 3-first })
	if took < time.Second {
		t.Fatal("切換太快", took)
	}
	if got := l.dial("10.0.0.2", "9.9.9.9:80"); got != map[int]string{1: wan1, 2: wan2}[3-first] {
		t.Fatal(got)
	}
}

// TestNetExpire 確認沒有確認的變更會自動復原，且停用後恢復系統原本的路由。
func TestNetExpire(t *testing.T) {
	l := newLab(t)
	l.m.window = time.Second
	c := fast()
	c.Default.Lines = []int{2, 1}
	if err := l.m.Try(c); err != nil {
		t.Fatal(err)
	}
	if got := l.dial("10.0.0.2", "9.9.9.9:80"); got != wan2 {
		t.Fatal(got)
	}
	time.Sleep(1200 * time.Millisecond)
	if l.m.Get().Config.Enabled || strings.Contains(sh(t, "ip rule"), "2000") {
		t.Fatal("沒有復原")
	}
}

// TestNetStatic 確認連線服務能設定固定 IP，並在移除線路後清除自己加上的內容。
func TestNetStatic(t *testing.T) {
	l := newLab(t)
	sh(t, "ip addr flush dev w2")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- wan.Run(ctx, l.m.dir) }()
	defer func() { cancel(); <-done }()
	c := fast()
	c.Lines[1].Type, c.Lines[1].Addresses, c.Lines[1].Gateway4 = wan.TypeStatic, []netip.Prefix{netip.MustParsePrefix("203.0.113.2/24")}, netip.MustParseAddr("203.0.113.1")
	c.Default.Lines = []int{2, 1}
	l.use(c)
	l.expect("固定 IP 生效", 5*time.Second, func() bool { return l.dial("10.0.0.2", "9.9.9.9:80") == wan2 })
	sh(t, "ip addr flush dev w2")
	l.expect("位址被移除後補回", 9*time.Second, func() bool { return l.dial("10.0.0.2", "9.9.9.9:80") == wan2 })
	d := two()
	d.Lines = d.Lines[:1]
	l.use(d)
	l.expect("清除位址", 5*time.Second, func() bool { return !strings.Contains(sh(t, "ip addr show w2; ip route"), "203.0.113.") })
	e := fast()
	e.Lines[0].Type = wan.TypeDHCP
	if err := l.m.Try(e); err == nil || !strings.Contains(err.Error(), "作業系統") {
		t.Fatal("應拒絕接手作業系統正在使用的網卡：", err)
	}
}

// TestNetDHCP 確認能以 DHCP 取得位址，而且位址改變後選路與位址轉換會自動跟著更新。
func TestNetDHCP(t *testing.T) {
	l := newLab(t)
	sh(t, "ip addr flush dev w2")
	file := t.TempDir() + "/ip"
	os.WriteFile(file, []byte("203.0.113.50"), 0o600)
	srv := exec.Command("ip", "netns", "exec", "isp2", os.Args[0], file)
	srv.Env, srv.Stderr = append(os.Environ(), "SDWAN_HELPER=dhcp"), os.Stderr
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { srv.Process.Kill(); srv.Wait() }()
	time.Sleep(200 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- wan.Run(ctx, l.m.dir) }()
	defer func() { cancel(); <-done }()
	c := fast()
	c.Lines[1].Type = wan.TypeDHCP
	c.Default.Lines = []int{2, 1}
	l.use(c)
	l.expect("取得位址", 6*time.Second, func() bool { return l.dial("10.0.0.2", "9.9.9.9:80") == "203.0.113.50" })
	if w := l.m.Get().Lines[1].Wan; w == nil || w.Gateway.String() != "203.0.113.1" || w.Expires.IsZero() {
		t.Fatalf("%+v", w)
	}
	// 重新插上網路線會立即確認租約；業者換了位址，舊位址必須移除。
	os.WriteFile(file, []byte("203.0.113.60"), 0o600)
	sh(t, "ip -n isp2 link set eth0 down; sleep 1.5; ip -n isp2 link set eth0 up")
	l.expect("位址改變", 15*time.Second, func() bool { return l.dial("10.0.0.2", "9.9.9.9:80") == "203.0.113.60" })
	if out := sh(t, "ip addr show w2; ip rule"); strings.Contains(out, "203.0.113.50") {
		t.Fatal("舊位址沒有移除：", out)
	}
}

// topology6 在測試網路加上 IPv6。
const topology6 = `
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.all.forwarding=1
for n in isp1 isp2; do ip netns exec $n sysctl -qw net.ipv6.conf.all.forwarding=1; done
ip addr add fd00::1/64 dev lan nodad; ip -n cli addr add fd00::2/64 dev eth0 nodad; ip -n cli route add default via fd00::1
i=1; for n in isp1 isp2; do
 ip addr add 2001:db8:$i::2/64 dev w$i nodad; ip -n $n addr add 2001:db8:$i::1/64 dev eth0 nodad
 ip -n $n addr add fd0$i::1/64 dev net0 nodad; ip -n srv addr add fd0$i::2/64 dev $n nodad; ip -n $n route add default via fd0$i::2
 ip -n srv route add 2001:db8:$i::/64 via fd0$i::1; ip route add default via 2001:db8:$i::1 dev w$i metric ${i}00; i=$((i+1)); done
ip -n srv addr add 2001:db8:ff::53/128 dev lo nodad; ip -n srv addr add 2001:db8:ff::80/128 dev lo nodad
`

// TestNetIPv6 確認 IPv6 的健康檢查、位址轉換、選路規則與斷線切換。
func TestNetIPv6(t *testing.T) {
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		t.Skip("核心沒有 IPv6")
	}
	l := newLab(t)
	sh(t, topology6)
	c := fast()
	c.Check.Targets = append(c.Check.Targets[:1:1], Target{Type: "ping", Addr: netip.MustParseAddr("2001:db8:ff::53")})
	for i := range c.Lines {
		c.Lines[i].NAT6 = true
	}
	c.Rules = []Rule{{Name: "v6", Enabled: true, Dst: []netip.Prefix{netip.MustParsePrefix("2001:db8:ff::80/128")}, Proto: "tcp", Ports: "80", Use: Strategy{Mode: ModeFailover, Lines: []int{2}}}}
	l.use(c)
	const first, second = "2001:db8:1::2", "2001:db8:2::2"
	l.expect("兩條線路的 IPv6 都正常", 5*time.Second, func() bool {
		s := l.m.Get().Lines
		return s[0].Families[1] && s[1].Families[1]
	})
	if got := l.dial("10.0.0.2", "[2001:db8:ff::53]:80"); got != first {
		t.Error("預設應走線路 1：", got)
	}
	if got := l.dial("10.0.0.2", "[2001:db8:ff::80]:80"); got != second {
		t.Error("規則應走線路 2：", got)
	}
	sh(t, "ip -n isp1 link set net0 down")
	t.Log("切換時間", l.expect("IPv6 改走線路 2", 5*time.Second, func() bool { return l.dial("10.0.0.2", "[2001:db8:ff::53]:80") == second }))
}
