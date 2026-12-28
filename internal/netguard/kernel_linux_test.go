//go:build linux

package netguard

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// 整合測試需要 root 與隔離的命名空間，才不會更動主機的網路：
//
//	go test -c -o /tmp/netguard.test ./internal/netguard
//	sudo unshare -nm sh -c 'mount -t tmpfs t /run; mkdir /run/netns; mount -t sysfs s /sys; SCRUBD_NET_TEST=1 /tmp/netguard.test -test.v -test.run TestNet'

// TestMain 讓測試執行檔同時擔任測試網路中的伺服器、用戶端與封包產生器。
func TestMain(m *testing.M) {
	switch os.Getenv("GUARD_HELPER") {
	case "server": // 回報看到的來源位址與本端可送出的 MSS
		l, err := net.Listen("tcp", ":"+os.Args[1])
		if err != nil {
			panic(err)
		}
		for {
			c, err := l.Accept()
			if err != nil {
				panic(err)
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			fmt.Fprintf(c, "%s %d", host, maxSeg(c))
			c.Close()
		}
	case "dial": // 印出「伺服器看到的來源 伺服器的 MSS 用戶端的 MSS」
		c, err := net.DialTimeout("tcp", os.Args[1], 2*time.Second)
		if err != nil {
			fmt.Print("失敗")
			return
		}
		seg := maxSeg(c)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 200)
		n, _ := c.Read(b)
		fmt.Printf("%s %d", b[:n], seg)
		return
	case "raw":
		raw(os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

// maxSeg 讀取連線目前的 MSS；包含 12 位元組的時間戳記選項。
func maxSeg(c net.Conn) (v int) {
	rc, _ := c.(*net.TCPConn).SyscallConn()
	rc.Control(func(fd uintptr) { v, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG) })
	return v + 12
}

// checksum 計算網際網路檢查碼。
func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// raw 送出自製封包。參數：來源 目的 協定 旗標 來源埠 目的埠 數量 變化；變化為 dport、src 或 none。
func raw(a []string) {
	num := func(s string) int { v, _ := strconv.ParseInt(s, 0, 32); return int(v) }
	src, dst := netip.MustParseAddr(a[0]).As4(), netip.MustParseAddr(a[1]).As4()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		panic(err)
	}
	for i := range num(a[6]) {
		sp, dp := num(a[4]), num(a[5])
		s := src
		switch a[7] {
		case "dport":
			dp += i
		case "src":
			s[2], s[3] = byte(i>>8), byte(i)
		}
		proto, l4 := byte(unix.IPPROTO_TCP), make([]byte, 20)
		frag := uint16(0)
		binary.BigEndian.PutUint16(l4, uint16(sp))
		binary.BigEndian.PutUint16(l4[2:], uint16(dp))
		sum := 16
		switch a[2] {
		case "udp", "frag":
			proto, l4, sum = unix.IPPROTO_UDP, l4[:16], 6
			binary.BigEndian.PutUint16(l4[4:], 16)
			if a[2] == "frag" {
				frag = 0x2000
			}
		default:
			l4[12], l4[13], l4[14] = 0x50, byte(num(a[3])), 0xff
		}
		pseudo := append(append(append([]byte{}, s[:]...), dst[:]...), 0, proto, 0, byte(len(l4)))
		binary.BigEndian.PutUint16(l4[sum:], checksum(append(pseudo, l4...)))
		ip := make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)))
		binary.BigEndian.PutUint16(ip[4:], uint16(i+1))
		binary.BigEndian.PutUint16(ip[6:], frag)
		copy(ip[12:], s[:])
		copy(ip[16:], dst[:])
		if err := unix.Sendto(fd, append(ip, l4...), 0, &unix.SockaddrInet4{Addr: dst}); err != nil {
			panic(err)
		}
	}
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

// topology：cli、web、內部路由器 r1（後面是 deep）— 本機 — 業者 isp — 伺服器 srv。
const topology = `
for n in cli web r1 deep isp srv; do ip netns add $n; ip -n $n link set lo up; done
ip link set lo up; ip link add lan type bridge; ip link set lan up
for n in cli web r1; do ip link add p$n type veth peer name eth0 netns $n; ip link set p$n master lan up; ip -n $n link set eth0 up; done
ip addr add 10.0.0.1/24 dev lan
ip -n cli addr add 10.0.0.2/24 dev eth0; ip -n web addr add 10.0.0.5/24 dev eth0; ip -n r1 addr add 10.0.0.9/24 dev eth0
for n in cli web r1; do ip -n $n route add default via 10.0.0.1; done
ip -n r1 link add d0 type veth peer name eth0 netns deep; ip -n r1 link set d0 up; ip -n deep link set eth0 up
ip -n r1 addr add 10.9.1.1/24 dev d0; ip -n deep addr add 10.9.1.5/24 dev eth0; ip -n deep route add default via 10.9.1.1
ip route add 10.9.0.0/16 via 10.0.0.9
ip link add w0 type veth peer name eth0 netns isp; ip link set w0 up; ip -n isp link set eth0 up
ip addr add 9.0.0.2/24 dev w0; ip -n isp addr add 9.0.0.1/24 dev eth0; ip route add default via 9.0.0.1
ip -n isp link add s0 type veth peer name eth0 netns srv; ip -n isp link set s0 up; ip -n srv link set eth0 up
ip -n isp addr add 9.1.0.1/24 dev s0; ip -n srv addr add 9.1.0.2/24 dev eth0; ip -n srv route add default via 9.1.0.1
for a in 1.1.1.1 8.8.8.8 9.9.9.9; do ip -n srv addr add $a/32 dev lo; ip -n isp route add $a/32 via 9.1.0.2; done
ip -n isp route add 9.5.0.0/24 via 9.0.0.2; ip -n isp route add 10.0.0.0/8 via 9.0.0.2
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.ping_group_range="0 0"
for i in lan w0; do sysctl -qw net.ipv4.conf.$i.rp_filter=0; done
for n in r1 isp; do ip netns exec $n sysctl -qw net.ipv4.ip_forward=1; for i in all eth0; do ip netns exec $n sysctl -qw net.ipv4.conf.$i.rp_filter=0; done; done
`

// lab 是一套執行中的測試環境。
type lab struct {
	t      *testing.T
	m      *Manager
	be     platform.Backend
	events []string
}

// newLab 建立測試網路，並同時啟動防火牆後端與網路防護。
func newLab(t *testing.T, dry bool) *lab {
	if os.Getenv("SCRUBD_NET_TEST") == "" {
		t.Skip("設定 SCRUBD_NET_TEST=1 並在隔離的網路與掛載命名空間執行")
	}
	clean := `for n in cli web r1 deep isp srv; do ip netns del $n 2>/dev/null || true; done; ip link del lan 2>/dev/null || true; ip link del w0 2>/dev/null || true; nft flush ruleset; sleep 0.3`
	sh(t, clean)
	sh(t, topology)
	l := &lab{t: t}
	var err error
	if l.be, err = platform.New(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := l.be.Setup(ctx, platform.Options{Gateway: true, Firewall: true}); err != nil {
		t.Fatal(err)
	}
	l.m = New(filepath.Join(t.TempDir(), "netguard.json"), Options{Gateway: true, DryRun: dry}, nil, func(_, s string) { l.events = append(l.events, s) })
	done := make(chan struct{})
	l.serve("web", "80")
	l.serve("deep", "80")
	l.serve("srv", "80")
	l.serve("srv", "11211")
	l.ping("cli", "10.0.0.9") // 讓本機學到內部路由器的硬體位址
	sh(t, "ping -c1 -W1 10.0.0.9")
	go func() { defer close(done); l.m.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		if out := sh(t, "nft list tables"); strings.Contains(out, table) {
			t.Error("結束後沒有移除規則：", out)
		}
		l.be.Close()
		sh(t, clean)
	})
	l.wait("規則已套用", func() bool { l.m.mu.Lock(); defer l.m.mu.Unlock(); return l.m.applied != "" && l.m.fault == "" })
	return l
}

// wait 等待條件成立。
func (l *lab) wait(what string, ok func() bool) {
	l.t.Helper()
	for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	l.t.Fatalf("等不到：%s；%v", what, l.events)
}

// helper 在指定的命名空間執行測試工具。
func helper(ns, mode string, args ...string) *exec.Cmd {
	c := exec.Command("ip", append([]string{"netns", "exec", ns, os.Args[0]}, args...)...)
	c.Env, c.Stderr = append(os.Environ(), "GUARD_HELPER="+mode), os.Stderr
	return c
}

// serve 啟動伺服器。
func (l *lab) serve(ns, port string) {
	c := helper(ns, "server", port)
	if err := c.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { c.Process.Kill(); c.Wait() })
}

// dial 建立連線並回傳結果。
func (l *lab) dial(ns, to string) []string {
	l.t.Helper()
	var out []byte
	for range 3 { // 伺服器可能還在啟動
		out, _ = helper(ns, "dial", to).Output()
		if string(out) != "失敗" {
			break
		}
	}
	return strings.Fields(string(out))
}

// ping 回報 ping 是否成功。
func (l *lab) ping(ns, to string) bool {
	return exec.Command("ip", "netns", "exec", ns, "ping", "-c1", "-W1", to).Run() == nil
}

// raw 送出自製封包。
func (l *lab) raw(ns string, args string) {
	l.t.Helper()
	if err := helper(ns, "raw", strings.Fields(args)...).Run(); err != nil {
		l.t.Fatal(err)
	}
}

// counts 讀取各項目的累計。
func (l *lab) counts() map[string]int {
	cur, err := platform.Counters(table)
	if err != nil {
		l.t.Fatal(err)
	}
	out := map[string]int{}
	for k, c := range cur {
		out[strings.TrimPrefix(k, "g_")] = int(c.Packets)
	}
	return out
}

// TestNetNormal 確認正常流量完全不受影響，內網也能用外部位址連回內部主機。
func TestNetNormal(t *testing.T) {
	l := newLab(t, false)
	// 對外位址轉換由多線路功能負責，這裡以等效的規則代替。
	sh(t, `nft 'table ip t { chain p { type nat hook postrouting priority 105; oifname "w0" masquerade; }; }'`)
	a := netip.MustParseAddr
	nats := []policy.NAT{
		{Enabled: true, Mode: "dnat", Proto: "tcp", Ports: "8080", Target: a("10.0.0.5"), TargetPort: 80},
		{Enabled: true, Mode: "dnat", Proto: "tcp", Ports: "8081", Target: a("10.9.1.5"), TargetPort: 80},
		{Enabled: true, Mode: "full", Proto: "tcp", Ports: "8082", Target: a("1.1.1.1"), TargetPort: 80},
	}
	if err := l.be.ApplyPolicy(context.Background(), policy.Policy{Default: "accept", NAT: nats}); err != nil {
		t.Fatal(err)
	}
	l.m.SetNAT(nats)
	l.wait("Full NAT 目標", func() bool {
		l.m.mu.Lock()
		defer l.m.mu.Unlock()
		return strings.Contains(l.m.applied, "1.1.1.1")
	})
	for _, x := range []struct{ name, ns, to, want string }{
		{"內網上網", "cli", "1.1.1.1:80", "9.0.0.2"},
		{"內部路由器後面上網", "deep", "1.1.1.1:80", "9.0.0.2"},
		{"內網到內部路由器後面", "cli", "10.9.1.5:80", "10.0.0.2"},
		{"外部連到內部主機，保留來源", "srv", "9.0.0.2:8080", "9.1.0.2"},
		{"外部連到內部路由器後面", "srv", "9.0.0.2:8081", "9.1.0.2"},
		{"同網段用外部位址連回", "cli", "9.0.0.2:8080", "10.0.0.1"},
		{"主機用外部位址連到自己", "web", "9.0.0.2:8080", "10.0.0.1"},
		{"同一台內部路由器後面連回", "deep", "9.0.0.2:8081", "10.0.0.1"},
		{"內網用外部位址連到內部路由器後面", "cli", "9.0.0.2:8081", "10.0.0.1"},
		{"內部路由器後面用外部位址連到內網", "deep", "9.0.0.2:8080", "10.0.0.1"},
		{"Full NAT 從同一條線路送出", "srv", "9.0.0.2:8082", "9.0.0.2"},
	} {
		if got := l.dial(x.ns, x.to); len(got) == 0 || got[0] != x.want {
			t.Errorf("%s：得到 %v，應為 %s", x.name, got, x.want)
		}
	}
	for _, x := range [][2]string{{"cli", "8.8.8.8"}, {"srv", "9.0.0.2"}, {"cli", "10.9.1.5"}, {"deep", "1.1.1.1"}} {
		if !l.ping(x[0], x[1]) {
			t.Errorf("%s ping %s 失敗", x[0], x[1])
		}
	}
	sh(t, "ip netns exec cli ping -c2 -i0.2 -s 4000 -W1 1.1.1.1") // 分段封包
	c := l.counts()
	if c["hairpin"] < 3 {
		t.Error("沒有自動修正連回的連線：", c)
	}
	for _, it := range Items {
		if c[it.ID] != 0 {
			t.Errorf("正常流量觸發了 %s：%d", it.Name, c[it.ID])
		}
	}
}

// attacks 是每項防護的攻擊方式；數量刻意超過門檻。
var attacks = []struct{ id, ns, args string }{
	{Malformed, "isp", "9.1.0.7 9.0.0.2 tcp 0x0 1000 80 5 none"},
	{Malformed, "isp", "9.1.0.7 9.0.0.2 tcp 0x29 1000 80 5 none"},
	{Malformed, "isp", "9.1.0.7 9.0.0.2 tcp 0x3 1000 80 5 none"},
	{Spoof, "isp", "10.0.0.77 9.0.0.2 udp 0 1000 5000 5 none"},  // 冒充內部網段
	{Spoof, "isp", "10.9.1.77 10.0.0.5 udp 0 1000 5000 5 none"}, // 冒充內部路由器後面
	{Spoof, "isp", "9.0.0.2 9.0.0.2 tcp 2 80 80 5 none"},        // LAND
	{Spoof, "isp", "172.20.1.1 9.0.0.2 udp 0 1000 5000 5 none"}, // 對外使用公開位址時，私有來源是偽造的
	{Spoof, "cli", "6.6.6.6 1.1.1.1 udp 0 1000 5000 5 none"},    // 內部裝置冒用外部位址
	{Amp, "isp", "9.1.0.8 9.0.0.2 udp 0 11211 40000 5 none"},
	{Amp, "isp", "9.1.0.8 9.0.0.2 udp 0 123 40000 5 none"},
	{Loop, "isp", "9.1.0.9 9.5.0.9 udp 0 1000 5000 5 none"},     // 業者指給我們、但沒有使用的位址
	{Loop, "deep", "10.9.1.5 10.9.77.1 udp 0 1000 5000 5 none"}, // 內部路由器沒有的網段又送回來
	{Frag, "isp", "9.1.0.10 9.0.0.2 frag 0 1000 5000 20000 none"},
	{Scan, "isp", "9.1.0.11 9.0.0.2 tcp 2 1000 1000 200 dport"},
	{Service, "isp", "9.1.0.12 9.0.0.2 tcp 2 1000 22 200 none"},
	{Target, "isp", "11.0.0.0 9.0.0.2 tcp 2 1000 443 60000 src"},
	{State, "isp", "12.0.0.0 9.0.0.2 tcp 0x10 1000 443 5000 src"},
}

// TestNetAttack 確認每一種攻擊都由正確的項目擋下。
func TestNetAttack(t *testing.T) {
	l := newLab(t, false)
	s := l.m.Status(context.Background(), false).Settings
	s.TargetCPS = 1000
	if err := l.m.Set(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, x := range attacks {
		before := l.counts()
		l.raw(x.ns, x.args)
		after := l.counts()
		t.Logf("%-10s %-55s 擋下 %d", x.id, x.args, after[x.id]-before[x.id])
		if after[x.id] == before[x.id] {
			t.Errorf("%s 沒有擋下：%s", x.id, x.args)
		}
	}
	before := l.counts()
	exec.Command("ip", "netns", "exec", "srv", "ping", "-q", "-f", "-c", "3000", "-w", "3", "9.0.0.2").Run()
	if l.counts()[ICMP] == before[ICMP] {
		t.Error("沒有擋下 ping 洪水")
	}
	// 掃描者仍可使用原本就在使用的連接埠，不能掃其他連接埠。
	if got := l.m.sources(context.Background(), Items[6]); len(got) != 1 || got[0].Addr.String() != "9.1.0.11" {
		t.Errorf("掃描來源：%+v", got)
	}
	// 攻擊之後，正常使用者不受影響。
	if got := l.dial("cli", "10.9.1.5:80"); len(got) != 3 {
		t.Error("攻擊後內部連線失敗", got)
	}
	l.wait("提出事件", func() bool { return len(l.events) > 5 })
	t.Log(strings.Join(l.events, "\n"))
}

// TestNetDryRun 確認觀察模式只計數、不丟棄。
func TestNetDryRun(t *testing.T) {
	l := newLab(t, true)
	in := func() int {
		out := sh(t, `ip netns exec web sh -c "cat /proc/net/snmp" | awk '/^Udp:/{n++; if(n==2) print $3}'`)
		v, _ := strconv.Atoi(strings.TrimSpace(out))
		return v
	}
	before := in()
	l.raw("isp", "10.9.1.77 10.0.0.5 udp 0 1000 5000 5 none")
	if l.counts()[Spoof] == 0 || in()-before != 5 {
		t.Errorf("觀察模式：計數 %d，送達 %d", l.counts()[Spoof], in()-before)
	}
}

// TestNetLoopTTL 確認沒有防護時真的會形成迴圈，啟用後只經過一次。
func TestNetLoopTTL(t *testing.T) {
	l := newLab(t, false)
	passes := func() int {
		b := sh(t, `ip -n isp -s link show eth0 | awk '/RX:/{getline; print $2}'`)
		v, _ := strconv.Atoi(strings.TrimSpace(b))
		return v
	}
	s := l.m.Status(context.Background(), false).Settings
	s.Actions = map[string]string{Loop: ActOff}
	if err := l.m.Set(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	before := passes()
	l.raw("isp", "9.1.0.9 9.5.0.9 udp 0 1000 5000 10 none")
	time.Sleep(200 * time.Millisecond)
	off := passes() - before
	s.Actions = map[string]string{}
	if err := l.m.Set(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	sh(t, "ip netns exec isp sleep 0.1")
	before = passes()
	l.raw("isp", "9.1.0.9 9.5.0.10 udp 0 1000 5000 10 none")
	time.Sleep(200 * time.Millisecond)
	on := passes() - before
	t.Logf("10 個封包送回業者的次數：關閉 %d，啟用 %d", off, on)
	if off < 100 || on > 5 {
		t.Error("迴圈防護沒有作用")
	}
}

// TestNetMSS 確認 MSS 依介面 MTU 與實測路徑自動調整，兩個方向都有效。
func TestNetMSS(t *testing.T) {
	l := newLab(t, false)
	sh(t, `nft 'table ip t { chain p { type nat hook postrouting priority 105; oifname "w0" masquerade; }; }'`)
	check := func(want string) {
		t.Helper()
		if got := l.dial("cli", "1.1.1.1:80"); len(got) != 3 || got[1] != want || got[2] != want {
			t.Errorf("MSS 得到 %v，應為 %s", got, want)
		}
	}
	check("1460")
	// 與 PPPoE 相同的 MTU；業者端維持 1500。
	sh(t, "ip link set w0 mtu 1492")
	l.wait("依介面調整", func() bool { return len(l.m.Status(context.Background(), false).Clamps) == 1 })
	check("1452")
	// 介面是 1500，途中只能通過 1400，而且不回報「封包過大」。
	sh(t, `ip link set w0 mtu 1500; ip -n isp link set s0 mtu 1400
ip netns exec isp nft 'table ip t { chain o { type filter hook output priority 0; icmp type destination-unreachable drop; }; }'`)
	l.wait("量測路徑", func() bool {
		c := l.m.Status(context.Background(), false).Clamps
		return len(c) == 1 && c[0].Why == "path" && c[0].MTU == 1400
	})
	check("1360")
	s := l.m.Status(context.Background(), false).Settings
	s.MSS.Manual = map[string]int{"w0": 1300}
	if err := l.m.Set(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	check("1260")
}

// TestNetSingleArm 確認只有一張網卡的閘道不會被當成迴圈。
func TestNetSingleArm(t *testing.T) {
	l := newLab(t, false)
	// isp 與另一台用戶端在同一個網段；用戶端把本機當成閘道。
	sh(t, `ip -n isp addr add 9.0.0.50/24 dev eth0; ip -n isp route add 6.6.6.6 via 9.0.0.2 src 9.0.0.50; ip route add 6.6.6.6 via 9.0.0.1`)
	l.raw("isp", "9.0.0.50 6.6.6.6 udp 0 1000 5000 5 none")
	if n := l.counts()[Loop]; n != 0 {
		t.Error("同網段用戶端被當成迴圈", n)
	}
}

// topology6 在測試網路加上 IPv6。
const topology6 = `
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.all.forwarding=1
ip netns exec isp sysctl -qw net.ipv6.conf.all.forwarding=1
ip addr add 2a00:a::1/64 dev lan nodad; ip addr add 2a00:1::2/64 dev w0 nodad
ip -n cli addr add 2a00:a::2/64 dev eth0 nodad; ip -n web addr add 2a00:a::5/64 dev eth0 nodad
for n in cli web; do ip -n $n route add default via 2a00:a::1; done
ip -n isp addr add 2a00:1::1/64 dev eth0 nodad; ip -n isp addr add 2a00:2::1/64 dev s0 nodad; ip -n srv addr add 2a00:2::2/64 dev eth0 nodad
ip -n srv route add default via 2a00:2::1; ip route add default via 2a00:1::1
ip -n isp route add 2a00:a::/64 via 2a00:1::2; ip -n isp route add 2a00:5::/64 via 2a00:1::2
ip -n isp addr add 2a00:a::77/128 dev lo nodad; sleep 1
`

// TestNetIPv6 確認 IPv6 的正常連線、連回修正、MSS、偽造來源與迴圈。
func TestNetIPv6(t *testing.T) {
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		t.Skip("核心沒有 IPv6")
	}
	l := newLab(t, false)
	sh(t, topology6)
	nats := []policy.NAT{{Enabled: true, Mode: "dnat", Proto: "tcp", Ports: "8080", Target: netip.MustParseAddr("2a00:a::5"), TargetPort: 80}}
	if err := l.be.ApplyPolicy(context.Background(), policy.Policy{Default: "accept", NAT: nats}); err != nil {
		t.Fatal(err)
	}
	sh(t, "ip link set w0 mtu 1492")
	l.wait("IPv6 路由與 MTU", func() bool {
		l.m.mu.Lock()
		defer l.m.mu.Unlock()
		return strings.Contains(l.m.applied, "2a00:a::/64") && strings.Contains(l.m.applied, "set 1432")
	})
	for _, x := range []struct{ name, ns, to, want, mss string }{
		{"上網", "cli", "[2a00:2::2]:80", "2a00:a::2", "1432"},
		{"外部連入", "srv", "[2a00:1::2]:8080", "2a00:2::2", "1432"},
		{"用外部位址連回", "cli", "[2a00:1::2]:8080", "2a00:a::1", "1440"},
		{"連到自己", "web", "[2a00:1::2]:8080", "2a00:a::1", "1440"},
	} {
		if got := l.dial(x.ns, x.to); len(got) != 3 || got[0] != x.want || got[1] != x.mss || got[2] != x.mss {
			t.Errorf("%s：得到 %v，應為 %s、MSS %s", x.name, got, x.want, x.mss)
		}
	}
	for _, it := range Items {
		if n := l.counts()[it.ID]; n != 0 {
			t.Errorf("正常流量觸發了 %s：%d", it.Name, n)
		}
	}
	exec.Command("ip", "netns", "exec", "isp", "ping", "-c2", "-i0.2", "-W1", "-I", "2a00:a::77", "2a00:1::2").Run()
	l.ping("srv", "2a00:5::9")
	if c := l.counts(); c[Spoof] == 0 || c[Loop] == 0 {
		t.Errorf("沒有擋下 IPv6 攻擊：%v", c)
	}
}
