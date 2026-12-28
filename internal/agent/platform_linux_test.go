package agent

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestParseProcTCP 確認核心連線表的位址解析。
func TestParseProcTCP(t *testing.T) {
	rows := parseProcTCP(strings.NewReader(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 123 1
   1: 0100000A:0016 097100CB:1092 01 00000000:00000000 00:00000000 00000000     0        0 456 1
   2: 0000000000000000FFFF00000100000A:0016 0000000000000000FFFF0000097100CB:1092 01 00000000:00000000 00:00000000 00000000     0        0 789 1
`))
	if len(rows) != 3 || !rows[0].listen || rows[0].local.String() != "127.0.0.1:8080" || rows[1].remote.String() != "203.0.113.9:4242" || rows[2].remote != rows[1].remote {
		t.Fatal(rows)
	}
}

// TestParseSyslog 確認傳統記錄檔的解析。
func TestParseSyslog(t *testing.T) {
	c, m, ok := parseSyslog("Dec 27 01:02:03 web sshd[99]: Failed password for root from 1.2.3.4 port 1 ssh2\n")
	if !ok || c != "sshd" || !strings.HasPrefix(m, "Failed") {
		t.Fatal(c, m)
	}
}

// TestKillProcess 確認啟動時間不符時不會結束程序。
func TestKillProcess(t *testing.T) {
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	_, start, ok := procStat(c.Process.Pid)
	if !ok || killProcess(c.Process.Pid, start+1) == nil {
		t.Fatal("啟動時間不符仍然結束")
	}
	if err := killProcess(c.Process.Pid, start); err != nil {
		t.Fatal(err)
	}
	c.Wait()
}

// TestIsolate 在獨立的網路命名空間確認隔離真的切斷既有連線，但保留與 scrubd 的連線。
func TestIsolate(t *testing.T) {
	if os.Getenv("SCRUBD_NFT_TEST") == "" {
		t.Skip("需要 root 與獨立的網路命名空間")
	}
	run := func(s string) {
		t.Helper()
		if out, err := exec.Command("sh", "-ec", s).CombinedOutput(); err != nil {
			t.Fatalf("%s：%v %s", s, err, out)
		}
	}
	run(`ip link set lo up; ip netns del peer 2>/dev/null || true; ip netns add peer
ip link add dev va type veth peer name vb netns peer; ip addr add 10.9.0.1/24 dev va; ip link set va up
ip -n peer addr add 10.9.0.2/24 dev vb; ip -n peer addr add 10.9.0.3/24 dev vb; ip -n peer link set vb up`)
	defer exec.Command("ip", "netns", "del", "peer").Run()
	defer release()
	srv := exec.Command("ip", "netns", "exec", "peer", "python3", "-c", `
import socket,threading
def serve(ip):
    s=socket.create_server((ip,9444))
    while True:
        c,_=s.accept(); threading.Thread(target=echo,args=(c,),daemon=True).start()
def echo(c):
    while (d:=c.recv(99)): c.sendall(d)
threading.Thread(target=serve,args=("10.9.0.3",),daemon=True).start(); serve("10.9.0.2")`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	dial := func(a string) net.Conn {
		for range 30 {
			if c, err := net.DialTimeout("tcp", a, 500*time.Millisecond); err == nil {
				return c
			}
			time.Sleep(100 * time.Millisecond)
		}
		return nil
	}
	echo := func(c net.Conn) bool {
		c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		c.Write([]byte("x"))
		n, _ := c.Read(make([]byte, 1))
		return n == 1
	}
	good, bad := dial("10.9.0.2:9444"), dial("10.9.0.3:9444")
	if good == nil || bad == nil || !echo(good) || !echo(bad) {
		t.Fatal("測試環境沒有連通")
	}
	server := netip.MustParseAddrPort("10.9.0.2:9444")
	for range 2 { // 重複套用不應出錯
		if err := isolate(server, nil); err != nil {
			t.Fatal(err)
		}
	}
	if !echo(good) || echo(bad) {
		t.Fatal("隔離後，應保留 scrubd 並切斷其他既有連線")
	}
	if c, err := net.DialTimeout("tcp", "10.9.0.3:9444", 500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("隔離後仍可建立新連線")
	}
	if err := isolate(server, []netip.Prefix{netip.MustParsePrefix("10.9.0.3/32"), netip.MustParsePrefix("2001:db8::/32")}); err != nil {
		t.Fatal(err)
	}
	if dial("10.9.0.3:9444") == nil {
		t.Fatal("管理網段應可連線")
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Fatal("沒有隔離時解除不應出錯", err)
	}
}

// TestWatchProcs 確認真的能發現剛啟動的可疑程序；沒有核心通知時會走掃描方式。
func TestWatchProcs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a := &Agent{repeats: map[string]*repeat{}, sensors: map[string]string{}}
	go watchProcs(ctx, a)
	time.Sleep(6 * time.Second) // 等待探測與第一次掃描
	c := exec.Command("sh", "-c", "sh -c 'sleep 4; : /dev/tcp/203.0.113.5/4444'; true")
	c.Start()
	defer func() { c.Process.Kill(); c.Wait() }()
	// 測試程式本身是父程序，會被當成代理自己的子程序而略過，因此上面多包一層 sh。
	for ctx.Err() == nil {
		a.mu.Lock()
		n, s := len(a.queue), a.sensors["程序監看"]
		a.mu.Unlock()
		if n > 0 {
			t.Log("偵測方式：", s)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("沒有發現可疑程序")
}
