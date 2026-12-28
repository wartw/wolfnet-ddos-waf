//go:build linux

package platform

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"scrubd/internal/policy"
)

// flood 在 ga、gb 這對虛擬網卡上產生封包：一般程式從 ga 送出，gb 上的 XDP 程式換掉來源後轉送到 xa。
// 經過這一段之後，xb 收到的是還沒有進入核心網路堆疊的原始封包，與實體網卡的情形相同。
type flood struct {
	coll *ebpf.Collection
	link link.Link
	stop atomic.Bool
	done chan error
}

// senders 是同時送封包的執行緒數。
const senders = 2

// startFlood 開始送出 60 位元組的封包。
func startFlood(t *testing.T, base netip.Addr, mask uint32, proto, flags byte) *flood {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec("testdata/flood.o")
	if err != nil {
		t.Fatal(err)
	}
	dev := func(name string) *net.Interface {
		i, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	b4 := base.As4()
	for name, v := range map[string]uint32{"ifindex": uint32(dev("xa").Index), "base": binary.BigEndian.Uint32(b4[:]), "mask": mask} {
		if err := spec.Variables[name].Set(v); err != nil {
			t.Fatal(err)
		}
	}
	f := &flood{done: make(chan error, senders)}
	if f.coll, err = ebpf.NewCollection(spec); err != nil {
		t.Fatal(err)
	}
	if f.link, err = link.AttachXDP(link.XDPOptions{Program: f.coll.Programs["flood"], Interface: dev("gb").Index, Flags: link.XDPDriverMode}); err != nil {
		t.Fatal(err)
	}
	pkt := append(frame{src: "192.0.2.1", proto: proto, flags: flags}.bytes(), 0, 0, 0, 0, 0, 0)
	copy(pkt, dev("xb").HardwareAddr)
	binary.BigEndian.PutUint16(pkt[14+20+2:], 9) // 目的連接埠
	if proto == 17 {
		binary.BigEndian.PutUint16(pkt[14+20+4:], 20) // UDP 長度；檢查碼為 0 代表不檢查
	}
	for i := range senders {
		go func() { f.done <- f.send(pkt, dev("ga").Index, 2+i) }()
	}
	return f
}

// send 用一顆固定的 CPU 重複送出同一個封包。
func (f *flood) send(pkt []byte, ifindex, cpu int) error {
	runtime.LockOSThread() // 不解除鎖定，結束後這個執行緒不會再給其他工作使用
	var set unix.CPUSet
	set.Set(cpu % runtime.NumCPU())
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1); err != nil {
		return err
	}
	to := &unix.SockaddrLinklayer{Ifindex: ifindex, Halen: 6}
	for !f.stop.Load() {
		if err := unix.Sendto(fd, pkt, 0, to); err != nil && err != unix.ENOBUFS && err != unix.EAGAIN {
			return err
		}
	}
	return nil
}

// close 停止送出並釋放資源。
func (f *flood) close(t *testing.T) {
	t.Helper()
	f.stop.Store(true)
	for range senders {
		if err := <-f.done; err != nil {
			t.Fatal(err)
		}
	}
	f.link.Close()
	f.coll.Close()
}

// pinReceiver 讓 xb 的收包固定在一顆 CPU 的專用執行緒，回傳它的執行緒編號。
func pinReceiver(t *testing.T, cpu int) int {
	t.Helper()
	if err := os.WriteFile("/sys/class/net/xb/threaded", []byte("1"), 0); err != nil {
		t.Skipf("需要掛載這個命名空間的 /sys：%v", err)
	}
	ps, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, p := range ps {
		if b, _ := os.ReadFile(p); strings.HasPrefix(string(b), "napi/xb-") {
			pid, err := strconv.Atoi(filepath.Base(filepath.Dir(p)))
			if err != nil {
				t.Fatal(err)
			}
			var set unix.CPUSet
			set.Set(cpu)
			if err := unix.SchedSetaffinity(pid, &set); err != nil {
				t.Fatal(err)
			}
			return pid
		}
	}
	t.Fatal("找不到收包執行緒")
	return 0
}

// cpuTime 讀取一個執行緒累計使用的 CPU 時間（奈秒）。
func cpuTime(t *testing.T, pid int) float64 {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/schedstat", pid))
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestEngineThroughput 以同一套流量比較各模式處理一個封包要花多少 CPU 時間。數字只適合互相比較，
// 虛擬網卡沒有實體網卡的 DMA 與中斷成本，不能當作實機效能。
func TestEngineThroughput(t *testing.T) {
	if os.Getenv("SCRUBD_BENCH") == "" {
		t.Skip("設定 SCRUBD_BENCH=1 並在隔離的網路與掛載命名空間執行，見 README")
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	h, _ := testHybrid(t, Options{Scrub: true, Firewall: true, Limits: Limits{PPS: 20000, SYN: 200, Mbps: 500, Conns: 500}, MaxFeed: 100000})
	must(h.ApplyPolicy(ctx, policy.Policy{Default: "accept"}))
	ip(t, "addr add 198.51.100.1/24 dev xb")
	ip(t, "route add default dev xb")
	if out, err := exec.Command("ethtool", "-K", "xb", "gro", "on").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, k := range []string{"all", "xb"} { // 測試來源都是假的，不能被反向路徑檢查擋掉
		must(os.WriteFile("/proc/sys/net/ipv4/conf/"+k+"/rp_filter", []byte("0"), 0))
	}
	receiver := pinReceiver(t, 1)
	exec.Command("ip", "link", "del", "ga").Run()
	ip(t, "link add ga type veth peer name gb")
	defer exec.Command("ip", "link", "del", "ga").Run()
	ip(t, "link set ga up")
	ip(t, "link set gb up")

	// 兩萬筆動態名單，接近預設來源的實際規模。
	feed := []netip.Prefix{pfx("203.0.113.0/24")}
	for i := range 20000 {
		feed = append(feed, netip.PrefixFrom(netip.AddrFrom4([4]byte{45, byte(i >> 8), byte(i), 7}), 32))
	}
	must(h.SetFeed(ctx, feed))
	var blocks []Block
	for i := range 64 {
		blocks = append(blocks, Block{netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 32), time.Hour})
	}
	must(h.UpdateBlocks(ctx, blocks, nil))

	// 有程式接收時，放行的封包才不會引發大量「無法送達」回應，干擾量測。
	sink, err := net.ListenPacket("udp4", "198.51.100.1:9")
	must(err)
	defer sink.Close()

	xdp := Mode{Mode: ModeXDP, Interfaces: []string{"xb"}}
	for _, traffic := range []struct {
		name         string
		base         string
		mask         uint32
		proto, flags byte
	}{
		{"封鎖名單內的 UDP 洪水", "192.0.2.0", 63, 17, 0},
		{"動態名單內的 UDP 洪水", "203.0.113.0", 255, 17, 0},
		{"64 個來源的 SYN 洪水", "198.18.0.0", 63, 6, 2},
		{"未列名、會放行的 UDP", "198.18.1.0", 255, 17, 0},
	} {
		t.Run(traffic.name, func(t *testing.T) {
			for _, m := range []struct {
				name    string
				mode    Mode
				generic bool
			}{{"nftables", Mode{Mode: ModeNFT}, false}, {"XDP 驅動", xdp, false}, {"XDP 相容", xdp, true}} {
				must(h.SetMode(ctx, m.mode))
				if m.generic { // 虛擬網卡支援驅動模式，要直接指定才能比較
					forceGeneric(t, h.layer, "xb")
				}
				gen := startFlood(t, netip.MustParseAddr(traffic.base), traffic.mask, traffic.proto, traffic.flags)
				time.Sleep(700 * time.Millisecond)
				a, err := h.Observe(ctx)
				must(err)
				start := cpuTime(t, receiver)
				time.Sleep(3 * time.Second)
				b, err := h.Observe(ctx)
				used := cpuTime(t, receiver) - start
				gen.close(t)
				must(err)
				in, dropped := float64(b.Traffic.InPackets-a.Traffic.InPackets), float64(b.Traffic.DroppedPackets-a.Traffic.DroppedPackets)
				if in < 1000 {
					t.Fatalf("%s：幾乎沒有收到封包（%.0f）", m.name, in)
				}
				t.Logf("%s：收到 %.2f Mpps，丟棄 %.0f%%，每個封包 %.0f 奈秒，換算單核心 %.1f Mpps", m.name,
					in/b.Time.Sub(a.Time).Seconds()/1e6, dropped/in*100, used/in, 1e3/(used/in))
			}
		})
	}
}

// TestConnsThroughput 量測連線數檢查在來源不斷更換連接埠時的成本，只啟用這一項限制。
// 每種情況先送一段時間，讓來源達到上限，再量測之後的成本。
func TestConnsThroughput(t *testing.T) {
	if os.Getenv("SCRUBD_BENCH") == "" {
		t.Skip("設定 SCRUBD_BENCH=1 執行")
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	h, _ := testHybrid(t, Options{Scrub: true, Limits: Limits{Conns: 500}})
	ip(t, "addr add 198.51.100.1/24 dev xb")
	if out, err := exec.Command("ethtool", "-K", "xb", "gro", "on").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, k := range []string{"all", "xb"} {
		must(os.WriteFile("/proc/sys/net/ipv4/conf/"+k+"/rp_filter", []byte("0"), 0))
	}
	receiver := pinReceiver(t, 1)
	exec.Command("ip", "link", "del", "ga").Run()
	ip(t, "link add ga type veth peer name gb")
	defer exec.Command("ip", "link", "del", "ga").Run()
	ip(t, "link set ga up")
	ip(t, "link set gb up")
	sink, err := net.ListenPacket("udp4", "198.51.100.1:9")
	must(err)
	defer sink.Close()
	for i, mask := range []uint32{0, 15, 255} { // 各用不同網段，前一輪的連線才不會影響結果
		gen := startFlood(t, netip.AddrFrom4([4]byte{198, 18, byte(10 + i), 0}), mask, 17, 0)
		for _, phase := range []struct {
			name string
			d    time.Duration
		}{{"起初 2 秒", 2 * time.Second}, {"之後 5 秒", 5 * time.Second}} {
			a, err := h.Observe(ctx)
			must(err)
			start := cpuTime(t, receiver)
			time.Sleep(phase.d)
			b, err := h.Observe(ctx)
			must(err)
			in := float64(b.Traffic.InPackets - a.Traffic.InPackets)
			used := (cpuTime(t, receiver) - start) / in
			t.Logf("%3d 個來源，%s：%.3f Mpps，丟棄 %.1f%%，每個封包 %.0f 奈秒", mask+1, phase.name, in/phase.d.Seconds()/1e6,
				float64(b.Traffic.DroppedPackets-a.Traffic.DroppedPackets)/in*100, used)
		}
		gen.close(t)
	}
}
