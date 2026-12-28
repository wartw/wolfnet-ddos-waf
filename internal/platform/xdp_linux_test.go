//go:build linux

package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"scrubd/internal/policy"
)

// XDP 的處理結果，數值由核心定義。
const (
	xdpDrop = 1
	xdpPass = 2
)

// frame 組出一個測試用的乙太網路封包。
type frame struct {
	src   string
	vlan  int  // VLAN 層數
	proto byte // 6 為 TCP、17 為 UDP
	flags byte // TCP 旗標
	frag  uint16
	opts  int // IPv4 選項的位元組數
	pppoe bool
}

// bytes 產生封包內容。
func (f frame) bytes() []byte {
	b := make([]byte, 12)
	for range f.vlan {
		b = append(b, 0x81, 0, 0, 5)
	}
	ip, v4 := f.packet(), netip.MustParseAddr(f.src).Is4()
	switch {
	case f.pppoe && v4:
		b = append(b, 0x88, 0x64, 0x11, 0, 0, 1, 0, byte(len(ip)+2), 0, 0x21)
	case f.pppoe:
		b = append(b, 0x88, 0x64, 0x11, 0, 0, 1, 0, byte(len(ip)+2), 0, 0x57)
	case v4:
		b = append(b, 8, 0)
	default:
		b = append(b, 0x86, 0xdd)
	}
	return append(b, ip...)
}

// packet 產生從 IP 標頭開始的內容。
func (f frame) packet() []byte {
	src := netip.MustParseAddr(f.src)
	l4 := make([]byte, 20)
	l4[12], l4[13] = 0x50, f.flags
	if src.Is4() {
		ip := make([]byte, 20+f.opts)
		ip[0], ip[8], ip[9] = byte(0x40|len(ip)/4), 64, f.proto
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(l4)))
		binary.BigEndian.PutUint16(ip[6:], f.frag)
		copy(ip[12:], src.AsSlice())
		copy(ip[16:], []byte{198, 51, 100, 1})
		return append(ip, l4...)
	}
	ip := make([]byte, 40)
	ip[0], ip[5], ip[6], ip[7] = 0x60, byte(len(l4)), f.proto, 64
	copy(ip[8:], src.AsSlice())
	copy(ip[24:], netip.MustParseAddr("2001:db8::1").AsSlice())
	return append(ip, l4...)
}

// testLayer 載入 XDP 程式但不掛載。
func testLayer(t *testing.T, o Options) *xdpLayer {
	t.Helper()
	needRoot(t)
	o.MaxBlocks, o.MaxFeed = 100, 100
	x, err := newXDPLayer(o)
	if err != nil {
		t.Fatalf("%+v", err)
	}
	t.Cleanup(func() { x.close() })
	return x
}

// verdict 把封包送進 XDP 程式並檢查結果。
func verdict(t *testing.T, x *xdpLayer, pkt []byte, want uint32) {
	t.Helper()
	if got, err := x.coll.Programs["scrub_xdp"].Run(&ebpf.RunOptions{Data: pkt}); err != nil || got != want {
		t.Fatalf("結果 %d（%v），應為 %d：%x", got, err, want, pkt)
	}
}

// TestXDPVerdicts 確認 XDP 程式對名單、允許名單、VLAN 與到期封鎖的判斷。
func TestXDPVerdicts(t *testing.T) {
	x := testLayer(t, Options{Allow: []netip.Prefix{pfx("203.0.113.99/32"), pfx("2001:db8:bad:1::/64")}})
	for p, ttl := range map[string]time.Duration{"203.0.113.5/32": time.Hour, "203.0.113.0/24": time.Hour, "2001:db8:bad::/48": time.Hour, "192.0.2.7/32": -time.Hour} {
		until := kernelUntil(time.Hour)
		if ttl < 0 {
			until = kernelNow() - 1
		}
		if err := x.put("block", pfx(p), until); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"198.18.0.1/32", "198.19.0.0/16", "2001:db8:feed::/48"} {
		if err := x.put("feed", pfx(p), uint8(1)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		f    frame
		want uint32
	}{
		{frame{src: "203.0.113.5", proto: 17}, xdpDrop},
		{frame{src: "203.0.113.200", proto: 6, flags: 0x10}, xdpDrop},
		{frame{src: "203.0.113.200", proto: 17, vlan: 1}, xdpDrop},
		{frame{src: "203.0.113.200", proto: 17, vlan: 2}, xdpDrop},
		{frame{src: "203.0.113.200", proto: 17, vlan: 3}, xdpPass}, // 看不懂的一律交給 nftables
		{frame{src: "203.0.113.99", proto: 17}, xdpPass},           // 允許名單優先
		{frame{src: "192.0.2.7", proto: 17}, xdpPass},              // 已到期
		{frame{src: "192.0.2.8", proto: 17}, xdpPass},
		{frame{src: "198.18.0.1", proto: 1}, xdpDrop},
		{frame{src: "198.18.0.2", proto: 1}, xdpPass},
		{frame{src: "198.19.44.1", proto: 17}, xdpDrop},
		{frame{src: "2001:db8:bad:2::1", proto: 17}, xdpDrop},
		{frame{src: "2001:db8:bad:1::1", proto: 17}, xdpPass},
		{frame{src: "2001:db8:feed::9", proto: 17, vlan: 1}, xdpDrop},
		{frame{src: "2001:db8::9", proto: 17}, xdpPass},
		{frame{src: "203.0.113.5", proto: 17, pppoe: true}, xdpDrop},
		{frame{src: "203.0.113.200", proto: 17, pppoe: true, vlan: 1}, xdpDrop},
		{frame{src: "203.0.113.99", proto: 17, pppoe: true}, xdpPass},
		{frame{src: "2001:db8:feed::9", proto: 17, pppoe: true}, xdpDrop},
	} {
		verdict(t, x, c.f.bytes(), c.want)
	}
	d, err := x.drops()
	if err != nil || d[0].packets != 7 || d[1].packets != 4 || d[2].packets != 0 || d[0].bytes != 6*40+60 {
		t.Fatal(d, err)
	}
	if err := x.del("block", pfx("203.0.113.5/32")); err != nil {
		t.Fatal(err)
	}
	if err := x.del("block", pfx("203.0.113.0/24")); err != nil {
		t.Fatal(err)
	}
	verdict(t, x, frame{src: "203.0.113.5", proto: 17}.bytes(), xdpPass)
	// 任何長度的截短或畸形封包都不能讓程式誤丟。
	for _, f := range []frame{{src: "192.0.2.8", proto: 6, flags: 2, vlan: 1}, {src: "192.0.2.8", proto: 6, flags: 2, pppoe: true}} {
		full := f.bytes()
		for n := 14; n < len(full); n++ {
			verdict(t, x, full[:n], xdpPass)
		}
	}
}

// TestXDPTunnel 以真正的 tun 介面確認沒有乙太網路標頭的封包也能正確過濾；ppp0 與 WireGuard 屬於同一類。
func TestXDPTunnel(t *testing.T) {
	x := testLayer(t, Options{})
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skip("沒有 tun 裝置：", err)
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq("xtun")
	if err != nil {
		t.Fatal(err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		t.Skip("無法建立 tun：", err)
	}
	ip(t, "link set xtun up")
	for p, kind := range map[string]string{"203.0.113.5/32": "block", "198.18.0.0/15": "feed"} {
		v := any(uint8(1))
		if kind == "block" {
			v = kernelUntil(time.Hour)
		}
		if err := x.put(kind, pfx(p), v); err != nil {
			t.Fatal(err)
		}
	}
	if err := x.attach("xtun"); err != nil {
		t.Fatal(err)
	}
	t.Logf("掛載狀態 %s", x.links["xtun"].state)
	for src, n := range map[string]int{"203.0.113.5": 7, "198.18.3.3": 4, "192.0.2.8": 9} {
		for range n {
			if _, err := unix.Write(fd, frame{src: src, proto: 17}.packet()); err != nil {
				t.Fatal(err)
			}
		}
	}
	time.Sleep(200 * time.Millisecond)
	if d, err := x.drops(); err != nil || d[0].packets != 7 || d[1].packets != 4 {
		t.Fatal(d, err)
	}
}

// TestDropCap 確認放棄的權限在所有執行緒與之後啟動的子程式都不存在。
func TestDropCap(t *testing.T) {
	needRoot(t)
	if os.Getenv("SCRUBD_DROPCAP") == "" { // 權限放棄後無法恢復，因此在子程式內測試
		cmd := exec.Command(os.Args[0], "-test.run=^TestDropCap$", "-test.v")
		cmd.Env = append(os.Environ(), "SCRUBD_DROPCAP=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := dropCap(unix.CAP_PERFMON); errors.Is(err, unix.ENOTSUP) {
		t.Skip("競態檢查使用 cgo，無法測試；正式版不使用 cgo")
	} else if err != nil {
		t.Fatal(err)
	}
	has := func(status []byte) bool {
		for line := range strings.Lines(string(status)) {
			if v, ok := strings.CutPrefix(line, "CapPrm:"); ok {
				n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
				return err != nil || n&(1<<unix.CAP_PERFMON) != 0
			}
		}
		return true
	}
	tasks, _ := filepath.Glob("/proc/self/task/*/status")
	for _, p := range tasks {
		if b, err := os.ReadFile(p); err == nil && has(b) {
			t.Error("執行緒仍有權限", p)
		}
	}
	// 子程式要從已鎖定 NoNewPrivs 的執行緒啟動；systemd 會在程式開始前就對整個服務設定。
	if out, err := exec.Command("cat", "/proc/self/status").Output(); err != nil || (strings.Contains(string(out), "NoNewPrivs:\t1") && has(out)) {
		t.Error("子程式重新取得權限", err)
	}
}

// TestXDPSyn 確認 SYN 限速的範圍、超量回報與視窗重置。
func TestXDPSyn(t *testing.T) {
	x := testLayer(t, Options{Limits: Limits{SYN: 5}, Allow: []netip.Prefix{pfx("192.0.2.99/32")}})
	run := func(f frame, n int) (dropped int) {
		for range n {
			got, err := x.coll.Programs["scrub_xdp"].Run(&ebpf.RunOptions{Data: f.bytes()})
			if err != nil {
				t.Fatal(err)
			}
			if got == xdpDrop {
				dropped++
			}
		}
		return
	}
	for name, c := range map[string]struct {
		f    frame
		want int
	}{
		"SYN":         {frame{src: "192.0.2.1", proto: 6, flags: 0x02}, 15},
		"帶 ECN 的 SYN": {frame{src: "192.0.2.2", proto: 6, flags: 0xc2}, 15},
		"帶 IP 選項":     {frame{src: "192.0.2.6", proto: 6, flags: 0x02, opts: 8}, 0},
		"IPv6":        {frame{src: "2001:db8:1:2::1", proto: 6, flags: 0x02}, 15},
		"SYN-ACK":     {frame{src: "192.0.2.3", proto: 6, flags: 0x12}, 0},
		"UDP":         {frame{src: "192.0.2.4", proto: 17, flags: 0x02}, 0},
		"後續分段":        {frame{src: "192.0.2.5", proto: 6, flags: 0x02, frag: 100}, 0},
		"允許名單":        {frame{src: "192.0.2.99", proto: 6, flags: 0x02}, 0},
	} {
		if got := run(c.f, 20); got != c.want {
			t.Errorf("%s 丟棄 %d 個，應為 %d", name, got, c.want)
		}
	}
	// 同一個 /64 換位址不能重新計算。
	if run(frame{src: "2001:db8:1:2::2", proto: 6, flags: 2}, 1) != 1 {
		t.Error("同一個 IPv6 /64 應合併計算")
	}
	d, err := x.drops()
	if err != nil {
		t.Fatal(err)
	}
	over, err := x.over(d[2].packets, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[netip.Prefix]float64{}
	for _, o := range over {
		got[o.Source] = o.Excess
	}
	if len(got) != 3 || got[pfx("192.0.2.1/32")] != 15 || got[pfx("2001:db8:1:2::/64")] != 16 {
		t.Fatal(got)
	}
	if over, _ := x.over(d[2].packets, 1); len(over) != 0 {
		t.Fatal("沒有新增時不應重複回報", over)
	}
	time.Sleep(time.Second)
	if run(frame{src: "192.0.2.1", proto: 6, flags: 2}, 5) != 0 {
		t.Error("下一秒應重新計算")
	}
}

// TestXDPOptions 確認觀察模式完全不丟棄，且留樣時每秒只放行少量給 nftables。
func TestXDPOptions(t *testing.T) {
	pkt := frame{src: "203.0.113.5", proto: 17}.bytes()
	x := testLayer(t, Options{DryRun: true})
	if err := x.put("block", pfx("203.0.113.5/32"), kernelUntil(time.Hour)); err != nil {
		t.Fatal(err)
	}
	verdict(t, x, pkt, xdpPass)
	x = testLayer(t, Options{Sampling: true})
	if err := x.put("block", pfx("203.0.113.5/32"), kernelUntil(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Repeat 在同一顆 CPU 上連續執行，額度用完後都應丟棄。
	if got, err := x.coll.Programs["scrub_xdp"].Run(&ebpf.RunOptions{Data: pkt, Repeat: 1000}); err != nil || got != xdpDrop {
		t.Fatal(got, err)
	}
	if d, err := x.drops(); err != nil || d[0].packets < 900 || d[0].packets >= 1000 {
		t.Fatal(d, err)
	}
}

// ip 執行 ip 指令。
func ip(t testing.TB, args string) {
	t.Helper()
	if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s：%v %s", args, err, out)
	}
}

// testHybrid 建立完整後端與一對相連的虛擬網卡 xa、xb。
func testHybrid(t *testing.T, o Options) (*hybrid, *[]string) {
	t.Helper()
	n := needRoot(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("需要 iproute2")
	}
	h, notes := newHybrid(n), &[]string{}
	o.MaxBlocks, o.MaxFeed = 100, max(o.MaxFeed, 100)
	o.Notify = func(level, text string) { *notes = append(*notes, level+" "+text) }
	if err := h.Setup(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	exec.Command("ip", "link", "del", "xa").Run()
	ip(t, "link add xa type veth peer name xb")
	ip(t, "link set xa up")
	ip(t, "link set xb up")
	t.Cleanup(func() {
		h.Close()
		exec.Command("ip", "link", "del", "xa").Run()
	})
	return h, notes
}

// TestModeSwitch 確認切換前後名單一致、統計不歸零，失敗時維持原本的模式。
func TestModeSwitch(t *testing.T) {
	ctx := context.Background()
	h, notes := testHybrid(t, Options{Scrub: true, Firewall: true, Limits: Limits{SYN: 100}})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, b := pfx("203.0.113.9/32"), pfx("203.0.114.0/24")
	must(h.UpdateBlocks(ctx, []Block{{a, time.Hour}}, nil))
	must(h.SetFeed(ctx, []netip.Prefix{pfx("198.18.0.0/15"), pfx("192.0.2.1/32")}))
	xdp := Mode{Mode: ModeXDP, Interfaces: []string{"xa"}}
	must(h.SetMode(ctx, xdp))
	if s := h.ModeStatus(); s.Mode != ModeXDP || len(s.Attach) != 1 || s.Attach[0].State != AttachNative {
		t.Fatalf("%+v", s)
	}
	pkt := func(src string) []byte { return frame{src: src, proto: 17}.bytes() }
	verdict(t, h.layer, pkt("203.0.113.9"), xdpDrop) // 切換前的名單要一併帶過去
	verdict(t, h.layer, pkt("198.18.5.5"), xdpDrop)
	must(h.UpdateBlocks(ctx, []Block{{b, time.Hour}}, []netip.Prefix{a}))
	must(h.SetFeed(ctx, []netip.Prefix{pfx("192.0.2.1/32"), pfx("100.64.0.0/10")}))
	verdict(t, h.layer, pkt("203.0.113.9"), xdpPass)
	verdict(t, h.layer, pkt("203.0.114.9"), xdpDrop)
	verdict(t, h.layer, pkt("198.18.5.5"), xdpPass)
	verdict(t, h.layer, pkt("100.64.1.1"), xdpDrop)
	must(h.ResetBlocks(ctx, []Block{{a, time.Hour}}))
	verdict(t, h.layer, pkt("203.0.114.9"), xdpPass)
	verdict(t, h.layer, pkt("203.0.113.9"), xdpDrop)

	before, err := h.Observe(ctx)
	must(err)
	if before.Traffic.DroppedPackets != 5 || before.Traffic.InPackets < 5 {
		t.Fatalf("%+v", before.Traffic)
	}
	// 不存在的介面：切換失敗，原本的模式與名單都要還在。
	if h.SetMode(ctx, Mode{Mode: ModeXDP, Interfaces: []string{"xa", "nope0"}}) == nil {
		t.Fatal("應拒絕不存在的介面")
	}
	ip(t, "link add xd type bridge")
	defer ip(t, "link del xd")
	ip(t, "link set xa master xd")
	if err := h.SetMode(ctx, Mode{Mode: ModeXDP, Interfaces: []string{"xa", "xd"}}); err == nil || !strings.Contains(err.Error(), "建立在") {
		t.Fatal("應拒絕互相重疊的介面", err)
	}
	if s := h.ModeStatus(); s.Mode != ModeXDP || s.Attach[0].Name != "xa" || h.want.Interfaces[0] != "xa" {
		t.Fatalf("%+v", s)
	}
	verdict(t, h.layer, pkt("203.0.113.9"), xdpDrop)
	ip(t, "link set xa nomaster")
	must(h.SetMode(ctx, Mode{Mode: ModeNFT}))
	if s, err := h.Observe(ctx); err != nil || s.Traffic.DroppedPackets != 6 || h.ModeStatus().Mode != ModeNFT {
		t.Fatalf("%+v %v", s.Traffic, err)
	}
	// 停用期間變動的名單，重新啟用時不能留下舊項目。
	must(h.ResetBlocks(ctx, []Block{{b, time.Hour}}))
	must(h.SetFeed(ctx, nil))
	must(h.SetMode(ctx, xdp))
	verdict(t, h.layer, pkt("203.0.113.9"), xdpPass)
	verdict(t, h.layer, pkt("100.64.1.1"), xdpPass)
	verdict(t, h.layer, pkt("203.0.114.9"), xdpDrop)
	// 橋接裝置沒有驅動支援，應自動使用相容模式。
	must(h.SetMode(ctx, Mode{Mode: ModeXDP, Interfaces: []string{"xd"}}))
	if s := h.ModeStatus(); s.Attach[0].State != AttachGeneric || s.Attach[0].Note == "" {
		t.Fatalf("%+v", s)
	}
	must(h.ApplyPolicy(ctx, policy.Policy{Default: "accept"}))
	if len(*notes) != 0 {
		t.Fatal(*notes)
	}
}

// TestModeRecovery 確認網卡消失後自動重試，以及名單寫入失敗時退回 nftables。
func TestModeRecovery(t *testing.T) {
	ctx := context.Background()
	h, notes := testHybrid(t, Options{Scrub: true})
	step := func() ModeStatus {
		t.Helper()
		h.check = time.Time{}
		if _, err := h.Observe(ctx); err != nil {
			t.Fatal(err)
		}
		return h.ModeStatus()
	}
	h.RestoreMode(ctx, Mode{Mode: ModeXDP, Interfaces: []string{"xa", "xz"}})
	if s := h.ModeStatus(); s.Mode != ModeXDP || s.Attach[0].State != AttachNative || s.Attach[1].State != AttachMissing || len(*notes) != 1 {
		t.Fatalf("%+v %v", s, *notes)
	}
	ip(t, "link del xa")
	if s := step(); s.Attach[0].State != AttachMissing || len(*notes) != 2 {
		t.Fatalf("%+v %v", s, *notes)
	}
	step()
	if len(*notes) != 2 {
		t.Fatal("同一個問題不應重複通知", *notes)
	}
	ip(t, "link add xa type veth peer name xz")
	if s := step(); s.Attach[0].State != AttachNative || s.Attach[1].State != AttachNative || len(*notes) != 4 {
		t.Fatalf("%+v %v", s, *notes)
	}
	var many []Block
	for i := range 101 { // 超過 XDP 名單容量
		many = append(many, Block{netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 32), time.Hour})
	}
	if err := h.UpdateBlocks(ctx, many, nil); err != nil {
		t.Fatal("nftables 已成功時不應回報錯誤", err)
	}
	if s := h.ModeStatus(); s.Mode != ModeNFT || s.Fault == "" || !strings.HasPrefix((*notes)[len(*notes)-1], "alert") {
		t.Fatalf("%+v %v", s, *notes)
	}
}

// TestModeValidate 確認不合法的模式會被拒絕。
func TestModeValidate(t *testing.T) {
	for _, m := range []Mode{{}, {Mode: "dpdk"}, {Mode: ModeXDP}, {Mode: ModeXDP, Interfaces: []string{"lo"}},
		{Mode: ModeXDP, Interfaces: []string{"a b"}}, {Mode: ModeXDP, Interfaces: []string{"eth0", "eth0"}}} {
		if m.Validate() == nil {
			t.Errorf("應拒絕 %+v", m)
		}
	}
	if err := (Mode{Mode: ModeXDP, Interfaces: []string{"eth0.10", "enp1s0f0"}}).Validate(); err != nil {
		t.Error(err)
	}
}

// forceGeneric 改用相容模式掛載，即使驅動支援。
func forceGeneric(t *testing.T, x *xdpLayer, name string) {
	t.Helper()
	x.detach(name)
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	l, err := link.AttachXDP(link.XDPOptions{Program: x.coll.Programs["scrub_xdp"], Interface: ifc.Index, Flags: link.XDPGenericMode})
	if err != nil {
		t.Fatal(err)
	}
	x.links[name] = &xdpAttach{link: l, state: AttachGeneric}
}
