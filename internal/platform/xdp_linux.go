//go:build linux

package platform

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

//go:generate ./bpf/build.sh

// xdpObject 是編譯好的 XDP 程式，原始碼在 bpf/scrub.c。
//
//go:embed bpf/scrub.o
var xdpObject []byte

// XDP 丟棄的原因，順序與 bpf/scrub.c 的 REASON_* 相同。
var xdpReasons = [...]string{"block", "feed", "syn"}

// xdpDrops 是各原因的累計丟棄量。
type xdpDrops [len(xdpReasons)]counter

// xdpLayer 是一份已載入核心的 XDP 程式與它的名單。啟動時載入一次並重複使用，之後切換模式只需掛載或卸下。
//
// 掛載使用 bpf_link：程式結束或當掉時，核心會自動卸下，不會留下沒人管理的過濾規則。
type xdpLayer struct {
	coll  *ebpf.Collection
	links map[string]*xdpAttach
	prev  map[netip.Prefix]uint64 // 來源 → 上次讀到的超量 SYN 數
	syn   uint64                  // 上次讀到的 SYN 丟棄量，用來判斷這段期間有沒有來源超標
}

// xdpAttach 是一個介面上的掛載。
type xdpAttach struct {
	link  link.Link
	state string
	note  string // 使用相容模式的原因
}

// newXDPLayer 載入 XDP 程式，尚未掛載到任何介面。
func newXDPLayer(o Options) (*xdpLayer, error) {
	// 5.11 以前的核心把 BPF 記憶體算在 memlock 上限；服務設定已放寬，這裡失敗時由載入步驟回報。
	_ = rlimit.RemoveMemlock()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(xdpObject))
	if err != nil {
		return nil, fmt.Errorf("XDP 程式損壞：%w", err)
	}
	for name, v := range map[string]any{"dry_run": flag(o.DryRun), "sampling": flag(o.Sampling), "syn_limit": o.Limits.SYN} {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, err
		}
	}
	blocks, feed := uint32(max(o.MaxBlocks, 1)), uint32(max(o.MaxFeed, 1))
	for name, n := range map[string]uint32{"block4": blocks, "block4_net": blocks, "block6_net": blocks,
		"feed4": feed, "feed4_net": feed, "feed6_net": feed,
		"allow4_net": uint32(len(o.Allow) + 1), "allow6_net": uint32(len(o.Allow) + 1)} {
		spec.Maps[name].MaxEntries = n
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, xdpError("無法載入 XDP 程式", err)
	}
	x := &xdpLayer{coll: coll, links: map[string]*xdpAttach{}, prev: map[netip.Prefix]uint64{}}
	for _, p := range o.Allow {
		if err := x.put("allow", p, uint8(1)); err != nil {
			coll.Close()
			return nil, xdpError("無法寫入允許名單", err)
		}
	}
	return x, nil
}

// flag 把布林值轉成 XDP 程式使用的數字。
func flag(on bool) uint8 {
	if on {
		return 1
	}
	return 0
}

// xdpError 把核心的錯誤轉成使用者看得懂的說明。
func xdpError(what string, err error) error {
	hint := ""
	switch {
	case errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES):
		hint = "權限不足或核心太舊，需要核心支援 CAP_BPF（5.9 以上，或 RHEL 8 系列），且服務設定含有 CAP_BPF、CAP_PERFMON 與 CAP_NET_ADMIN"
	case errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EEXIST):
		hint = "這個介面已有其他 XDP 程式"
	case errors.Is(err, unix.EOPNOTSUPP):
		hint = "網卡驅動不支援 XDP"
	case errors.Is(err, ebpf.ErrNotSupported):
		hint = "核心版本太舊，需要 5.9 以上，或 RHEL 8 系列的 4.18"
	case errors.Is(err, unix.E2BIG):
		hint = "超過 XDP 名單的容量"
	case errors.As(err, new(*ebpf.VerifierError)):
		hint = "核心的檢查程式不接受"
	case errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ERANGE):
		hint = "網卡目前的設定不相容，常見原因是 MTU 過大、開啟了 LRO，或佇列數不足"
	}
	if hint != "" {
		return fmt.Errorf("%s：%s（%w）", what, hint, err)
	}
	return fmt.Errorf("%s：%w", what, err)
}

// xdpNet4 與 xdpNet6 是網段表的鍵，配置必須與 bpf/scrub.c 相同。
type (
	xdpNet4 struct {
		Bits uint32
		Addr [4]byte
	}
	xdpNet6 struct {
		Bits uint32
		Addr [16]byte
	}
)

// slot 找出網段該放在哪一張表，以及它的鍵。允許名單沒有單一位址專用的表。
func (x *xdpLayer) slot(kind string, p netip.Prefix) (*ebpf.Map, any) {
	a := p.Addr()
	switch {
	case a.Is6():
		return x.coll.Maps[kind+"6_net"], xdpNet6{uint32(p.Bits()), a.As16()}
	case p.IsSingleIP() && kind != "allow":
		return x.coll.Maps[kind+"4"], a.As4()
	}
	return x.coll.Maps[kind+"4_net"], xdpNet4{uint32(p.Bits()), a.As4()}
}

// put 寫入一個網段。
func (x *xdpLayer) put(kind string, p netip.Prefix, value any) error {
	m, key := x.slot(kind, p)
	return m.Put(key, value)
}

// del 移除一個網段；原本就不存在時視為成功。
func (x *xdpLayer) del(kind string, p netip.Prefix) error {
	m, key := x.slot(kind, p)
	if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// reset 讓一種名單的內容與 want 完全相同。重新啟用時表內可能留有舊項目，必須先清掉。
func reset[V any](x *xdpLayer, kind string, want map[netip.Prefix]V, value func(V) any) error {
	for _, name := range []string{kind + "4", kind + "4_net", kind + "6_net"} {
		if err := clearMap(x.coll.Maps[name]); err != nil {
			return err
		}
	}
	for p, v := range want {
		if err := x.put(kind, p, value(v)); err != nil {
			return err
		}
	}
	return nil
}

// clearMap 刪除表內所有項目。每次都從頭取第一個，因此刪除期間不會漏掉項目。
func clearMap(m *ebpf.Map) error {
	key := make([]byte, m.KeySize())
	for {
		err := m.NextKey(nil, key)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		if err == nil {
			err = m.Delete(key)
		}
		if err != nil {
			return err
		}
	}
}

// program 依介面種類選擇進入點。ppp0、WireGuard 等介面的封包沒有乙太網路標頭。
func (x *xdpLayer) program(name string) (*ebpf.Program, error) {
	fail := func(err error) (*ebpf.Program, error) {
		return nil, fmt.Errorf("無法判斷 %s 的介面種類：%w", name, err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq(name)
	if err != nil {
		return fail(err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFHWADDR, req); err != nil {
		return fail(err)
	}
	if req.Uint16() == unix.ARPHRD_ETHER { // 回傳的位址結構開頭是介面種類
		return x.coll.Programs["scrub_xdp"], nil
	}
	return x.coll.Programs["scrub_xdp_ip"], nil
}

// attach 掛載到一個介面。優先由網卡驅動執行，驅動無法使用時自動改用核心的相容模式。
func (x *xdpLayer) attach(name string) error {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("找不到網路介面 %s", name)
	}
	if ifc.Flags&net.FlagLoopback != 0 {
		return fmt.Errorf("%s 是回送介面，不能掛載", name)
	}
	prog, err := x.program(name)
	if err != nil {
		return err
	}
	l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: ifc.Index, Flags: link.XDPDriverMode})
	a := &xdpAttach{state: AttachNative}
	// 介面已被其他 XDP 程式占用時，相容模式同樣會衝突，不必再試。
	if err != nil && !errors.Is(err, unix.EBUSY) && !errors.Is(err, unix.EEXIST) {
		a.state, a.note = AttachGeneric, xdpError("驅動無法執行", err).Error()
		l, err = link.AttachXDP(link.XDPOptions{Program: prog, Interface: ifc.Index, Flags: link.XDPGenericMode})
	}
	if err != nil {
		return xdpError("無法在 "+name+" 啟用 XDP", err)
	}
	a.link = l
	x.links[name] = a
	return nil
}

// lost 判斷掛載是否已失效，例如網卡被移除後重新出現。
func (a *xdpAttach) lost() bool {
	info, err := a.link.Info()
	if err != nil {
		return true
	}
	x := info.XDP()
	return x == nil || x.Ifindex == 0
}

// detach 從一個介面卸下。
func (x *xdpLayer) detach(name string) {
	if a := x.links[name]; a != nil {
		a.link.Close()
		delete(x.links, name)
	}
}

// detachAll 從所有介面卸下，程式與統計仍留在核心，可再次啟用。
func (x *xdpLayer) detachAll() {
	for name := range x.links {
		x.detach(name)
	}
}

// close 卸下所有介面並釋放核心資源。
func (x *xdpLayer) close() {
	x.detachAll()
	x.coll.Close()
}

// xdpCount 對應 bpf/scrub.c 的 struct count。
type xdpCount struct{ Packets, Bytes uint64 }

// drops 讀取各原因的丟棄量，加總所有 CPU。
func (x *xdpLayer) drops() (xdpDrops, error) {
	var out xdpDrops
	for i := range out {
		var per []xdpCount
		if err := x.coll.Maps["drops"].Lookup(uint32(i), &per); err != nil {
			return out, fmt.Errorf("讀取 XDP 計數失敗：%w", err)
		}
		for _, c := range per {
			out[i].packets += c.Packets
			out[i].bytes += c.Bytes
		}
	}
	return out, nil
}

// over 找出這段期間 SYN 超量的來源。total 是目前的 SYN 丟棄量，沒有增加時不必讀取明細。
func (x *xdpLayer) over(total uint64, secs float64) ([]Over, error) {
	if total == x.syn {
		return nil, nil
	}
	next, out := map[netip.Prefix]uint64{}, []Over(nil)
	add := func(p netip.Prefix, n uint64) {
		before := x.prev[p]
		if n < before { // 項目被淘汰後重新建立，計數從零開始
			before = 0
		}
		next[p] = n
		if n > before {
			out = append(out, Over{p, "syn", float64(n-before) / secs})
		}
	}
	var n uint64
	var k4 [4]byte
	it := x.coll.Maps["over4"].Iterate()
	for it.Next(&k4, &n) {
		add(netip.PrefixFrom(netip.AddrFrom4(k4), 32), n)
	}
	// 表格持續變動時，核心可能提早結束走訪；已讀到的仍然有效，其餘下個週期再處理。
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, err
	}
	var k6 [8]byte
	it = x.coll.Maps["over6"].Iterate()
	for it.Next(&k6, &n) {
		var a [16]byte
		copy(a[:], k6[:])
		add(netip.PrefixFrom(netip.AddrFrom16(a), 64), n)
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, err
	}
	x.prev, x.syn = next, total
	return out, nil
}

// kernelNow 是核心的單調時鐘，與 XDP 程式使用的相同，不受系統校時影響。
func kernelNow() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) // 參數固定且有效，不會失敗
	return uint64(ts.Nano())
}

// kernelUntil 把剩餘時間換算成核心時鐘的到期時間。
func kernelUntil(ttl time.Duration) uint64 { return kernelNow() + uint64(max(ttl, time.Second)) }
