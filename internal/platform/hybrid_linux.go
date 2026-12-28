//go:build linux

package platform

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// hybrid 是 nftables 加上可隨時開關的 XDP 層。
//
// nftables 永遠保有完整的規則與名單，XDP 只是提早丟棄同一批封包。因此：
//   - 切換模式不會出現沒有防護的空窗。
//   - XDP 發生任何錯誤時可以直接卸下，防護仍然有效，只是較耗 CPU。
type hybrid struct {
	*nftBackend

	// write 讓名單更新與模式切換依序進行，避免兩邊的名單不一致；取得順序在 mu 之前。
	write  sync.Mutex
	opts   Options
	blocks map[netip.Prefix]uint64 // 封鎖與到期時間（核心時鐘）
	feed   map[netip.Prefix]struct{}
	want   Mode // 使用者選擇的模式

	// mu 保護目前的 XDP 層；只在短時間內持有，不會拖慢流量觀測。
	mu     sync.Mutex
	layer  *xdpLayer // 啟動時載入，之後一直保留；無法載入時為 nil
	noXDP  error     // 無法載入的原因
	active bool      // 是否正在使用 XDP
	fault  string
	seen   time.Time
	check  time.Time
	errs   map[string]string // 介面 → 掛載失敗的原因

	// harden 表示載入 XDP 後要放棄只有載入時才需要的權限。只有正式服務使用，測試會重複載入。
	harden bool
}

// New 建立 Linux 後端，一開始使用 nftables 模式。
func New() (Backend, error) {
	n, err := newNFT()
	if err != nil {
		return nil, err
	}
	h := newHybrid(n)
	h.harden = true
	return h, nil
}

// newHybrid 包裝 nftables 後端。
func newHybrid(n *nftBackend) *hybrid {
	return &hybrid{nftBackend: n, blocks: map[netip.Prefix]uint64{}, feed: map[netip.Prefix]struct{}{},
		want: Mode{Mode: ModeNFT}, errs: map[string]string{}}
}

// Name 回傳目前實際使用的引擎。
func (h *hybrid) Name() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active {
		return "Linux nftables + XDP"
	}
	return h.nftBackend.Name()
}

// notify 回報重要的狀態變化。
func (h *hybrid) notify(level, format string, args ...any) {
	if h.opts.Notify != nil {
		h.opts.Notify(level, fmt.Sprintf(format, args...))
	}
}

// Setup 建立 nftables 規則並清空名單，同時載入 XDP 程式備用；由 SetMode 或 RestoreMode 啟用。
//
// 較舊的核心要求載入程式時具備 CAP_PERFMON，這項權限能讀取核心記憶體。因此只在啟動時載入一次，
// 之後立即放棄，服務執行期間不會持有。無法載入時仍以 nftables 防護，切換時才回報原因。
func (h *hybrid) Setup(ctx context.Context, o Options) error {
	h.write.Lock()
	defer h.write.Unlock()
	h.drop("")
	h.opts, h.want = o, Mode{Mode: ModeNFT}
	clear(h.blocks)
	clear(h.feed)
	if h.layer == nil {
		x, err := newXDPLayer(o)
		h.mu.Lock()
		h.layer, h.noXDP = x, err
		h.mu.Unlock()
	}
	if h.harden {
		if err := dropCap(unix.CAP_PERFMON); err != nil {
			return fmt.Errorf("無法放棄 CAP_PERFMON 權限：%w", err)
		}
	}
	return h.nftBackend.Setup(ctx, o)
}

// dropCap 讓整個程式永久放棄一項系統能力。服務設定的 NoNewPrivileges 會阻止子程式重新取得。
func dropCap(c uintptr) error {
	head := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&head, &data[0]); err != nil {
		return err
	}
	d, bit := &data[c/32], uint32(1)<<(c%32)
	if (d.Effective|d.Permitted|d.Inheritable)&bit == 0 {
		return nil
	}
	d.Effective, d.Permitted, d.Inheritable = d.Effective&^bit, d.Permitted&^bit, d.Inheritable&^bit
	// 系統能力屬於個別執行緒，必須在所有執行緒上一起放棄。
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return e
	}
	return nil
}

// Close 卸下 XDP 並移除 nftables 規則。
func (h *hybrid) Close() error {
	h.write.Lock()
	defer h.write.Unlock()
	h.drop("")
	h.mu.Lock()
	if h.layer != nil {
		h.layer.close()
		h.layer = nil
	}
	h.mu.Unlock()
	return h.nftBackend.Close()
}

// drop 停用 XDP；程式與累計統計仍保留。呼叫者必須持有 write。
func (h *hybrid) drop(fault string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fault = fault
	clear(h.errs)
	if h.active {
		h.layer.detachAll()
		h.active = false
	}
}

// fallback 在 XDP 名單無法更新時改回 nftables。名單不一致可能讓已解除的來源繼續被擋，
// 因此寧可卸下，也不繼續使用。呼叫者必須持有 write。
func (h *hybrid) fallback(cause error) {
	h.drop(cause.Error())
	h.notify("alert", "XDP 發生錯誤，已自動改用 nftables 繼續防護：%v", cause)
}

// build 寫入目前的名單，再掛載到介面。先寫名單再掛載，掛上的瞬間就有完整防護。
// strict 為 true 時，任何一個介面失敗就全部放棄。呼叫者必須持有 write。
func (h *hybrid) build(m Mode, strict bool) error {
	x := h.layer
	if x == nil {
		return h.noXDP
	}
	if err := reset(x, "block", h.blocks, func(until uint64) any { return until }); err != nil {
		return xdpError("無法寫入封鎖名單", err)
	}
	if err := reset(x, "feed", h.feed, func(struct{}) any { return uint8(1) }); err != nil {
		return xdpError("無法寫入動態名單", err)
	}
	if strict {
		if err := stacked(m.Interfaces); err != nil {
			return err
		}
	}
	// 掛載期間 Observe 可能同時讀取統計，因此全程持有 mu；只有切換時才會發生。
	h.mu.Lock()
	defer h.mu.Unlock()
	errs := map[string]string{}
	for _, name := range m.Interfaces {
		if err := x.attach(name); err != nil {
			if strict {
				x.detachAll()
				return err
			}
			errs[name] = err.Error()
		}
	}
	h.active, h.fault, h.errs, h.check = true, "", errs, time.Now()
	return nil
}

// stacked 拒絕同時選擇網卡與建立在它上面的介面（VLAN、bond、bridge）。同一個封包會被計算兩次，SYN 上限等於減半。
func stacked(names []string) error {
	for _, upper := range names {
		for _, lower := range names {
			if _, err := os.Lstat(filepath.Join("/sys/class/net", upper, "lower_"+lower)); err == nil {
				return fmt.Errorf("%s 建立在 %s 上，只能選擇其中一個", upper, lower)
			}
		}
	}
	return nil
}

// SetMode 切換模式；失敗時恢復原本的模式。
func (h *hybrid) SetMode(_ context.Context, m Mode) error {
	if err := m.Validate(); err != nil {
		return err
	}
	h.write.Lock()
	defer h.write.Unlock()
	old := h.want
	h.drop("") // 同一個介面不能同時掛兩份，必須先卸下；這段期間由 nftables 防護
	if m.Mode == ModeXDP {
		if err := h.build(m, true); err != nil {
			if old.Mode == ModeXDP {
				if back := h.build(old, false); back != nil {
					h.fallback(back)
				}
			}
			return err
		}
	}
	h.want = m
	return nil
}

// RestoreMode 在啟動時套用已確認的模式。介面可能還沒出現，因此不因掛載失敗而中止，之後會自動重試。
func (h *hybrid) RestoreMode(_ context.Context, m Mode) {
	h.write.Lock()
	defer h.write.Unlock()
	h.want = m
	if m.Mode != ModeXDP {
		return
	}
	if err := h.build(m, false); err != nil {
		h.fallback(err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, e := range h.errs {
		h.notify("alert", "%s 目前由 nftables 防護，將自動重試：%s", name, e)
	}
}

// ModeStatus 回傳實際的執行狀態。
func (h *hybrid) ModeStatus() ModeStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := ModeStatus{Mode: ModeNFT, Attach: []AttachStatus{}, Fault: h.fault}
	if h.active {
		s.Mode = ModeXDP
		for name, a := range h.layer.links {
			s.Attach = append(s.Attach, AttachStatus{Name: name, State: a.state, Note: a.note})
		}
		for name, e := range h.errs {
			s.Attach = append(s.Attach, AttachStatus{Name: name, State: AttachMissing, Error: e})
		}
		slices.SortFunc(s.Attach, func(a, b AttachStatus) int { return cmp.Compare(a.Name, b.Name) })
	}
	var total xdpDrops
	if h.layer != nil {
		total, _ = h.layer.drops() // 讀不到時只影響畫面上的數字
	}
	for i, c := range total {
		s.Drops = append(s.Drops, DropStat{xdpReasons[i], c.packets, c.bytes})
	}
	return s
}

// UpdateBlocks 更新兩邊的封鎖名單。nftables 失敗時回報錯誤，由上層重建。
func (h *hybrid) UpdateBlocks(ctx context.Context, add []Block, del []netip.Prefix) error {
	h.write.Lock()
	defer h.write.Unlock()
	if err := h.nftBackend.UpdateBlocks(ctx, add, del); err != nil {
		return err
	}
	h.applyBlocks(add, del)
	return nil
}

// ResetBlocks 以 all 取代兩邊的封鎖名單。
func (h *hybrid) ResetBlocks(ctx context.Context, all []Block) error {
	h.write.Lock()
	defer h.write.Unlock()
	if err := h.nftBackend.ResetBlocks(ctx, all); err != nil {
		return err
	}
	keep := make(map[netip.Prefix]bool, len(all))
	for _, b := range all {
		keep[b.Prefix] = true
	}
	var gone []netip.Prefix
	for p := range h.blocks {
		if !keep[p] {
			gone = append(gone, p)
		}
	}
	h.applyBlocks(all, gone)
	return nil
}

// applyBlocks 更新自己的紀錄與 XDP 名單。先移除再加入，名單接近上限時才放得下。呼叫者必須持有 write。
func (h *hybrid) applyBlocks(add []Block, del []netip.Prefix) {
	var errs []error
	for _, p := range del {
		delete(h.blocks, p)
		if h.active {
			errs = append(errs, h.layer.del("block", p))
		}
	}
	for _, b := range add {
		until := kernelUntil(b.TTL)
		h.blocks[b.Prefix] = until
		if h.active {
			errs = append(errs, h.layer.put("block", b.Prefix, until))
		}
	}
	// 大量項目同時失敗時只取第一個，訊息才不會過長。
	if i := slices.IndexFunc(errs, func(e error) bool { return e != nil }); i >= 0 {
		h.fallback(fmt.Errorf("無法更新封鎖名單：%w", errs[i]))
	}
}

// SetFeed 取代兩邊的動態名單；XDP 只寫入有變動的項目。
func (h *hybrid) SetFeed(ctx context.Context, ps []netip.Prefix) error {
	h.write.Lock()
	defer h.write.Unlock()
	if err := h.nftBackend.SetFeed(ctx, ps); err != nil {
		return err
	}
	next := make(map[netip.Prefix]struct{}, len(ps))
	for _, p := range ps {
		next[p] = struct{}{}
	}
	old := h.feed
	h.feed = next
	if !h.active {
		return nil
	}
	for p := range old {
		if _, ok := next[p]; !ok {
			if err := h.layer.del("feed", p); err != nil {
				h.fallback(fmt.Errorf("無法更新動態名單：%w", err))
				return nil
			}
		}
	}
	for p := range next {
		if _, ok := old[p]; !ok {
			if err := h.layer.put("feed", p, uint8(1)); err != nil {
				h.fallback(fmt.Errorf("無法更新動態名單：%w", err))
				return nil
			}
		}
	}
	return nil
}

// Observe 合併兩邊的統計。XDP 丟棄的封包不會進入 nftables，因此入向與丟棄都要加上。
func (h *hybrid) Observe(ctx context.Context) (Snapshot, error) {
	s, err := h.nftBackend.Observe(ctx)
	if err != nil {
		return s, err
	}
	h.maintain()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.layer != nil {
		now, err := h.layer.drops()
		if err != nil {
			return s, err
		}
		over, err := h.layer.over(now[len(now)-1].packets, max(s.Time.Sub(h.seen).Seconds(), 0.001))
		if err != nil {
			return s, err
		}
		s.Over, h.seen = append(s.Over, over...), s.Time
		for _, c := range now {
			s.Traffic.InPackets += c.packets
			s.Traffic.InBytes += c.bytes
			s.Traffic.DroppedPackets += c.packets
			s.Traffic.DroppedBytes += c.bytes
		}
	}
	return s, nil
}

// attachEvery 是檢查掛載狀態的間隔。
const attachEvery = 10 * time.Second

// maintain 定期確認每個介面仍掛著 XDP；網卡重新出現或先前失敗時自動重試。
func (h *hybrid) maintain() {
	// 正在切換或更新名單時先跳過，不讓流量觀測等待。
	if !h.write.TryLock() {
		return
	}
	defer h.write.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.active || time.Since(h.check) < attachEvery {
		return
	}
	h.check = time.Now()
	for _, name := range h.want.Interfaces {
		if a := h.layer.links[name]; a != nil {
			if !a.lost() {
				continue
			}
			h.layer.detach(name)
		}
		_, known := h.errs[name]
		if err := h.layer.attach(name); err != nil {
			h.errs[name] = err.Error()
			if !known {
				h.notify("alert", "%s 的 XDP 已中斷，暫由 nftables 防護：%v", name, err)
			}
			continue
		}
		delete(h.errs, name)
		h.notify("info", "%s 已恢復 XDP", name)
	}
}
