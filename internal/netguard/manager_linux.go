//go:build linux

package netguard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

const (
	tick       = 5 * time.Second
	alertEvery = 10 * time.Minute // 同一項防護的事件最短間隔，避免攻擊期間洗版
	quietEvery = time.Hour        // 數量很少時的間隔；公開的位址隨時都有零星掃描
	flood      = 1000             // 達到這個封包數才算攻擊，以「注意」等級提出
	maxSources = 10
)

// Manager 維持防護規則，並在介面、位址、路由或 MTU 改變時自動更新。
type Manager struct {
	path   string
	opts   Options
	lines  func() []Line // 多線路設定的線路；可以是 nil
	notify func(level, text string)
	nft    string
	wake   chan struct{}
	setMu  sync.Mutex // 一次只處理一個設定變更；取得順序在 mu 之前

	mu      sync.Mutex
	set     Settings
	full    []netip.Addr
	view    View
	path4   map[string]pathInfo
	applied string // 目前核心內的規則內容
	fault   string
	skipped bool                        // 路由過多，沒有判斷迴圈
	base    map[string]platform.Counter // 規則重建之前的累計
	last    map[string]platform.Counter // 目前這張表的計數
	alerted map[string]alertState
}

// pathInfo 是一條線路的路徑量測結果。
type pathInfo struct {
	mtu  int // 量測當時的介面 MTU；改變後要重新量測
	size int // 0 代表無法判斷
	at   time.Time
}

// alertState 記錄一項防護上次提出事件的時間與當時的計數。
type alertState struct {
	at      time.Time
	packets uint64
	warned  bool // 上次是否以「注意」等級提出
}

// New 載入設定。設定檔有問題時使用預設值，防護不會因此關閉。
func New(path string, o Options, lines func() []Line, notify func(level, text string)) *Manager {
	m := &Manager{path: path, opts: o, lines: lines, notify: notify, wake: make(chan struct{}, 1),
		path4: map[string]pathInfo{}, base: map[string]platform.Counter{}, last: map[string]platform.Counter{}, alerted: map[string]alertState{}}
	// 只從系統目錄尋找執行檔，不受 PATH 影響。
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
			m.nft = p
			break
		}
	}
	var err error
	if m.set, err = load(path); err != nil {
		notify("alert", err.Error())
	}
	return m
}

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "網路防護" }

// Wake 通知線路或介面有變動，立即重新檢查；不會等待。
func (m *Manager) Wake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// SetNAT 更新使用 Full NAT 的轉發目標；這些連線可以從同一條線路進出，不是迴圈。
func (m *Manager) SetNAT(ns []policy.NAT) {
	var full []netip.Addr
	for _, n := range ns {
		if n.Enabled && n.Mode == "full" {
			full = append(full, n.Target)
		}
	}
	slices.SortFunc(full, netip.Addr.Compare)
	m.mu.Lock()
	m.full = slices.Compact(full)
	m.mu.Unlock()
	m.Wake()
}

// Run 維持規則直到 ctx 結束，結束時移除整張表。
func (m *Manager) Run(ctx context.Context) error {
	probed := make(chan struct{})
	go func() {
		defer close(probed)
		m.probeLoop(ctx)
	}()
	defer func() {
		<-probed
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.load(context.Background(), fmt.Sprintf("table inet %s\ndelete table inet %s\n", table, table)); err != nil {
			m.notify("alert", "移除網路防護規則失敗："+err.Error())
		}
	}()
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		m.step(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-m.wake:
		}
	}
}

// load 以單一交易套用規則；任何一行有錯就整批不生效。
func (m *Manager) load(ctx context.Context, script string) error {
	_, err := m.run(ctx, script, "-f", "-")
	return err
}

// run 執行 nft；內容一律由標準輸入傳入，不經過 shell。
func (m *Manager) run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if m.nft == "" {
		return nil, errors.New("找不到 nft，請先安裝 nftables 套件")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.nft, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := stderr.String()
		return nil, fmt.Errorf("nft 執行失敗：%w：%s", err, msg[:min(len(msg), 500)])
	}
	return out, nil
}

// wans 列出設定中的對外線路與使用者另外指定的介面。
func (m *Manager) wans(s Settings) []string {
	out := slices.Clone(s.WANs)
	if m.lines != nil {
		for _, l := range m.lines() {
			out = append(out, l.Iface)
		}
	}
	return out
}

// step 讀取現況，有變動才更新規則，並檢查是否需要提出事件。
func (m *Manager) step(ctx context.Context) {
	m.mu.Lock()
	set := m.set
	m.mu.Unlock()
	v, many, err := readView(m.wans(set)) // 會讀取其他模組的狀態，不可持有鎖
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		m.skipped = many
		err = m.apply(ctx, m.set, v)
	}
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		if m.fault == "" {
			m.notify("alert", "網路防護規則沒有更新，稍後自動重試："+err.Error())
		}
		m.fault = err.Error()
		return
	}
	if m.fault != "" {
		m.notify("info", "網路防護已恢復正常")
	}
	m.fault = ""
	m.watch(ctx, time.Now())
}

// apply 依設定與現況套用規則；內容相同時不更動核心。呼叫者必須持有鎖。
func (m *Manager) apply(ctx context.Context, s Settings, v View) error {
	if m.skipped && s.action(Loop) != ActOff {
		s.Actions = maps.Clone(s.Actions)
		if s.Actions == nil {
			s.Actions = map[string]string{}
		}
		s.Actions[Loop] = ActOff
	}
	v.FullNAT, v.Path = m.full, map[string]int{}
	for _, i := range v.Ifaces {
		if p := m.path4[i.Name]; s.MSS.Probe && p.mtu == i.MTU && p.size > 0 {
			v.Path[i.Name] = p.size
		}
	}
	text := script(s, m.opts, v)
	if text != m.applied {
		if m.applied != "" { // 重建會讓計數歸零，先記下累計
			if cur, err := platform.Counters(table); err == nil {
				for k, c := range cur {
					b := m.base[k]
					m.base[k] = platform.Counter{Packets: b.Packets + c.Packets, Bytes: b.Bytes + c.Bytes}
				}
			}
		}
		if err := m.load(ctx, text); err != nil {
			return err
		}
		m.applied, m.last = text, map[string]platform.Counter{}
	}
	m.view = v
	return nil
}

// total 回傳一個計數器自服務啟動以來的累計。呼叫者必須持有鎖。
func (m *Manager) total(name string) uint64 { return m.base[name].Packets + m.last[name].Packets }

// watch 讀取計數，防護有新的命中時提出事件。呼叫者必須持有鎖。
func (m *Manager) watch(ctx context.Context, now time.Time) {
	cur, err := platform.Counters(table)
	if err == nil && len(cur) == 0 {
		err = errors.New("規則表不存在")
	}
	if err != nil { // 規則被其他程式清掉時，下一輪重新建立
		m.applied, m.fault = "", err.Error()
		return
	}
	m.last = cur
	for _, it := range Items {
		n, a := m.total("g_"+it.ID), m.alerted[it.ID]
		level, every := "info", quietEvery
		if n-a.packets >= flood || it.ID == Loop { // 迴圈代表設定有問題，數量少也要提醒
			level, every = "warn", alertEvery
		}
		// 零星命中之後才開始的洪水要立即提出，不受間隔限制。
		if n == a.packets || now.Sub(a.at) < every && (level != "warn" || a.warned) {
			continue
		}
		verb := "已擋下"
		if m.opts.DryRun || m.set.action(it.ID) != ActBlock {
			verb = "發現（未阻擋）"
		}
		text := fmt.Sprintf("%s%s：%d 個封包", verb, it.Name, n-a.packets)
		if src := m.sources(ctx, it); len(src) > 0 {
			text += "，主要來源 " + src[0].Addr.String()
		}
		m.alerted[it.ID] = alertState{now, n, level == "warn"}
		m.notify(level, text)
	}
}

// Source 是一個觸發防護的來源；IPv6 以 /64 為單位。
type Source struct {
	Addr    netip.Addr `json:"addr"`
	Packets uint64     `json:"packets"`
}

// sources 讀取最近一小時觸發某項防護的來源，由多到少。
func (m *Manager) sources(ctx context.Context, it Item) []Source {
	if !it.src {
		return nil
	}
	var out []Source
	for _, f := range fams {
		raw, err := m.run(ctx, "", "-j", "list", "set", "inet", table, "s_"+it.ID+f.n)
		if err != nil {
			continue // 只供顯示參考
		}
		var doc struct {
			Nftables []struct {
				Set *struct {
					Elem []struct {
						Elem struct {
							Val     netip.Addr
							Counter struct{ Packets uint64 }
						}
					}
				}
			}
		}
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		for _, x := range doc.Nftables {
			if x.Set != nil {
				for _, e := range x.Set.Elem {
					out = append(out, Source{e.Elem.Val, e.Elem.Counter.Packets})
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b Source) int { return cmp.Or(cmp.Compare(b.Packets, a.Packets), a.Addr.Compare(b.Addr)) })
	return out[:min(len(out), maxSources)]
}

// Set 套用並保存設定；失敗時維持原本的設定。
func (m *Manager) Set(ctx context.Context, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	m.setMu.Lock()
	defer m.setMu.Unlock()
	v, _, err := readView(m.wans(s))
	if err != nil {
		return err
	}
	defer m.Wake()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.apply(ctx, s, v); err != nil {
		return err
	}
	if err := policy.WriteFileAtomic(m.path, raw); err != nil {
		return errors.Join(err, m.apply(ctx, m.set, v))
	}
	m.set = s
	return nil
}

// probeLoop 定期量測各對外線路的路徑大小；線路或 MTU 改變時立即重新量測。
func (m *Manager) probeLoop(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		marks := map[string]uint32{}
		if m.lines != nil {
			for _, l := range m.lines() {
				marks[l.Iface] = l.Mark
			}
		}
		m.mu.Lock()
		on, ifs := m.set.MSS.Enabled && m.set.MSS.Probe, slices.Clone(m.view.Ifaces)
		m.mu.Unlock()
		for _, i := range ifs {
			m.mu.Lock()
			old := m.path4[i.Name]
			m.mu.Unlock()
			if !on || !i.WAN || old.mtu == i.MTU && time.Since(old.at) < probeEvery {
				continue
			}
			size, ok := pathMTU(ctx, Line{i.Name, marks[i.Name]}, i.MTU)
			if ctx.Err() != nil {
				return
			}
			if now, err := net.InterfaceByName(i.Name); err != nil || now.MTU != i.MTU {
				continue // 量測期間介面有變動，結果不能用；下一輪重新量測
			}
			p := pathInfo{i.MTU, size, time.Now()}
			if !ok && old.mtu == i.MTU { // 暫時斷線時保留上次的結果
				p.size = old.size
			}
			m.mu.Lock()
			m.path4[i.Name] = p
			m.mu.Unlock()
			if ok && size < i.MTU && size != old.size {
				m.notify("info", fmt.Sprintf("線路 %s 實際只能通過 %d 位元組的封包，已自動調整 MSS", i.Name, size))
			}
			if p.size != old.size {
				m.Wake()
			}
		}
	}
}

// ItemStatus 是一項防護的狀態。
type ItemStatus struct {
	Item
	Action  string   `json:"action"`
	Packets uint64   `json:"packets"`
	Sources []Source `json:"sources,omitempty"`
}

// IfaceStatus 是一個介面的狀態。
type IfaceStatus struct {
	Name string `json:"name"`
	WAN  bool   `json:"wan"`
	MTU  int    `json:"mtu"`
	Path int    `json:"path"` // 實測的路徑大小；0 代表沒有量測或無法判斷
}

// Status 是提供給管理介面的狀態。
type Status struct {
	Settings Settings      `json:"settings"`
	Items    []ItemStatus  `json:"items"`
	Ifaces   []IfaceStatus `json:"ifaces"`
	Clamps   []Clamp       `json:"clamps"`
	MSSHits  uint64        `json:"mss_hits"`
	Hairpin  uint64        `json:"hairpin"` // 自動修正的「內網經外部位址連回」連線數
	Checks   []Check       `json:"checks"`
	Gateway  bool          `json:"gateway"`
	DryRun   bool          `json:"dry_run"`
	NoLoop   bool          `json:"no_loop"` // 路由過多，沒有判斷迴圈
	Fault    string        `json:"fault,omitempty"`
}

// Status 回傳目前狀態。來源位址只提供給管理員。
func (m *Manager) Status(ctx context.Context, sources bool) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, err := platform.Counters(table); err == nil && len(cur) > 0 {
		m.last = cur
	}
	st := Status{Settings: m.set, Clamps: append([]Clamp{}, clamps(m.set, m.view)...), MSSHits: m.total("g_mss"), Hairpin: m.total("g_hairpin"),
		Checks: sysctls(), Gateway: m.opts.Gateway, DryRun: m.opts.DryRun, NoLoop: m.skipped, Fault: m.fault, Ifaces: []IfaceStatus{}}
	for _, it := range Items {
		x := ItemStatus{Item: it, Action: m.set.action(it.ID), Packets: m.total("g_" + it.ID)}
		if sources && x.Packets > 0 {
			x.Sources = m.sources(ctx, it)
		}
		st.Items = append(st.Items, x)
	}
	for _, i := range m.view.Ifaces {
		// 網橋的成員等沒有路由的介面不會直接處理轉送，不必列出。
		if !i.WAN && m.set.MSS.Manual[i.Name] == 0 && !slices.ContainsFunc(m.view.Routes, func(r Route) bool { return r.Iface == i.Name }) {
			continue
		}
		p := m.path4[i.Name]
		if p.mtu != i.MTU {
			p.size = 0
		}
		st.Ifaces = append(st.Ifaces, IfaceStatus{i.Name, i.WAN, i.MTU, p.size})
	}
	return st
}
