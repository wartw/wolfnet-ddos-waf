// Package autoopen 讓啟用的功能自動在主機防火牆放行所需的連接埠，停用時收回。
//
// 主機上可能同時有好幾套防火牆（firewalld、ufw、iptables、自訂的 nftables），
// 封包必須全部通過才能到達服務，因此每一套都要放行。原則：
//   - 只新增自己標記過的放行規則，不更改、不刪除使用者的任何規則。
//   - 排在使用者的規則之後；使用者明確封鎖的來源仍然被封鎖。
//   - 使用者已經替某個連接埠寫過規則時就不介入，避免把刻意限制的範圍放寬。
//   - 放行內容不寫入各防火牆的永久設定；服務停止後就恢復原狀。
//     唯一的例外是 firewalld 的轉送政策：永久設定中會有一份空的政策，本身沒有作用。
package autoopen

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/core"
)

// Port 是一項功能需要接受連入的連接埠。Ifaces 與 Src 空白代表不限制；同時填寫時兩者都要符合。
type Port struct {
	Name   string         `json:"name"`
	Proto  string         `json:"proto"` // tcp 或 udp
	Port   uint16         `json:"port"`
	Dst    netip.Addr     `json:"dst,omitzero"` // 只監聽單一位址時填寫
	Ifaces []string       `json:"ifaces"`
	Src    []netip.Prefix `json:"src"`
	// Near 是 Ifaces 上的內部網段。firewalld 只能依區域放行，區域內混有其他介面時改用它限制來源。
	Near []netip.Prefix `json:"-"`
}

// Forward 是一條連接埠轉送的目標；只放行經過轉送的連線。
type Forward struct {
	Proto  string
	Lo, Hi uint16
	Target netip.Addr
}

// Want 是目前應該放行的內容。
type Want struct {
	Ports    []Port
	Forwards []Forward
	Transit  Transit // 當閘道時的一般轉送流量
}

// kept 代表使用者已有自己的規則，本系統沒有更改。
type kept map[string]bool

// portKey 是 kept 的鍵。
func portKey(proto string, port uint16) string { return fmt.Sprintf("%s/%d", proto, port) }

// firewall 是主機上的一套防火牆。
type firewall interface {
	name() string
	// sync 讓這套防火牆內屬於本系統的規則與 w 一致。沒有使用這套防火牆時 active 為 false。
	sync(ctx context.Context, w Want) (k kept, active bool, err error)
}

// Row 是介面上顯示的一項放行。
type Row struct {
	Port
	Kept []string `json:"kept"` // 沿用使用者規則的防火牆
}

// Status 是目前的狀態。
type Status struct {
	Enabled   bool     `json:"enabled"`
	Ports     []Row    `json:"ports"`
	Firewalls []string `json:"firewalls"` // 偵測到並已同步的防火牆
	Errors    []string `json:"errors"`
	Transit   string   `json:"transit"` // 轉送流量的放行方式：空白、out（只由內往外）或 policy（全部由本系統的規則決定）
}

// Manager 定期核對並同步各防火牆。
type Manager struct {
	want    func() Want
	own     func(ctx context.Context, ports []Port) (kept, error) // 本系統自己的防火牆
	events  *core.Events
	enabled bool
	fws     []firewall
	kick    chan struct{}

	mu     sync.Mutex
	status Status
	last   map[string]string // 防火牆 → 上次的錯誤，避免重複告警
}

const (
	pollEvery  = 3 * time.Second  // 檢查功能是否開關、內部網段是否改變
	checkEvery = 20 * time.Second // 核對規則是否被重新載入的防火牆清掉
)

// OwnName 是本系統自己的防火牆在介面上的名稱。
const OwnName = "本系統的防火牆規則"

// New 建立管理員。want 必須能重複呼叫且不可阻塞；own 為 nil 代表沒有啟用本系統的防火牆。
// enabled 為 false 時只清除先前留下的規則。
func New(enabled bool, want func() Want, own func(context.Context, []Port) ([]string, error), ev *core.Events) *Manager {
	m := &Manager{want: want, events: ev, enabled: enabled, kick: make(chan struct{}, 1), last: map[string]string{},
		fws: []firewall{&firewalld{}, newIPTables("ip"), newIPTables("ip6"), newLegacy("ip"), newLegacy("ip6"), nftables{}}}
	if own != nil {
		m.own = func(ctx context.Context, ps []Port) (kept, error) {
			ks, err := own(ctx, ps)
			k := kept{}
			for _, s := range ks {
				k[s] = true
			}
			return k, err
		}
	}
	return m
}

// Key 是 own 回傳「沿用使用者規則」時使用的格式。
func Key(p Port) string { return portKey(p.Proto, p.Port) }

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "自動放行" }

// Kick 要求立即核對，用於功能剛開啟或關閉時。
func (m *Manager) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Run 持續同步直到 ctx 結束，結束時收回所有放行。
func (m *Manager) Run(ctx context.Context) error {
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	seen, checked, first := "", time.Time{}, true
	for {
		w := Want{}
		if m.enabled {
			w = m.want()
		}
		key, _ := json.Marshal(w)
		if first || string(key) != seen || (m.enabled && time.Since(checked) > checkEvery) {
			m.sync(ctx, w)
			if first || string(key) != seen {
				m.announce()
			}
			seen, checked, first = string(key), time.Now(), false
		}
		select {
		case <-ctx.Done():
			// 服務停止後沒有程式在聽，放行沒有意義；ctx 已結束，所以另外計時。
			end, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			m.sync(end, Want{})
			return nil
		case <-t.C:
		case <-m.kick:
			checked = time.Time{}
		}
	}
}

// Clear 移除本系統留下的所有放行規則，用於異常結束後的清理。
func Clear(ctx context.Context) {
	m := New(false, nil, nil, core.NewEvents(10))
	m.sync(ctx, Want{})
	for _, f := range m.fws {
		if d, ok := f.(*firewalld); ok {
			if err := d.dropPolicy(ctx); err != nil {
				slog.Warn("無法刪除 firewalld 的轉送政策", "policy", policyName, "err", err)
			}
		}
	}
}

// announce 記錄同步後的結果。沿用使用者規則的連接埠分開列出，避免誤以為已經放行。
func (m *Manager) announce() {
	var opened, left []string
	for _, r := range m.Status().Ports {
		s := fmt.Sprintf("%s %s %d", r.Name, strings.ToUpper(r.Proto), r.Port.Port)
		if len(r.Kept) == 0 {
			opened = append(opened, s)
		} else {
			left = append(left, s+"（"+strings.Join(r.Kept, "、")+"）")
		}
	}
	if len(opened) > 0 {
		m.events.Add("info", "ports", "自動放行：%s", strings.Join(opened, "、"))
	}
	if len(left) > 0 {
		m.events.Add("info", "ports", "已有你自己的規則，沿用你的設定：%s", strings.Join(left, "、"))
	}
	switch m.Status().Transit {
	case "out":
		m.events.Add("info", "ports", "自動放行內部網路連往外部的轉送流量")
	case "policy":
		m.events.Add("info", "ports", "主機防火牆已放行轉送流量，由本系統的防火牆規則逐條決定")
	}
	if m.enabled && len(opened)+len(left) == 0 {
		m.events.Add("info", "ports", "目前沒有功能需要放行連接埠")
	}
}

// sync 同步所有防火牆。其中一套失敗不影響其他套。
func (m *Manager) sync(ctx context.Context, w Want) {
	st := Status{Enabled: m.enabled, Ports: []Row{}, Firewalls: []string{}, Errors: []string{}}
	if w.Transit.on() {
		st.Transit = map[bool]string{false: "out", true: "policy"}[w.Transit.All]
	}
	for _, p := range w.Ports {
		st.Ports = append(st.Ports, Row{Port: p, Kept: []string{}})
	}
	record := func(name string, k kept, err error) {
		if !slices.Contains(st.Firewalls, name) {
			st.Firewalls = append(st.Firewalls, name)
		}
		for i := range st.Ports {
			if r := &st.Ports[i]; k[Key(r.Port)] && !slices.Contains(r.Kept, name) {
				r.Kept = append(r.Kept, name)
			}
		}
		msg := ""
		if err != nil {
			msg = fmt.Sprintf("無法在 %s 自動放行連接埠，相關功能可能連不上：%v", name, err)
			st.Errors = append(st.Errors, msg)
		}
		if msg != "" && msg != m.last[name] && ctx.Err() == nil {
			m.events.Add("alert", "ports", "%s", msg)
		}
		m.last[name] = msg
	}
	if m.own != nil && ctx.Err() == nil {
		k, err := m.own(ctx, w.Ports)
		record(OwnName, k, err)
	}
	for _, f := range m.fws {
		if k, active, err := f.sync(ctx, w); active || err != nil {
			record(f.name(), k, err)
		}
	}
	m.mu.Lock()
	m.status = st
	m.mu.Unlock()
}

// Status 回傳目前狀態。
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// atom 是展開後的單一放行條件。空白字串代表不限制。
type atom struct{ iface, src, dst string }

// atoms 展開成指定 IP 版本的條件；這個版本不適用時回傳空清單。
func (p Port) atoms(v6 bool) []atom {
	dst := ""
	if p.Dst.IsValid() {
		if p.Dst.Is6() != v6 {
			return nil
		}
		dst = p.Dst.String()
	}
	srcs := []string{""}
	if len(p.Src) > 0 {
		srcs = family(p.Src, v6)
	}
	ifs := p.Ifaces
	if len(ifs) == 0 {
		ifs = []string{""}
	}
	var out []atom
	for _, i := range ifs {
		for _, s := range srcs {
			out = append(out, atom{i, s, dst})
		}
	}
	return out
}

// family 選出指定 IP 版本的網段。
func family(ps []netip.Prefix, v6 bool) []string {
	var out []string
	for _, p := range ps {
		if p.Addr().Is6() == v6 {
			out = append(out, p.String())
		}
	}
	return out
}
