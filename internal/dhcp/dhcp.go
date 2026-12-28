// Package dhcp 讓閘道替內部網路發放 IPv4 位址，並把用戶端的閘道與 DNS 指向本機。
//
// 整個功能與各個介面都能在 WEB 介面隨時開關，不影響其他模組：
// 某個介面無法服務時只會顯示原因並持續重試，不會讓整個系統停止。
// 裝置以網卡位址辨識；目前只支援 IPv4，也不接受轉送代理。
package dhcp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/engine"
	"scrubd/internal/policy"
)

const (
	checkEvery  = 10 * time.Second // 檢查介面位址、DNS 與用量的間隔
	searchEvery = 5 * time.Minute  // 主動尋找其他 DHCP 伺服器的間隔
	searchWait  = 4 * time.Second  // dnsmasq 等伺服器會先花約 3 秒確認位址沒有人使用，才會回應
	rivalTTL    = 20 * time.Minute
	maxRivals   = 16
)

// Rival 是同一個網段上的另一台 DHCP 伺服器。
type Rival struct {
	IP   netip.Addr `json:"ip"`
	MAC  hwAddr     `json:"mac"`
	Last time.Time  `json:"last"`
}

// saved 是設定檔內容；Rev 用來發現兩人同時編輯。
type saved struct {
	Rev    int    `json:"rev"`
	Config Config `json:"config"`
}

// Manager 管理所有介面的 DHCP 服務。
type Manager struct {
	path   string
	db     *leaseDB
	events *core.Events

	setting sync.Mutex // 一次只處理一個設定變更

	mu      sync.Mutex
	ctx     context.Context // Run 執行期間才有值
	cur     saved
	workers map[string]*worker
}

// New 載入設定與租約。設定檔損壞時改為停用並提出警示，不影響其他防護。
func New(dir string, ev *core.Events) (*Manager, error) {
	db, err := openLeases(filepath.Join(dir, "dhcp-leases.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("讀取租約：%w", err)
	}
	m := &Manager{path: filepath.Join(dir, "dhcp.json"), db: db, events: ev, workers: map[string]*worker{}}
	b, err := os.ReadFile(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	var s saved
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err == nil {
		err = s.Config.Validate()
	}
	if err != nil {
		ev.Add("alert", "dhcp", "DHCP 設定無法使用，已停止發放位址：%v", err)
		return m, nil
	}
	m.cur = s
	return m, nil
}

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "DHCP" }

// Run 執行所有啟用的介面直到 ctx 結束。
func (m *Manager) Run(ctx context.Context) error {
	m.mu.Lock()
	m.ctx = ctx
	m.apply()
	m.mu.Unlock()
	<-ctx.Done()
	m.setting.Lock() // 等待進行中的設定變更
	defer m.setting.Unlock()
	m.mu.Lock()
	m.ctx = nil
	ws := m.workers
	m.workers = map[string]*worker{}
	m.mu.Unlock()
	for _, w := range ws {
		w.stop()
	}
	return m.db.close()
}

// active 列出應該執行的介面設定。
func (c Config) active() map[string]Scope {
	out := map[string]Scope{}
	for _, s := range c.Scopes {
		if c.Enabled && s.Enabled {
			out[s.Interface] = s
		}
	}
	return out
}

// Interfaces 列出正在發放位址的介面，已排序。
func (m *Manager) Interfaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.cur.Config.active()))
}

// apply 讓執行中的服務符合目前設定；沒有改變的介面不會中斷。呼叫者必須持有鎖。
func (m *Manager) apply() {
	if m.ctx == nil {
		return
	}
	want := m.cur.Config.active()
	for name, w := range m.workers {
		if s, ok := want[name]; !ok || !reflect.DeepEqual(s, w.scope) {
			w.stop()
			delete(m.workers, name)
		}
	}
	for name, s := range want {
		if m.workers[name] == nil {
			m.workers[name] = startWorker(m.ctx, s, m.db, m.events)
		}
	}
}

// Set 檢查、保存並立即套用設定。需要使用者確認的事項會以文字回傳，此時不會有任何改變；
// 使用者確認後以 force 再送一次。
func (m *Manager) Set(rev int, c Config, force bool) ([]string, error) {
	m.setting.Lock()
	defer m.setting.Unlock()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	old := m.cur
	m.mu.Unlock()
	if rev != old.Rev {
		return nil, errors.New("設定已被其他人修改，請重新整理後再編輯")
	}
	confirm, err := check(old.Config.active(), c.active())
	if err != nil {
		return nil, err
	}
	if len(confirm) > 0 && !force {
		return confirm, nil
	}
	next := saved{rev + 1, c}
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := policy.WriteFileAtomic(m.path, b); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cur = next
	m.apply()
	return nil, nil
}

// check 確認有變動的介面可以服務，並列出需要使用者確認的風險。
func check(old, next map[string]Scope) ([]string, error) {
	uplink := map[string]bool{}
	ifs, err := engine.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		uplink[i.Name] = i.Default
	}
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out []string
	)
	for name, s := range next {
		was, running := old[name]
		if running && reflect.DeepEqual(was, s) {
			continue
		}
		ifc, mac, self, err := locate(name, s.Start)
		if err != nil {
			return nil, err
		}
		if err := s.fit(self); err != nil {
			return nil, fmt.Errorf("%s：%w", name, err)
		}
		// 只在剛啟用或剛改成指向本機時詢問；之後狀態會一直顯示在頁面上。
		if usesSelf(s, self.Addr()) && !(running && usesSelf(was, self.Addr())) && !dnsAnswers(self.Addr()) {
			mu.Lock()
			out = append(out, fmt.Sprintf("%s：本機 %s 的 53 埠沒有 DNS 服務。用戶端會拿到 IP，但無法開啟網站。", name, self.Addr()))
			mu.Unlock()
		}
		if running {
			continue
		}
		if uplink[name] {
			mu.Lock()
			out = append(out, fmt.Sprintf("%s：這是對外介面。若上游是電信商或其他人的網路，發放位址會影響他們。", name))
			mu.Unlock()
		}
		wg.Go(func() {
			found, err := findRivals(ifc, mac, self.Addr(), searchWait)
			if err != nil {
				slog.Warn("無法尋找其他 DHCP 伺服器", "interface", name, "err", err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, r := range found {
				out = append(out, fmt.Sprintf("%s：已經有另一台 DHCP 伺服器 %s（%s）。兩台同時發放會造成 IP 衝突，請先關閉它。", name, r.IP, r.MAC))
			}
		})
	}
	wg.Wait()
	slices.Sort(out)
	return out, nil
}

// usesSelf 判斷用戶端的 DNS 是否指向本機。
func usesSelf(s Scope, self netip.Addr) bool {
	return len(s.DNS) == 0 || slices.Contains(s.DNS, self)
}

// dnsAnswers 確認本機的 53 埠有服務。只測試 TCP 連線：以本機位址查詢可能被 DNS 的允許名單拒絕。
func dnsAnswers(self netip.Addr) bool {
	c, err := net.DialTimeout("tcp", netip.AddrPortFrom(self, 53).String(), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// Drop 刪除一筆租約紀錄，讓位址可以重新分配。裝置在下次續租前仍可能繼續使用。
func (m *Manager) Drop(iface, mac string) error {
	var h hwAddr
	if err := h.UnmarshalText([]byte(mac)); err != nil {
		return err
	}
	ok, err := m.db.drop(iface, h)
	if err == nil && !ok {
		err = errors.New("找不到這筆租約")
	}
	return err
}

// State 是一個介面的執行狀態。
type State struct {
	Interface string       `json:"interface"`
	Running   bool         `json:"running"`
	Error     string       `json:"error,omitempty"`
	Self      netip.Prefix `json:"self,omitzero"`
	Used      int          `json:"used"`
	Total     int          `json:"total"`
	DNSDown   bool         `json:"dns_down"` // DNS 指向本機，但沒有服務
	Rivals    []Rival      `json:"rivals"`
}

// Interface 是可以選擇的網路介面與它的 IPv4 網段。
type Interface struct {
	engine.Interface
	Prefixes []netip.Prefix `json:"prefixes"`
}

// Status 是 DHCP 頁的內容。
type Status struct {
	Rev        int         `json:"rev"`
	Config     Config      `json:"config"`
	States     []State     `json:"states"`
	Leases     []Lease     `json:"leases"`
	Interfaces []Interface `json:"interfaces"`
}

// Status 回傳設定、執行狀態與租約。
func (m *Manager) Status() (Status, error) {
	ifs, err := engine.Interfaces()
	if err != nil {
		return Status{}, err
	}
	out := Status{States: []State{}, Leases: m.db.list(), Interfaces: []Interface{}}
	for _, i := range ifs {
		x := Interface{Interface: i, Prefixes: []netip.Prefix{}}
		if n, err := net.InterfaceByName(i.Name); err == nil && len(n.HardwareAddr) == 6 {
			x.Prefixes = append(x.Prefixes, prefixes(n)...)
		}
		out.Interfaces = append(out.Interfaces, x)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out.Rev, out.Config = m.cur.Rev, m.cur.Config
	for _, w := range m.workers {
		out.States = append(out.States, w.status(out.Leases))
	}
	slices.SortFunc(out.States, func(a, b State) int { return cmp.Compare(a.Interface, b.Interface) })
	return out, nil
}

// worker 負責一個介面；失敗時自行重試。
type worker struct {
	scope  Scope
	db     *leaseDB
	events *core.Events
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	state  State
	srv    *server // 服務中才有值
	rivals map[netip.Addr]Rival
	alerts map[netip.Addr]time.Time
}

// startWorker 在背景開始服務一個介面。
func startWorker(ctx context.Context, s Scope, db *leaseDB, ev *core.Events) *worker {
	ctx, cancel := context.WithCancel(ctx)
	w := &worker{scope: s, db: db, events: ev, cancel: cancel, done: make(chan struct{}),
		state: State{Interface: s.Interface}, rivals: map[netip.Addr]Rival{}, alerts: map[netip.Addr]time.Time{}}
	go w.loop(ctx)
	return w
}

// stop 停止服務並等待通訊端關閉，確保接著啟動的服務不會與它衝突。
func (w *worker) stop() {
	w.cancel()
	<-w.done
}

// status 回傳目前狀態。leases 是所有介面的租約，用來計算用量。
func (w *worker) status(leases []Lease) State {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := w.state
	if w.srv != nil {
		st.Used, st.Total = w.srv.usage(leases)
	}
	st.Rivals = []Rival{}
	for ip, r := range w.rivals {
		if time.Since(r.Last) > rivalTTL {
			delete(w.rivals, ip)
			continue
		}
		st.Rivals = append(st.Rivals, r)
	}
	slices.SortFunc(st.Rivals, func(a, b Rival) int { return a.IP.Compare(b.IP) })
	return st
}

// loop 反覆服務直到停止。相同的失敗原因只提出一次事件。
func (w *worker) loop(ctx context.Context) {
	defer close(w.done)
	last := ""
	for {
		err := w.serve(ctx, func() { last = "" })
		w.mu.Lock()
		w.state, w.srv = State{Interface: w.scope.Interface}, nil
		if err != nil {
			w.state.Error = err.Error()
		}
		w.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if err != nil && err.Error() != last {
			last = err.Error()
			w.events.Add("alert", "dhcp", "%s：DHCP 停止服務，系統會持續重試：%v", w.scope.Interface, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// serve 開啟通訊端並處理封包，直到停止、介面改變或發生錯誤。
func (w *worker) serve(ctx context.Context, ready func()) (err error) {
	defer func() {
		if r := recover(); r != nil { // 封包內容來自不受信任的裝置，不可讓它停掉整個防護系統
			slog.Error("DHCP 發生未預期錯誤", "panic", r, "stack", string(debug.Stack()))
			err = errors.New("內部錯誤，詳細內容請看系統日誌")
		}
	}()
	ifc, mac, self, err := locate(w.scope.Interface, w.scope.Start)
	if err != nil {
		return err
	}
	if err := w.scope.fit(self); err != nil {
		return err
	}
	port, err := reservePort(ifc.Name)
	if err != nil {
		return err
	}
	defer port.Close()
	c, err := openWire(ifc, etherIPv4, dhcpFilter)
	if err != nil {
		return err
	}
	defer c.Close()
	srv := newServer(w.scope, mac, self, w.db, w.events, func(b []byte) {
		if _, err := c.Write(b); err != nil && ctx.Err() == nil {
			slog.Debug("DHCP 回應送出失敗", "interface", ifc.Name, "err", err)
		}
	}, func(ip netip.Addr) (hwAddr, bool) { return arpProbe(ifc, mac, ip) })

	w.mu.Lock()
	w.state.Running, w.state.Error, w.state.Self, w.srv = true, "", self, srv
	w.mu.Unlock()
	w.events.Add("info", "dhcp", "%s：開始發放 %s 至 %s", ifc.Name, w.scope.Start, w.scope.End)
	ready()

	fail := make(chan error, 1)
	quit := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		fail <- w.watch(ctx, quit, srv, c, self)
		c.Close() // 讓讀取結束
	}()
	b := make([]byte, maxFrameSize)
	for err == nil {
		var n int
		if n, err = c.Read(b); err != nil {
			break
		}
		f, ok := parseFrame(b[:n])
		if !ok {
			continue
		}
		if ip, ok := rival(f, self.Addr()); ok {
			w.found(Rival{ip, f.src, time.Now()})
			continue
		}
		f.payload = slices.Clone(f.payload) // 占用檢查在背景執行，不可共用讀取緩衝區
		srv.handle(f)
	}
	close(quit)
	<-watched
	if werr := <-fail; werr != nil {
		return werr
	}
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("讀取封包：%w", err)
}

// watch 定期檢查介面、DNS、用量與其他 DHCP 伺服器。介面的位址改變時回傳錯誤，由 loop 重新開始。
func (w *worker) watch(ctx context.Context, quit chan struct{}, srv *server, c *wire, self netip.Prefix) error {
	t := time.NewTicker(checkEvery)
	defer t.Stop()
	var searched time.Time
	down := false
	for {
		if _, mac, now, err := locate(w.scope.Interface, w.scope.Start); err != nil {
			return err
		} else if now != self || mac != srv.mac {
			return errors.New("介面的位址已改變，重新啟動")
		}
		if time.Since(searched) >= searchEvery {
			searched = time.Now()
			c.Write(searchFrame(srv.mac)) // 失敗時由讀取端發現
		}
		was := down
		down = usesSelf(w.scope, self.Addr()) && !dnsAnswers(self.Addr())
		if down && !was {
			w.events.Add("alert", "dhcp", "%s：用戶端的 DNS 指向本機 %s，但 53 埠沒有服務，裝置將無法開啟網站", w.scope.Interface, self.Addr())
		}
		srv.usage(w.db.list()) // 快用完時提出警告
		w.mu.Lock()
		w.state.DNSDown = down
		w.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-quit:
			return nil
		case <-t.C:
		}
	}
}

// found 記錄發現的其他 DHCP 伺服器。私接的伺服器能把用戶端的閘道與 DNS 指向攻擊者，因此提出警示。
func (w *worker) found(r Rival) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.rivals[r.IP]; !ok && len(w.rivals) >= maxRivals { // 來源可以偽造，數量要有上限
		return
	}
	w.rivals[r.IP] = r
	if t, ok := w.alerts[r.IP]; ok && time.Since(t) < 6*time.Hour {
		return
	}
	if len(w.alerts) >= 1024 {
		clear(w.alerts)
	}
	w.alerts[r.IP] = time.Now()
	w.events.Add("alert", "dhcp", "%s：發現另一台 DHCP 伺服器 %s（%s）。它可能把裝置的網路導向別處，請找出並移除", w.scope.Interface, r.IP, strings.ToLower(r.MAC.String()))
}
