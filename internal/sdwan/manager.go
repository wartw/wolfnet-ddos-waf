package sdwan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/appctl"
	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
	"scrubd/internal/wan"
)

// famHealth 是一條線路在某個 IP 版本的健康狀態。
type famHealth struct {
	down       bool // 檢查連續失敗；尚未檢查時視為正常
	fail, good int
	targets    []window
}

// lineState 是一條線路的執行狀態。
type lineState struct {
	health [2]famHealth
	since  time.Time // 進入目前狀態的時間
	usable [2]bool   // 上次評估的結果，用來判斷是否改變
	phys   string

	rx, tx     uint64 // 上次讀到的累計流量
	down, up   float64
	cancel     context.CancelFunc
	addrs      [2][]netip.Addr // 上次使用的位址
	everUsable bool
}

// gateKey 識別一個品質門檻的判定；rule 為 -1 時是預設選路。
type gateKey struct{ rule, line, v int }

// learned 是已辨識的目的地。
type learned struct {
	dst netip.AddrPort
	udp bool
}

// Manager 管理線路與選路。設定變更後要在期限內確認，逾時自動復原。
type Manager struct {
	path, dir string // 設定檔與連線服務的溝通目錄
	events    *core.Events
	apps      *appctl.Engine // nil 代表沒有啟用應用程式控制
	onExpire  func(error)
	window    time.Duration

	mu        sync.Mutex
	confirmed Config
	pending   *Config
	deadline  time.Time
	timer     *time.Timer
	running   bool
	ctx       context.Context
	lines     map[int]*lineState
	nets      map[int]netState
	choosers  map[gateKey]*chooser
	gates     map[gateKey]*gate
	blind     [2]bool // 所有線路的檢查都失敗，暫時沿用有路由的線路
	mainLine  [2]int  // 沒有標記的流量使用的線路
	pickText  string  // 已套用的選路規則
	routeKey  string  // 已套用的路由
	watchers  []func()
	sampled   time.Time
	fault     string            // 最近一次套用失敗的原因
	broken    bool              // 整份設定沒有套用成功，需要重試
	redialed  map[int]time.Time // 連線服務回報的狀態時間，改變代表重新連線

	wake chan struct{}

	appMu   sync.Mutex // 與 mu 分開，封包處理路徑不必等待設定變更
	match   []*appctl.Matcher
	known   []map[learned]time.Time // 規則 → 目的地 → 到期時間
	newDsts []map[learned]bool      // 還沒寫入核心
}

// learnFor 是已辨識目的地的有效時間；期間內再次辨識會延長。
const learnFor = 6 * time.Hour

// Open 載入設定。檔案損壞時停用選路並回傳說明，不讓整個服務無法啟動。
func Open(dataDir string, apps *appctl.Engine, ev *core.Events, onExpire func(error)) (*Manager, error) {
	m := &Manager{path: filepath.Join(dataDir, "sdwan.json"), dir: wan.Dir(dataDir), events: ev, apps: apps, onExpire: onExpire,
		window: policy.ConfirmWindow, confirmed: Defaults(), lines: map[int]*lineState{}, redialed: map[int]time.Time{}, wake: make(chan struct{}, 1)}
	raw, err := os.ReadFile(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	c := Defaults()
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		return m, fmt.Errorf("%s 無法使用，多線路功能暫時停用：%w", m.path, err)
	}
	m.confirmed = c
	return m, nil
}

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "多線路" }

// current 回傳目前生效的設定。呼叫者必須持有鎖。
func (m *Manager) current() *Config {
	if m.pending != nil {
		return m.pending
	}
	return &m.confirmed
}

// Lines 回傳目前的線路設定，包含等待確認的變更；密碼一律清空，並填入底層的實體介面。
func (m *Manager) Lines() []Line {
	m.mu.Lock()
	defer m.mu.Unlock()
	return publicLines(m.current().Lines)
}

// publicLines 複製線路設定，移除密碼並補上實體介面。
func publicLines(in []Line) []Line {
	out := make([]Line, len(in))
	copy(out, in)
	for i := range out {
		l := &out[i]
		l.Password = ""
		base := l.Iface
		if l.Type == wan.TypePPPoE {
			base = l.Parent
		}
		l.Phys = phys(base)
	}
	return out
}

// Watch 登記線路設定、位址或可用狀態改變時的通知。fn 必須立即返回，且不可呼叫本套件的方法。
func (m *Manager) Watch(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.watchers = append(m.watchers, fn)
}

// changed 通知所有登記者。呼叫者必須持有鎖。
func (m *Manager) changed() {
	for _, fn := range m.watchers {
		fn()
	}
}

// Quality 回傳線路最近的往返時間（毫秒）與丟包率（百分比）。
// 沒有啟用選路、樣本不足或線路中斷時 ok 為 false。
func (m *Manager) Quality(id int) (rttMs, loss float64, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.lines[id]
	if st == nil || !st.usable[0] && !st.usable[1] {
		return 0, 0, false
	}
	q := st.quality(0)
	return q.Latency, q.Loss, q.ready()
}

// quality 取得線路在某個 IP 版本的品質；沒有對應的檢查目標時採用另一個版本的結果。
func (s *lineState) quality(v int) Quality {
	if len(s.health[v].targets) == 0 {
		v = 1 - v
	}
	return best(s.health[v].targets)
}

// isDown 判斷檢查結果是否為中斷；沒有這個 IP 版本的目標時採用另一個版本的結果。
func (s *lineState) isDown(v int) bool {
	if len(s.health[v].targets) == 0 {
		v = 1 - v
	}
	return s.health[v].down
}

// Run 執行健康檢查與選路直到 ctx 結束；結束時恢復系統原本的路由。
func (m *Manager) Run(ctx context.Context) error {
	m.mu.Lock()
	m.ctx, m.running = ctx, true
	if err := m.apply(); err != nil {
		m.events.Add("alert", "sdwan", "多線路選路無法啟用：%v", err)
	}
	m.mu.Unlock()
	if m.apps != nil {
		m.apps.Observe(m.learn)
		defer m.apps.Observe(nil)
	}
	errc := make(chan error, 1)
	go func() { errc <- watchNet(ctx, m.poke) }()
	tick, slow := time.NewTicker(time.Second), time.NewTicker(30*time.Second)
	defer tick.Stop()
	defer slow.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			m.mu.Lock()
			defer m.mu.Unlock()
			m.running = false
			return m.teardown()
		case err = <-errc:
			return fmt.Errorf("無法監看網路變化：%w", err)
		case <-m.wake:
			// 合併短時間內的多個通知，例如撥號完成時會連續出現位址與路由。
			time.Sleep(50 * time.Millisecond)
			select {
			case <-m.wake:
			default:
			}
			m.step(true)
		case <-slow.C:
			m.step(true)
		case <-tick.C:
			m.step(false)
		}
	}
}

// poke 要求重新讀取網路狀態。
func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// step 重新評估一次。reread 為 true 時重新讀取介面與路由。
func (m *Manager) step(reread bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil { // 正在結束，不必再更新
		return
	}
	m.traffic()
	m.relinked()
	var err error
	if m.broken && reread {
		err = m.apply()
	} else {
		err = m.evaluate(reread)
	}
	m.flushLearned()
	text := ""
	if err != nil && m.ctx.Err() == nil { // 結束時會中止執行中的 nft，不是真正的錯誤
		text = err.Error()
	}
	if text != m.fault {
		if text != "" {
			m.events.Add("alert", "sdwan", "更新選路失敗，稍後自動重試：%s", text)
		} else {
			m.events.Add("info", "sdwan", "選路已恢復正常更新")
		}
		m.fault = text
	}
}

// apply 讓系統符合目前的設定，並記錄是否成功。呼叫者必須持有鎖。
func (m *Manager) apply() error {
	err := m.install()
	m.broken = err != nil
	return err
}

// install 套用整份設定。呼叫者必須持有鎖。
func (m *Manager) install() error {
	c := m.current()
	var specs []wan.Spec
	for i := range c.Lines {
		if c.Lines[i].Enabled {
			specs = append(specs, c.Lines[i].spec())
		}
	}
	if err := wan.Publish(m.dir, specs); err != nil {
		return fmt.Errorf("無法寫入線路設定：%w", err)
	}
	m.stopProbes()
	m.changed()
	if !c.Enabled {
		return m.teardown()
	}
	if err := platform.LoadNFT(m.ctx, nftBase(*c)); err != nil {
		return err
	}
	m.resetApps(c)
	m.pickText, m.routeKey, m.blind = "", "", [2]bool{}
	m.choosers, m.gates = map[gateKey]*chooser{}, map[gateKey]*gate{}
	keep := map[int]*lineState{}
	for _, l := range c.Lines {
		if !l.Enabled {
			continue
		}
		p := l.Iface
		if l.Type == wan.TypePPPoE {
			p = l.Parent
		}
		st := &lineState{since: time.Now(), phys: phys(p)}
		keep[l.ID] = st
	}
	m.lines = keep
	if err := m.evaluate(true); err != nil {
		return err
	}
	for _, l := range c.Lines {
		if l.Enabled {
			m.startProbe(l, c.Check)
		}
	}
	return nil
}

// stopProbes 停止所有健康檢查。呼叫者必須持有鎖。
func (m *Manager) stopProbes() {
	for _, st := range m.lines {
		if st.cancel != nil {
			st.cancel()
		}
	}
}

// teardown 移除本功能的所有規則與路由。呼叫者必須持有鎖。
func (m *Manager) teardown() error {
	m.stopProbes()
	m.lines, m.nets, m.mainLine = map[int]*lineState{}, nil, [2]int{}
	m.resetApps(&Config{})
	// 即使 ctx 已經結束也要完成清理。先宣告再刪除，表不存在時也不會失敗。
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return errors.Join(syncRoutes(nil, [2]int{}), platform.LoadNFT(ctx, fmt.Sprintf("table inet %s\ndelete table inet %s\n", table, table)))
}

// startProbe 開始檢查一條線路。呼叫者必須持有鎖。
func (m *Manager) startProbe(l Line, c Check) {
	ctx, cancel := context.WithCancel(m.ctx)
	st := m.lines[l.ID]
	st.cancel = cancel
	all := l.Targets
	if len(all) == 0 {
		all = c.Targets
	}
	for v := range fams {
		var ts []Target
		for _, t := range all {
			if t.Addr.Is6() == (v == 1) {
				ts = append(ts, t)
			}
		}
		if len(ts) == 0 {
			continue
		}
		h := &st.health[v]
		h.targets = make([]window, len(ts))
		go func() {
			tick := time.NewTicker(time.Duration(c.IntervalMS) * time.Millisecond)
			defer tick.Stop()
			for {
				m.mu.Lock()
				ready := m.lines[l.ID] == st && m.nets[l.ID].paths[v].ok
				m.mu.Unlock()
				if ready { // 沒有出口時不必檢查，介面恢復後再繼續
					rs := probeAll(ctx, ts, l.ID, l.Iface, time.Duration(c.TimeoutMS)*time.Millisecond)
					if ctx.Err() != nil {
						return
					}
					m.record(l, st, v, rs, c)
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()
	}
}

// record 記錄一輪檢查；狀態改變時立即重新選路，不等下一次評估。
func (m *Manager) record(l Line, st *lineState, v int, rs []result, c Check) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lines[l.ID] != st || !m.nets[l.ID].paths[v].ok { // 設定已改變，或檢查期間介面中斷
		return
	}
	h, ok := &st.health[v], false
	for i, r := range rs {
		h.targets[i].add(r.rtt, r.ok)
		ok = ok || r.ok
	}
	if ok {
		h.good, h.fail = h.good+1, 0
	} else {
		h.good, h.fail = 0, h.fail+1
	}
	was := h.down
	if h.down && h.good >= c.Recover || !h.down && h.fail >= c.Fail {
		h.down = !h.down
	}
	if was != h.down {
		if err := m.evaluate(false); err != nil && m.ctx.Err() == nil {
			m.events.Add("alert", "sdwan", "更新選路失敗，稍後自動重試：%v", err)
		}
	}
}

// relinked 發現線路重新連線時，重設檢查結果，不沿用上一次連線的品質。呼叫者必須持有鎖。
func (m *Manager) relinked() {
	news := false
	for _, l := range m.current().Lines {
		if !l.Enabled || l.Type == wan.TypeSystem {
			continue
		}
		w, ok := wan.ReadStatus(m.dir, l.ID)
		old, seen := m.redialed[l.ID]
		if !ok || seen && w.Since.Equal(old) {
			continue
		}
		m.redialed[l.ID], news = w.Since, true
		if st := m.lines[l.ID]; st != nil && seen {
			for v := range st.health {
				h := &st.health[v]
				h.fail, h.good = 0, 0
				h.targets = make([]window, len(h.targets))
			}
		}
	}
	if news { // 選路關閉時也要通知，QoS 需要在重撥後重新掛上
		m.changed()
	}
}

// traffic 計算各線路目前的流量。呼叫者必須持有鎖。
func (m *Manager) traffic() {
	now := time.Now()
	secs := now.Sub(m.sampled).Seconds()
	if secs < 0.9 {
		return
	}
	for _, l := range m.current().Lines {
		st := m.lines[l.ID]
		if st == nil {
			continue
		}
		rx, tx := ifaceBytes(l.Iface)
		st.down, st.up = 0, 0
		if st.rx > 0 && rx >= st.rx && tx >= st.tx { // 介面重建後計數會歸零
			st.down, st.up = float64(rx-st.rx)*8/secs/1e6, float64(tx-st.tx)*8/secs/1e6
		}
		st.rx, st.tx = rx, tx
	}
	m.sampled = now
}

// members 回傳選路方式使用的線路，依優先順序；停用的線路不列入。
func (c *Config) members(s Strategy) []*Line {
	var out []*Line
	if len(s.Lines) == 0 {
		for i := range c.Lines {
			if c.Lines[i].Enabled {
				out = append(out, &c.Lines[i])
			}
		}
		return out
	}
	for _, id := range s.Lines {
		if l := c.line(id); l != nil && l.Enabled {
			out = append(out, l)
		}
	}
	return out
}

// shares 計算負載平衡的權重。沒有指定時依下載速率分配；共用同一條實體線路的線路平分速率。
// 只要有一條沒有填速率，就無法比較，未指定權重的線路一律平均分配。
func shares(ls []*Line, phys func(int) string) []share {
	known, group := true, map[string]int{}
	for _, l := range ls {
		known = known && (l.DownMbps > 0 || l.Weight > 0)
		group[phys(l.ID)]++
	}
	auto := map[int]float64{}
	top := 0.0
	for _, l := range ls {
		auto[l.ID] = 1
		if known {
			auto[l.ID] = l.DownMbps / float64(group[phys(l.ID)])
		}
		top = max(top, auto[l.ID])
	}
	out := make([]share, len(ls))
	for i, l := range ls {
		w := l.Weight
		if w == 0 { // 換算成 1 到 100，與手動權重使用相同範圍
			w = max(1, int(auto[l.ID]/top*100+0.5))
			if !known {
				w = 1
			}
		}
		out[i] = share{l.ID, w}
	}
	return out
}

// choose 為一條規則選出目前可用的線路。呼叫者必須持有鎖。
func (m *Manager) choose(c *Config, rule, v int, s Strategy, strict bool, now time.Time) choice {
	ls := c.members(s)
	out := choice{all: shares(ls, func(id int) string { return m.lines[id].phys }), drop: strict}
	var good []int
	for _, l := range ls {
		st := m.lines[l.ID]
		if !m.nets[l.ID].paths[v].ok || st.isDown(v) && !m.blind[v] {
			continue
		}
		out.usable = append(out.usable, l.ID)
		k := gateKey{rule, l.ID, v}
		if m.gates[k] == nil {
			m.gates[k] = &gate{}
		}
		if !m.gates[k].update(st.quality(v).within(s), time.Duration(c.Check.HoldSec)*time.Second, now) {
			good = append(good, l.ID)
		}
	}
	if len(good) > 0 { // 全部超過門檻時仍使用可通的線路，品質差好過斷線
		out.usable = good
	}
	if len(out.usable) == 0 {
		return out
	}
	switch s.Mode {
	case ModeFailover:
		out.usable = out.usable[:1]
	case ModeQuality:
		k := gateKey{rule, 0, v}
		if m.choosers[k] == nil {
			m.choosers[k] = &chooser{}
		}
		was := m.choosers[k].cur
		id := m.choosers[k].pick(out.usable, func(id int) Quality { return m.lines[id].quality(v) }, c.Check, now)
		if was != 0 && was != id && slices.Contains(out.usable, was) {
			a, b := m.lines[was].quality(v), m.lines[id].quality(v)
			m.events.Add("info", "sdwan", "路由最佳化：%s從 %s 改走 %s（延遲 %.0f→%.0f 毫秒，丟包 %.0f%%→%.0f%%）",
				ruleName(c, rule), c.line(was).Name, c.line(id).Name, a.Latency, b.Latency, a.Loss, b.Loss)
		}
		out.usable = []int{id}
	}
	return out
}

// ruleName 是規則在事件中的稱呼。
func ruleName(c *Config, i int) string {
	switch {
	case i < 0:
		return "預設選路"
	case c.Rules[i].Name != "":
		return "「" + c.Rules[i].Name + "」"
	}
	return fmt.Sprintf("第 %d 條規則", i+1)
}

// evaluate 依最新狀態更新選路規則與路由。呼叫者必須持有鎖。
func (m *Manager) evaluate(reread bool) error {
	c := m.current()
	if !m.running || !c.Enabled || len(m.lines) == 0 {
		return nil
	}
	if reread || m.nets == nil {
		nets, err := readNet(c.Lines)
		if err != nil {
			return err
		}
		m.nets = nets
	}
	now := time.Now()
	// 全部線路都檢查失敗時，多半是檢查目標本身的問題；保留有路由的線路，避免誤判造成全面斷線。
	wasBlind := m.blind
	for v := range fams {
		routed, alive := 0, 0
		for id, st := range m.lines {
			if m.nets[id].paths[v].ok {
				routed++
				if !st.isDown(v) {
					alive++
				}
			}
		}
		m.blind[v] = routed > 0 && alive == 0
		if m.blind[v] && !wasBlind[v] {
			m.events.Add("alert", "sdwan", "所有線路的 %s 健康檢查都失敗，暫時沿用仍有出口的線路", [2]string{"IPv4", "IPv6"}[v])
		}
	}
	picks := make([][2]choice, len(c.Rules)+1)
	var main [2]int
	for v := range fams {
		for i, r := range c.Rules {
			if r.Enabled {
				picks[i][v] = m.choose(c, i, v, r.Use, r.Strict, now)
			}
		}
		d := m.choose(c, -1, v, c.Default, false, now)
		if len(d.usable) == 0 { // 指定的線路全部中斷時，改用其他線路
			d = m.choose(c, -2, v, Strategy{Mode: ModeFailover, Stick: StickSource}, false, now)
		}
		picks[len(c.Rules)][v] = d
		if len(d.usable) > 0 {
			main[v] = d.usable[0]
		}
	}
	if text := nftPick(*c, picks); text != m.pickText {
		if err := platform.LoadNFT(m.ctx, text); err != nil {
			return err
		}
		m.pickText = text
	}
	if key := fmt.Sprint(sortedNets(m.nets), main); reread || key != m.routeKey {
		if err := syncRoutes(m.nets, main); err != nil {
			return err
		}
		m.routeKey, m.mainLine = key, main
	}
	m.transitions(c, wasBlind, now)
	return nil
}

// sortedNets 以固定順序列出網路狀態，用於比較是否改變。
func sortedNets(nets map[int]netState) []string {
	var out []string
	for _, id := range slices.Sorted(maps.Keys(nets)) {
		out = append(out, fmt.Sprint(id, nets[id]))
	}
	return out
}

// transitions 處理線路狀態的改變：清除失效的連線紀錄並通知操作人員。
// 必須在新的選路生效之後執行，否則重試的連線又會被分到中斷的線路。呼叫者必須持有鎖。
func (m *Manager) transitions(c *Config, wasBlind [2]bool, now time.Time) {
	notify := false
	for i := range c.Lines {
		l := &c.Lines[i]
		st := m.lines[l.ID]
		if st == nil {
			continue
		}
		was := st.usable[0] || st.usable[1]
		for v := range fams {
			p := m.nets[l.ID].paths[v]
			ok := p.ok && !st.isDown(v)
			addrs := m.nets[l.ID].addrs[v]
			moved := len(st.addrs[v]) > 0 && len(addrs) > 0 && !slices.Equal(st.addrs[v], addrs)
			lost := st.usable[v] && !ok && !m.blind[v] || wasBlind[v] && !m.blind[v] && !ok
			if lost || moved {
				if err := flushConns(l.ID, v); err != nil {
					m.events.Add("warn", "sdwan", "無法清除 %s 的舊連線，部分連線需要等待逾時：%v", l.Name, err)
				}
			}
			if moved {
				notify = true
			}
			if len(addrs) > 0 {
				st.addrs[v] = addrs
			}
			st.usable[v] = ok
		}
		is := st.usable[0] || st.usable[1]
		if is == was {
			continue
		}
		notify = true
		took := now.Sub(st.since).Round(time.Second)
		st.since = now
		switch {
		case is && st.everUsable:
			m.events.Add("warn", "sdwan", "線路 %s（%s）恢復，中斷 %s", l.Name, l.Iface, took)
		case !is:
			why := "健康檢查沒有回應"
			if !m.nets[l.ID].link {
				why = "介面中斷"
			} else if !m.nets[l.ID].paths[0].ok && !m.nets[l.ID].paths[1].ok {
				why = "沒有位址或閘道"
			}
			m.events.Add("alert", "sdwan", "線路 %s（%s）中斷：%s", l.Name, l.Iface, why)
		}
		st.everUsable = st.everUsable || is
	}
	if notify {
		m.changed()
	}
}

// resetApps 依設定重建應用選路的比對條件，並清空已辨識的目的地。
func (m *Manager) resetApps(c *Config) {
	m.appMu.Lock()
	defer m.appMu.Unlock()
	m.match, m.known, m.newDsts = make([]*appctl.Matcher, len(c.Rules)), make([]map[learned]time.Time, len(c.Rules)), make([]map[learned]bool, len(c.Rules))
	for i, r := range c.Rules {
		if r.Enabled && r.ByApp() {
			m.match[i], _ = appctl.NewMatcher(r.Apps, r.Domains) // Validate 已確認內容正確
			m.known[i], m.newDsts[i] = map[learned]time.Time{}, map[learned]bool{}
		}
	}
}

// learn 記住符合應用規則的目的地。辨識需要看到連線內容，而線路必須在第一個封包就決定，
// 因此第一次連線走一般選路，之後連到同一個目的地才會走指定的線路。
func (m *Manager) learn(x appctl.Identified) {
	m.appMu.Lock()
	defer m.appMu.Unlock()
	now, k := time.Now(), learned{netip.AddrPortFrom(x.Dst.Addr().Unmap(), x.Dst.Port()), x.UDP}
	for i, a := range m.match {
		if a == nil || !x.Is(a) {
			continue
		}
		until, ok := m.known[i][k]
		if ok && until.Sub(now) > learnFor/2 || !ok && len(m.known[i]) >= maxLearned {
			continue
		}
		m.known[i][k], m.newDsts[i][k] = now.Add(learnFor), true
	}
}

// flushLearned 把新辨識的目的地分批寫入核心，並移除到期的紀錄。
func (m *Manager) flushLearned() {
	if m.lines == nil || !m.current().Enabled || !m.running {
		return
	}
	m.appMu.Lock()
	var b strings.Builder
	for i, set := range m.newDsts {
		for v := range fams {
			var els []string
			for k := range set {
				if k.dst.Addr().Is6() != (v == 1) {
					continue
				}
				proto := "tcp"
				if k.udp {
					proto = "udp"
				}
				els = append(els, fmt.Sprintf("%s . %s . %d", k.dst.Addr(), proto, k.dst.Port()))
			}
			if len(els) == 0 {
				continue
			}
			// 既有項目無法直接延長時間，因此先確保存在、刪除再加入；三步在同一筆交易內完成。
			name, body := appSet(i, v), strings.Join(els, ", ")
			fmt.Fprintf(&b, "add element inet %s %s { %s }\ndelete element inet %s %s { %s }\n", table, name, body, table, name, body)
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", table, name, strings.Join(els, fmt.Sprintf(" timeout %ds, ", int(learnFor.Seconds())))+fmt.Sprintf(" timeout %ds", int(learnFor.Seconds())))
		}
		clear(set)
	}
	now := time.Now()
	for _, known := range m.known {
		for k, until := range known {
			if now.After(until) {
				delete(known, k)
			}
		}
	}
	m.appMu.Unlock()
	if b.Len() > 0 {
		if err := platform.LoadNFT(m.ctx, b.String()); err != nil {
			m.events.Add("warn", "sdwan", "無法更新應用程式選路的目的地：%v", err)
		}
	}
}

// LineStatus 是提供給管理介面的線路狀態。
type LineStatus struct {
	ID       int         `json:"id"`
	State    string      `json:"state"` // up、down、off（沒有啟用選路或線路停用）
	Reason   string      `json:"reason"`
	Since    time.Time   `json:"since,omitzero"`
	Quality  Quality     `json:"quality"`
	Down     float64     `json:"down"` // 目前流量，Mbps
	Up       float64     `json:"up"`
	Addrs    []string    `json:"addrs"`
	Gateway  string      `json:"gateway"`
	Primary  bool        `json:"primary"` // 沒有標記的流量目前使用的線路
	Families [2]bool     `json:"families"`
	Wan      *wan.Status `json:"wan,omitempty"` // 由本系統建立的連線狀態
}

// State 是提供給管理介面的目前狀態。
type State struct {
	Config   Config       `json:"config"` // 密碼已清空
	Pending  bool         `json:"pending"`
	Deadline time.Time    `json:"deadline,omitzero"`
	Lines    []LineStatus `json:"lines"`
	Hits     []uint64     `json:"hits"`     // 各規則符合的新連線數；從上次套用起算
	Current  []string     `json:"current"`  // 各規則目前使用的線路，最後一項為預設
	Warnings []string     `json:"warnings"` // 需要使用者處理的系統設定
}

// Get 回傳目前的設定與狀態。
func (m *Manager) Get() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *m.current()
	st := State{Config: c, Pending: m.pending != nil, Lines: []LineStatus{}, Current: []string{}, Warnings: m.warnings(&c)}
	st.Config.Lines = publicLines(c.Lines)
	if st.Pending {
		st.Deadline = m.deadline
	}
	for _, l := range c.Lines {
		x := LineStatus{ID: l.ID, State: "off", Addrs: []string{}}
		if l.Type != wan.TypeSystem {
			if w, ok := wan.ReadStatus(m.dir, l.ID); ok {
				x.Wan = &w
			}
		}
		if s := m.lines[l.ID]; s != nil && c.Enabled {
			n := m.nets[l.ID]
			x.State, x.Since, x.Quality, x.Down, x.Up, x.Families = "down", s.since, s.quality(0), s.down, s.up, s.usable
			switch {
			case s.usable[0] || s.usable[1]:
				x.State = "up"
			case !n.link:
				x.Reason = "介面中斷"
			case !n.paths[0].ok && !n.paths[1].ok:
				x.Reason = "沒有位址或閘道"
			default:
				x.Reason = "健康檢查沒有回應"
			}
			for v := range fams {
				for _, a := range n.addrs[v] {
					x.Addrs = append(x.Addrs, a.String())
				}
				x.Primary = x.Primary || m.mainLine[v] == l.ID
			}
			if n.paths[0].gw.IsValid() {
				x.Gateway = n.paths[0].gw.String()
			}
		}
		st.Lines = append(st.Lines, x)
	}
	if c.Enabled && m.running {
		hits, _ := platform.CounterPackets(table) // 讀不到時只是不顯示次數
		for i := range c.Rules {
			st.Hits = append(st.Hits, hits[hitCounter(i)])
			st.Current = append(st.Current, m.using(&c, i))
		}
		st.Current = append(st.Current, m.using(&c, -1))
	}
	return st
}

// using 說明一條規則目前使用哪些線路。呼叫者必須持有鎖。
func (m *Manager) using(c *Config, rule int) string {
	s, strict := c.Default, false
	if rule >= 0 {
		if !c.Rules[rule].Enabled {
			return ""
		}
		s, strict = c.Rules[rule].Use, c.Rules[rule].Strict
	}
	var names []string
	for v := range fams {
		var ids []int
		for _, l := range c.members(s) {
			st := m.lines[l.ID]
			if g := m.gates[gateKey{rule, l.ID, v}]; st == nil || !m.nets[l.ID].paths[v].ok || st.isDown(v) && !m.blind[v] || g != nil && g.closed {
				continue
			}
			ids = append(ids, l.ID)
		}
		if ch := m.choosers[gateKey{rule, 0, v}]; s.Mode == ModeQuality && ch != nil && slices.Contains(ids, ch.cur) {
			ids = []int{ch.cur}
		} else if s.Mode == ModeFailover && len(ids) > 1 {
			ids = ids[:1]
		}
		for _, id := range ids {
			if n := c.line(id).Name; !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	switch {
	case len(names) > 0:
		return strings.Join(names, "、")
	case strict:
		return "線路中斷，丟棄"
	}
	return "線路中斷，改用其他線路"
}

// warnings 檢查會讓功能失效的系統設定。呼叫者必須持有鎖。
func (m *Manager) warnings(c *Config) []string {
	out := []string{}
	managed, dial := false, false
	groups := map[string][]string{}
	for _, l := range c.Lines {
		if !l.Enabled {
			continue
		}
		managed = managed || l.Type != wan.TypeSystem
		dial = dial || l.Type == wan.TypePPPoE
		if s := m.lines[l.ID]; s != nil {
			groups[s.phys] = append(groups[s.phys], l.Name)
		}
	}
	if managed && !wan.Alive(m.dir) {
		out = append(out, "負責撥號與 DHCP 的服務沒有執行。請執行 sudo systemctl enable --now scrubd-wan")
	}
	if dial && !wan.PPPReady() {
		out = append(out, "系統沒有 PPPoE 撥號程式。請安裝 ppp 套件，或重新執行安裝腳本")
	}
	if !c.Enabled {
		return out
	}
	for p, names := range groups {
		if len(names) > 1 && len(groups) == 1 {
			out = append(out, fmt.Sprintf("所有線路（%s）都使用同一條實體線路 %s，實體線路中斷時會一起斷線，無法互相備援", strings.Join(names, "、"), p))
		}
	}
	if err := systemReady(c); err != nil {
		out = append(out, err.Error())
	}
	if !forwarding() {
		out = append(out, "系統沒有開啟封包轉送，內部主機無法透過這些線路上網。請將 net.ipv4.ip_forward 設為 1")
	}
	for _, r := range c.Rules {
		if r.Enabled && r.ByApp() && (m.apps == nil || !m.apps.Active()) {
			out = append(out, "有選路規則使用應用程式條件，但應用程式控制沒有啟用，這些規則不會生效")
			break
		}
	}
	return out
}

// systemReady 檢查會讓選路無法運作的核心設定。
func systemReady(c *Config) error {
	for _, l := range c.Lines {
		if l.Enabled && strictFilter(l.Iface) {
			return fmt.Errorf("核心的來源檢查會丟棄 %s 的封包。請將 net.ipv4.conf.all.src_valid_mark 設為 1（新版安裝腳本會自動設定）", l.Name)
		}
	}
	ping := slices.ContainsFunc(c.Check.Targets, func(t Target) bool { return t.Type == "ping" })
	for _, l := range c.Lines {
		ping = ping || slices.ContainsFunc(l.Targets, func(t Target) bool { return t.Type == "ping" })
	}
	if ping && !pingAllowed() {
		return errors.New("系統不允許使用 ping 檢查。請將 net.ipv4.ping_group_range 設為「0 0」（新版安裝腳本會自動設定），或改用 tcp 檢查")
	}
	return nil
}

// checkOwner 確認要由本系統設定位址的介面，目前沒有被作業系統設定，避免兩邊互相覆蓋。
func (m *Manager) checkOwner(c *Config) error {
	for _, l := range c.Lines {
		if !l.Enabled || l.Type == wan.TypeSystem {
			continue
		}
		var ours []netip.Prefix
		if w, ok := wan.ReadStatus(m.dir, l.ID); ok && w.Iface == l.Iface {
			ours = w.Addresses
		}
		foreign, err := foreignAddrs(l.Iface, ours, l.Type == wan.TypePPPoE)
		if err != nil {
			return fmt.Errorf("線路 %q：%w", l.Name, err)
		}
		if len(foreign) > 0 {
			return fmt.Errorf("線路 %q：%s 已經由作業系統設定位址 %s。請將連線類型改為「沿用系統設定」，或先在作業系統移除這張網卡的設定", l.Name, l.Iface, strings.Join(foreign, "、"))
		}
	}
	return nil
}

// Try 套用新設定並開始倒數。空白的 PPPoE 密碼代表沿用原本的密碼。
func (m *Manager) Try(c Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != nil {
		return errors.New("上一次變更尚未確認，請先確認或復原")
	}
	if !m.running {
		return errors.New("服務正在啟動或結束，請稍後再試")
	}
	c.Lines = slices.Clone(c.Lines)
	for i := range c.Lines {
		l := &c.Lines[i]
		// 帳號改變時不沿用，避免把密碼送給另一個帳號。
		if old := m.confirmed.line(l.ID); l.Type == wan.TypePPPoE && l.Password == "" && old != nil && old.User == l.User {
			l.Password = old.Password
		}
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if err := m.checkOwner(&c); err != nil {
		return err
	}
	if c.Enabled {
		if err := systemReady(&c); err != nil {
			return err
		}
	}
	m.pending = &c
	if err := m.apply(); err != nil {
		m.pending = nil
		return errors.Join(err, m.apply())
	}
	m.deadline = time.Now().Add(m.window)
	m.timer = time.AfterFunc(m.window, func() { m.expire(&c) })
	return nil
}

// expire 在倒數結束時復原；只處理自己那一次變更。
func (m *Manager) expire(which *Config) {
	m.mu.Lock()
	if m.pending != which {
		m.mu.Unlock()
		return
	}
	err := m.revertLocked()
	m.mu.Unlock()
	m.onExpire(err)
}

// revertLocked 恢復已確認的設定。呼叫者必須持有鎖。
func (m *Manager) revertLocked() error {
	m.timer.Stop()
	m.pending = nil
	if !m.running {
		return nil
	}
	return m.apply()
}

// Revert 立即放棄尚未確認的變更。
func (m *Manager) Revert() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return errors.New("沒有待確認的變更")
	}
	return m.revertLocked()
}

// Confirm 保留目前的設定並寫入磁碟。
func (m *Manager) Confirm() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return errors.New("沒有待確認的變更，可能已逾時復原")
	}
	b, err := json.MarshalIndent(m.pending, "", "  ")
	if err != nil {
		return err
	}
	if err := policy.WriteFileAtomic(m.path, b); err != nil {
		return err
	}
	m.timer.Stop()
	m.confirmed, m.pending = *m.pending, nil
	return nil
}

// Close 停止倒數，並讓連線服務恢復成已確認的設定。必須在 Run 結束之後呼叫。
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return nil
	}
	m.timer.Stop()
	m.pending = nil
	var specs []wan.Spec
	for i := range m.confirmed.Lines {
		if m.confirmed.Lines[i].Enabled {
			specs = append(specs, m.confirmed.Lines[i].spec())
		}
	}
	return wan.Publish(m.dir, specs)
}

// Redact 移除設定中的密碼，供稽核記錄使用。
func (c Config) Redact() Config {
	c.Lines = slices.Clone(c.Lines)
	for i := range c.Lines {
		c.Lines[i].Password = ""
	}
	return c
}
