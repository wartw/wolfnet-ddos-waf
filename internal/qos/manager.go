//go:build linux

package qos

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"scrubd/internal/policy"
)

const (
	tick       = 2 * time.Second
	retryAfter = 30 * time.Second // 建立失敗後多久再試
	idleAfter  = 5 * time.Minute  // 沒有流量多久後收回使用者的類別
	activeRate = 64e3             // 超過這個速率才算「正在使用」
	busyShare  = 0.8              // 用量超過總速率的這個比例視為接近滿載
	topUsers   = 50               // 介面最多顯示的使用者數
)

// Source 是線路資訊的來源，由多線路功能提供。
type Source struct {
	Lines   func() []Line
	Quality func(id int) (rttMs, loss float64, ok bool) // loss 是百分比
}

// user 是一位使用者（一個內網 IP）目前的狀態。索引 0 為下載、1 為上傳。
type user struct {
	slot  int
	bytes [2]uint64
	rate  [2]float64
	last  time.Time // 最近一次有流量的時間
}

// direction 是一份頻寬其中一個方向的狀態。
type direction struct {
	dev    string
	line   float64 // 使用者填寫的速率
	limit  float64 // 每人上限
	tune   tuner
	plan   plan
	active int
	bytes  uint64
	sys    uint64
	rate   float64
}

// flow 是一份頻寬的執行狀態。
type flow struct {
	pipe
	dirs  [2]direction
	users map[netip.Addr]*user
	free  []int // 收回的名額
	next  int   // 下一個沒用過的名額
	base  map[int]*baseline
	rtt   float64
	known bool // 有沒有延遲資料
}

// Manager 管理 QoS 的設定與執行。
type Manager struct {
	path   string
	src    Source
	notify func(level, text string)
	tc, ip string
	nft    string
	wake   chan struct{}

	mu    sync.Mutex
	set   Settings
	flows []*flow
	fault string
	built string         // 目前套用的線路與設定，用來判斷是否需要重建
	devs  map[string]int // 已掛上過濾器的介面與其編號
	retry time.Time
	last  time.Time
}

// New 載入設定。設定檔有問題時仍可使用，只是 QoS 關閉。
func New(path string, src Source, notify func(level, text string)) *Manager {
	m := &Manager{path: path, src: src, notify: notify, wake: make(chan struct{}, 1), devs: map[string]int{},
		tc: findTool("tc"), ip: findTool("ip"), nft: findTool("nft")}
	var err error
	if m.set, err = load(path); err != nil {
		notify("alert", err.Error())
	}
	return m
}

// findTool 只從系統目錄尋找執行檔，不受 PATH 影響；找不到時回傳空字串。
func findTool(name string) string {
	for _, d := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"} {
		if fi, err := os.Stat(d + name); err == nil && fi.Mode()&0o111 != 0 {
			return d + name
		}
	}
	return ""
}

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "QoS" }

// Wake 通知線路設定或介面有變動，下一輪立即處理；不會等待。
func (m *Manager) Wake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run 定期調整分配直到 ctx 結束，結束時移除所有整形設定。
func (m *Manager) Run(ctx context.Context) error {
	m.mu.Lock()
	m.clean() // 清掉上次異常結束的殘留
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.clean()
	}()
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		m.mu.Lock()
		m.step(ctx, time.Now())
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-m.wake:
		}
	}
}

// Set 驗證、套用並保存設定；套用失敗時恢復原本的設定。
func (m *Manager) Set(ctx context.Context, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.set
	m.set, m.retry = s, time.Time{}
	m.step(ctx, time.Now())
	if s.Enabled && m.fault != "" {
		err = errors.New(m.fault)
	} else {
		err = policy.WriteFileAtomic(m.path, b)
	}
	if err != nil {
		m.set, m.retry = old, time.Time{}
		m.step(ctx, time.Now())
	}
	return err
}

// run 執行一個系統指令，內容由標準輸入傳入，不經過 shell。
func run(ctx context.Context, bin, stdin string, args ...string) error {
	if bin == "" {
		return errors.New("找不到 tc、ip 或 nft，請安裝 iproute2（RHEL 系列為 iproute 與 iproute-tc）與 nftables")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		return fmt.Errorf("%s 執行失敗：%w：%s", bin[strings.LastIndexByte(bin, '/')+1:], err, msg[:min(len(msg), 300)])
	}
	return nil
}

// batch 一次執行多個 tc 指令；遇到錯誤就停止。
func (m *Manager) batch(ctx context.Context, script string) error {
	if script == "" {
		return nil
	}
	return run(ctx, m.tc, script, "-batch", "-")
}

// load 把一段 nft 規則當成單一交易套用。
func (m *Manager) load(ctx context.Context, script string) error {
	if script == "" {
		return nil
	}
	return run(ctx, m.nft, script, "-f", "-")
}

// clean 移除本功能建立的所有設定；不存在的項目略過。呼叫者必須持有鎖。
//
// 先移除規則表，之後不會再有封包帶著標記，拆除整形介面時就不會丟失一般流量。
func (m *Manager) clean() {
	ctx := context.Background()
	if m.nft != "" {
		if err := m.load(ctx, fmt.Sprintf("table inet %s\ndelete table inet %s\n", table, table)); err != nil {
			m.notify("warn", "移除 QoS 規則失敗："+err.Error())
		}
	}
	for dev := range m.devs {
		m.detach(dev)
	}
	clear(m.devs)
	for _, dev := range []string{ifbDown, ifbUp} {
		if _, err := net.InterfaceByName(dev); err == nil {
			if err := run(ctx, m.ip, "", "link", "del", "dev", dev); err != nil {
				m.notify("warn", "移除 QoS 介面失敗："+err.Error())
			}
		}
	}
	m.flows, m.built = nil, ""
}

// detach 移除一個介面上的過濾器。介面可能已經消失，因此忽略錯誤；clsact 可能有其他程式在用，不移除。
func (m *Manager) detach(dev string) {
	_ = run(context.Background(), m.tc, "", "filter", "del", "dev", dev, "egress", "pref", fmt.Sprint(pref))
}

// attach 在介面掛上過濾器；重複執行時先移除舊的。
func (m *Manager) attach(ctx context.Context, dev, ifb string, index int) error {
	qs, err := listTC(unix.RTM_GETQDISC, index)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(qs, func(o tcObj) bool { return o.kind == "clsact" }) {
		if err := m.batch(ctx, "qdisc add dev "+dev+" clsact\n"); err != nil {
			return fmt.Errorf("介面 %s 無法加上過濾器，可能已有其他流量控制設定：%w", dev, err)
		}
	}
	m.detach(dev)
	if err := m.batch(ctx, filterLine(dev, ifb)); err != nil {
		return fmt.Errorf("介面 %s：%w", dev, err)
	}
	m.devs[dev] = index
	return nil
}

// step 執行一輪：需要時重建，否則讀取用量並調整。呼叫者必須持有鎖。
func (m *Manager) step(ctx context.Context, now time.Time) {
	var pipes []pipe
	if m.set.Enabled {
		pipes = groupLines(m.src.Lines())
	}
	want := fmt.Sprintf("%v|%v", m.set, pipes)
	if want != m.built {
		if now.Before(m.retry) {
			return
		}
		m.clean()
		m.fault = ""
		if len(pipes) > 0 {
			if err := m.build(ctx, pipes); err != nil {
				m.clean()
				m.fail(now, err)
				return
			}
		}
		m.built, m.last = want, now
	}
	if len(m.flows) == 0 {
		return
	}
	if err := m.adjust(ctx, now); err != nil {
		m.clean() // 不停在只套用一半的狀態；流量照常通過，只是暫時沒有 QoS
		m.fail(now, err)
	}
}

// fail 記錄錯誤並安排重試；相同的錯誤只通知一次。
func (m *Manager) fail(now time.Time, err error) {
	if m.fault != err.Error() {
		m.notify("alert", "QoS 無法套用，流量照常通過但沒有分配頻寬："+err.Error())
	}
	m.fault, m.retry = err.Error(), now.Add(retryAfter)
}

// build 建立整形介面、類別與分類規則。
func (m *Manager) build(ctx context.Context, pipes []pipe) error {
	for _, p := range pipes {
		for _, dev := range p.ifaces {
			if slices.Contains(m.set.LANs, dev) {
				return fmt.Errorf("%s 同時是內網介面與對外線路，請修正其中一邊", dev)
			}
		}
	}
	for _, dev := range []string{ifbDown, ifbUp} {
		for _, args := range [][]string{{"link", "add", "name", dev, "type", "ifb"}, {"link", "set", "dev", dev, "txqueuelen", "1000", "up"}} {
			if err := run(ctx, m.ip, "", args...); err != nil {
				return fmt.Errorf("無法建立整形介面：%w", err)
			}
		}
		// default 0：沒有對應類別的封包直接通過，不會被丟棄。
		if err := m.batch(ctx, fmt.Sprintf("qdisc add dev %s root handle %x: htb default 0\n", dev, major)); err != nil {
			return err
		}
	}
	for _, p := range pipes {
		f := &flow{pipe: p, users: map[netip.Addr]*user{}, next: 1, base: map[int]*baseline{}}
		f.dirs[0] = direction{dev: ifbDown, line: p.down, limit: m.set.UserDown * mbit, tune: newTuner()}
		f.dirs[1] = direction{dev: ifbUp, line: p.up, limit: m.set.UserUp * mbit, tune: newTuner()}
		for i := range f.dirs {
			d := &f.dirs[i]
			if d.line == 0 {
				continue
			}
			d.plan = allocate(d.line, d.tune.factor, 0, 0, expected(m.set.Users, pipes, p, i), m.set.Reserve, d.limit)
			if err := m.batch(ctx, lineClasses("add", d.dev, p.id, d.plan)); err != nil {
				return err
			}
		}
		m.flows = append(m.flows, f)
	}
	if err := m.attachAll(ctx); err != nil {
		return err
	}
	// 最後才啟用分類：在這之前沒有封包會進入整形介面。
	return m.load(ctx, tableScript(m.set.LANs, pipes))
}

// expected 依頻寬比例估計分到這份頻寬的人數。i 為 0 是下載、1 是上傳。
func expected(users int, pipes []pipe, p pipe, i int) float64 {
	pick := func(p pipe) float64 { return [2]float64{p.down, p.up}[i] }
	sum := 0.0
	for _, q := range pipes {
		sum += pick(q)
	}
	if sum == 0 {
		return 0
	}
	return float64(users) * pick(p) / sum
}

// attachAll 確認每個介面都掛著過濾器。PPPoE 重撥或介面重建後編號會改變，需要重新掛上；
// 暫時不存在的介面略過，出現後再處理。
func (m *Manager) attachAll(ctx context.Context) error {
	one := func(dev, ifb string) error {
		i, err := net.InterfaceByName(dev)
		if err != nil {
			delete(m.devs, dev)
			return nil
		}
		if m.devs[dev] == i.Index {
			return nil
		}
		return m.attach(ctx, dev, ifb, i.Index)
	}
	for _, dev := range m.set.LANs {
		if err := one(dev, ifbDown); err != nil {
			return err
		}
	}
	for _, f := range m.flows {
		for _, dev := range f.ifaces {
			if err := one(dev, ifbUp); err != nil {
				return err
			}
		}
	}
	return nil
}

// usage 讀取整形介面上每個類別的用量，以類別編號的低 16 位為鍵。
func usage(dev string) (map[int]tcObj, error) {
	i, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, fmt.Errorf("整形介面不見了：%w", err)
	}
	cs, err := listTC(unix.RTM_GETTCLASS, i.Index)
	if err != nil {
		return nil, err
	}
	out := make(map[int]tcObj, len(cs))
	for _, c := range cs {
		if c.kind == "htb" && c.handle>>16 == major {
			out[int(c.handle&0xffff)] = c
		}
	}
	return out, nil
}

// since 是兩次讀數的差；計數器重設時從零算起。
func since(cur, prev uint64) uint64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}

// adjust 讀取用量、加入新使用者、收回閒置的名額，並在需要時重新分配。
func (m *Manager) adjust(ctx context.Context, now time.Time) error {
	if err := m.attachAll(ctx); err != nil {
		return err
	}
	secs := now.Sub(m.last).Seconds()
	if secs < 0.5 { // 剛被喚醒，時間太短算不出可靠的速率
		return nil
	}
	m.last = now
	var stats [2]map[int]tcObj
	for i, dev := range []string{ifbDown, ifbUp} {
		var err error
		if stats[i], err = usage(dev); err != nil {
			return err
		}
	}
	pipes := make([]pipe, len(m.flows))
	for i, f := range m.flows {
		pipes[i] = f.pipe
	}
	for _, f := range m.flows {
		newcomers := f.measure(stats, secs, now)
		slow := f.quality(m.src.Quality)
		if newcomers {
			if err := m.admit(ctx, f, now); err != nil {
				return err
			}
		}
		if err := m.expire(ctx, f, now); err != nil {
			return err
		}
		for i := range f.dirs {
			d := &f.dirs[i]
			if d.line == 0 {
				continue
			}
			if m.set.AutoTune && f.known {
				d.tune.step(d.rate > d.plan.total*busyShare, slow, f.rtt)
			} else {
				d.tune = newTuner()
			}
			p := allocate(d.line, d.tune.factor, len(f.users), d.active, expected(m.set.Users, pipes, f.pipe, i), m.set.Reserve, d.limit)
			if !p.differs(d.plan) {
				continue
			}
			var b strings.Builder
			b.WriteString(lineClasses("change", d.dev, f.id, p))
			for _, u := range f.users {
				b.WriteString(userClass("change", d.dev, f.id, u.slot, p))
			}
			if err := m.batch(ctx, b.String()); err != nil {
				return err
			}
			d.plan = p
		}
	}
	return nil
}

// measure 由類別的累計值算出速率與使用人數；回傳系統類別是否有新流量，代表可能有新使用者。
func (f *flow) measure(stats [2]map[int]tcObj, secs float64, now time.Time) (newcomers bool) {
	for i := range f.dirs {
		d := &f.dirs[i]
		whole, sys := stats[i][minor(f.id, 0)], stats[i][minor(f.id, sysSlot)]
		d.rate = float64(since(whole.bytes, d.bytes)) * 8 / secs
		newcomers = newcomers || sys.bytes != d.sys
		d.bytes, d.sys, d.active = whole.bytes, sys.bytes, 0
		for _, u := range f.users {
			c := stats[i][minor(f.id, u.slot)]
			n := since(c.bytes, u.bytes[i])
			u.bytes[i], u.rate[i] = c.bytes, float64(n)*8/secs
			if n > 0 {
				u.last = now
			}
			if u.rate[i] > activeRate {
				d.active++
			}
		}
	}
	return newcomers
}

// quality 更新延遲資料，回傳是否有任何成員線路明顯變慢。
func (f *flow) quality(q func(int) (float64, float64, bool)) (slow bool) {
	f.rtt, f.known = 0, false
	if q == nil {
		return false
	}
	for _, id := range f.ids {
		rtt, loss, ok := q(id)
		if !ok || math.IsNaN(rtt) || rtt <= 0 {
			continue
		}
		b := f.base[id]
		if b == nil {
			b = new(baseline)
			f.base[id] = b
		}
		slow = b.slow(rtt, loss) || slow
		f.rtt, f.known = max(f.rtt, rtt), true
	}
	return slow
}

// admit 替新出現的使用者建立類別。名額用完時留在系統類別，仍可上網。
func (m *Manager) admit(ctx context.Context, f *flow, now time.Time) error {
	fresh := map[netip.Addr]int{}
	for _, fam := range families {
		seen, err := listAddrs(table, fmt.Sprintf("seen%d_%s", f.id, fam.n))
		if err != nil {
			return err
		}
		for _, a := range seen {
			if f.users[a] != nil || a.IsUnspecified() || a.IsMulticast() {
				continue
			}
			slot := 0
			if n := len(f.free); n > 0 {
				slot, f.free = f.free[n-1], f.free[:n-1]
			} else if f.next <= maxSlots {
				slot = f.next
				f.next++
			} else {
				break
			}
			fresh[a] = slot
			f.users[a] = &user{slot: slot, last: now}
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	var b strings.Builder
	for i := range f.dirs {
		if d := &f.dirs[i]; d.line > 0 {
			for _, slot := range fresh {
				b.WriteString(userClass("add", d.dev, f.id, slot, d.plan))
			}
		}
	}
	if err := m.batch(ctx, b.String()); err != nil {
		return err
	}
	return m.load(ctx, elemScript("add", f.id, fresh))
}

// expire 收回閒置使用者的類別。先移除對應再刪類別，封包才不會指向不存在的類別。
func (m *Manager) expire(ctx context.Context, f *flow, now time.Time) error {
	idle := map[netip.Addr]int{}
	for a, u := range f.users {
		if now.Sub(u.last) > idleAfter {
			idle[a] = u.slot
		}
	}
	if len(idle) == 0 {
		return nil
	}
	if err := m.load(ctx, elemScript("delete", f.id, idle)); err != nil {
		return err
	}
	var b strings.Builder
	for a, slot := range idle {
		for i := range f.dirs {
			if f.dirs[i].line > 0 {
				fmt.Fprintf(&b, "class del dev %s classid %s\n", f.dirs[i].dev, classID(f.id, slot))
			}
		}
		delete(f.users, a)
		f.free = append(f.free, slot)
	}
	return m.batch(ctx, b.String())
}

// DirStatus 是一個方向的狀態，速率單位為 Mbps。
type DirStatus struct {
	Line      float64 `json:"line"` // 使用者填寫的速率；0 代表沒有填寫，不管理這個方向
	Total     float64 `json:"total"`
	Used      float64 `json:"used"`
	Guarantee float64 `json:"guarantee"`
	Ceil      float64 `json:"ceil"`
	Active    int     `json:"active"`
	Reduced   bool    `json:"reduced"` // 因延遲升高而調降中
}

// UserStatus 是一位使用者的用量，單位為 Mbps。
type UserStatus struct {
	Addr netip.Addr `json:"addr"`
	Down float64    `json:"down"`
	Up   float64    `json:"up"`
}

// FlowStatus 是一條實體線路的狀態。
type FlowStatus struct {
	ID    int          `json:"id"`
	Names []string     `json:"names"`
	Down  DirStatus    `json:"down"`
	Up    DirStatus    `json:"up"`
	RTT   float64      `json:"rtt"` // 毫秒；0 代表沒有量測資料
	Known int          `json:"known"`
	Users []UserStatus `json:"users,omitempty"`
}

// Status 是提供給管理介面的設定與狀態。
type Status struct {
	Settings Settings     `json:"settings"`
	Fault    string       `json:"fault"`
	Flows    []FlowStatus `json:"flows"`
	Missing  []string     `json:"missing"` // 還沒有填寫頻寬的線路
	Lines    int          `json:"lines"`   // 已設定的線路數
	WANs     []string     `json:"wans"`    // 線路使用的介面，不可當作內網
	Down     float64      `json:"down"`    // 所有線路合計的 Mbps，供啟用前試算
	Up       float64      `json:"up"`
}

// Status 回傳目前狀態。users 為 true 時附上每位使用者的用量。
func (m *Manager) Status(users bool) Status {
	lines := m.src.Lines()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Settings: m.set, Fault: m.fault, Flows: []FlowStatus{}, Missing: []string{}, Lines: len(lines), WANs: []string{}}
	for _, l := range lines {
		st.WANs = append(st.WANs, l.Iface)
		if !(l.Down > 0 && l.Up > 0) {
			st.Missing = append(st.Missing, l.Name)
		}
	}
	for _, p := range groupLines(lines) {
		st.Down += p.down / mbit
		st.Up += p.up / mbit
	}
	for _, f := range m.flows {
		fs := FlowStatus{ID: f.id, Names: f.names, RTT: f.rtt, Known: len(f.users)}
		for i, out := range []*DirStatus{&fs.Down, &fs.Up} {
			d := f.dirs[i]
			if d.line == 0 {
				continue
			}
			*out = DirStatus{Line: d.line / mbit, Total: d.plan.total / mbit, Used: d.rate / mbit, Guarantee: d.plan.guarantee / mbit,
				Ceil: d.plan.ceil / mbit, Active: d.active, Reduced: d.tune.factor < maxFactor-0.001}
		}
		if users {
			for a, u := range f.users {
				fs.Users = append(fs.Users, UserStatus{a, u.rate[0] / mbit, u.rate[1] / mbit})
			}
			slices.SortFunc(fs.Users, func(a, b UserStatus) int {
				return cmp.Or(cmp.Compare(b.Down+b.Up, a.Down+a.Up), a.Addr.Compare(b.Addr))
			})
			fs.Users = fs.Users[:min(len(fs.Users), topUsers)]
		}
		st.Flows = append(st.Flows, fs)
	}
	return st
}
