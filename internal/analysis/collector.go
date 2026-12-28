package analysis

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/core"
	"scrubd/internal/policy"
	"scrubd/internal/scrub"
)

const (
	hourLayout = "2006010215"
	hourSuffix = ".json.gz"
	maxHour    = 64 << 20 // 解壓後的大小上限，避免損壞的檔案耗盡記憶體

	failWindow = time.Hour // 登入失敗在這段時間內才算「先前的失敗」
	failLimit  = 5         // 失敗達到這個次數後又成功，視為可能遭到破解
	maxFails   = 20000
	maxKnown   = 5000
	maxTold    = 5000
	knownLife  = 90 * 24 * time.Hour
	learning   = 7 * 24 * time.Hour // 先學習一週，之後才提示「第一次出現的登入來源」
)

// module 是本套件送出事件時使用的模組名稱；分析時會略過，避免自己的警示又被當成新狀況。
const module = "analysis"

// failure 是某來源最近的登入失敗。
type failure struct {
	n    int
	last time.Time
}

// memory 是需要跨重新啟動保留的內容。
type memory struct {
	Since time.Time            `json:"since"` // 開始蒐集的時間
	Known map[string]time.Time `json:"known"` // 出現過的登入組合與最後一次時間
	Told  map[string]time.Time `json:"told"`  // 已經警示過的狀況
}

// Collector 即時彙整各模組的事件。所有方法都只更新記憶體，不等待磁碟。
type Collector struct {
	dir  string
	warn func(format string, args ...any) // 立即警示；不可在持有鎖時呼叫

	mu    sync.Mutex
	cur   *Hour
	ready []*Hour // 已結束、等待寫入磁碟的小時
	fails map[string]failure
	mem   memory
	now   func() time.Time
}

// newCollector 建立彙整器，並接續磁碟上這個小時的統計。
func newCollector(dir string, warn func(string, ...any)) (*Collector, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c := &Collector{dir: dir, warn: warn, fails: map[string]failure{}, now: time.Now}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if json.Unmarshal(b, &c.mem) != nil { // 第一次啟動或檔案損壞：重新學習即可，不影響防護
		c.mem = memory{}
	}
	if c.mem.Since.IsZero() {
		c.mem.Since = c.now()
	}
	if c.mem.Known == nil {
		c.mem.Known = map[string]time.Time{}
	}
	if c.mem.Told == nil {
		c.mem.Told = map[string]time.Time{}
	}
	start := c.now().UTC().Truncate(time.Hour)
	if c.cur, err = c.read(start); err != nil {
		c.cur = newHour(start) // 不存在或損壞時從頭計算
	}
	return c, nil
}

// hour 回傳目前這個小時的統計；跨小時時換新的一份。呼叫者必須持有鎖。
func (c *Collector) hour() *Hour {
	start := c.now().UTC().Truncate(time.Hour)
	if start.After(c.cur.Start) {
		c.ready = append(c.ready, c.cur)
		if len(c.ready) > 48 { // 磁碟長時間寫不進去時，捨棄最舊的
			c.ready = c.ready[1:]
		}
		c.cur = newHour(start)
	}
	return c.cur
}

// OnRate 累計流量；由清洗引擎在每個觀測週期呼叫。
func (c *Collector) OnRate(p scrub.Point, secs float64) {
	if secs <= 0 || secs > 600 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &c.hour().Traffic
	if p.DropPPS > t.PeakDropPPS || t.PeakDropPPS == 0 && p.InPPS > t.PeakInPPS {
		t.PeakAt = c.now().UTC()
	}
	t.Seconds += secs
	t.InBytes += p.InBPS / 8 * secs
	t.InPackets += p.InPPS * secs
	t.DropBytes += p.DropBPS / 8 * secs
	t.DropPackets += p.DropPPS * secs
	t.PeakInBPS = max(t.PeakInBPS, p.InBPS)
	t.PeakInPPS = max(t.PeakInPPS, p.InPPS)
	t.PeakDropBPS = max(t.PeakDropBPS, p.DropBPS)
	t.PeakDropPPS = max(t.PeakDropPPS, p.DropPPS)
}

// OnEvent 統計各模組的事件，並保留警示的內容。
func (c *Collector) OnEvent(e core.Event) {
	if e.Level == "info" || e.Module == module {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.hour()
	m := slot(h.Modules, e.Module)
	if e.Level != "alert" {
		m.Warn++
		return
	}
	m.Alert++
	text := clip(e.Text, 300)
	a := slot(h.Alerts, e.Module+"|"+text)
	a.Module, a.Text, a.Last = e.Module, text, e.Time.UTC()
	a.Count++
	h.bound(1)
}

// OnRecord 統計稽核動作。封鎖另外由事件計算，這裡略過。
func (c *Collector) OnRecord(r audit.Record) {
	if r.Action == "block.add" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h := c.hour(); len(h.Actions) < 200 || h.Actions[r.Action] > 0 {
		h.Actions[r.Action]++
	}
}

// OnLog 統計外部設備送來的日誌。severity 為 Syslog 的嚴重程度，3 以下是錯誤。
func (c *Collector) OnLog(sender string, severity int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.hour()
	s := slot(h.Senders, sender)
	s.Count++
	s.Hours, s.Last = 1, c.now().UTC()
	if severity <= 3 {
		s.Errors++
	}
	prune(h.Senders, keepNames, func(s *Sender) int { return s.Count })
}

// OnIncident 統計結構化事件。
func (c *Collector) OnIncident(i core.Incident) {
	if s := c.count(i); s != nil && s.Reason == "failures" {
		c.warn("%s", suspiciousText(*s))
	}
	if i.Kind == core.KindADAlert && i.Severity <= 2 && c.tell("ad|"+i.Host+"|"+i.Text) {
		c.warn(core.ADAlertPrefix+"%s：%s", i.Host, i.Text)
	}
}

// count 更新統計；發現可疑的成功登入時回傳內容。
func (c *Collector) count(i core.Incident) *Suspicious {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, at := c.hour(), i.Time.UTC()
	if len(h.Kinds) < 100 || h.Kinds[i.Kind] > 0 {
		h.Kinds[i.Kind]++
	}
	if i.Kind == core.KindLoginOK {
		return c.login(h, i, at)
	}
	if i.Kind == core.KindVuln { // 弱點不是攻擊，只計次數；內容由 Extra 提供，避免列入受攻擊的對象
		return nil
	}
	blocked := 0
	if i.Blocked {
		blocked = 1
	}
	if i.Kind != core.KindBlock && isAttack(i.Kind) {
		h.Blocked += blocked
	}
	if i.Source.IsValid() {
		s := h.Sources[i.Source]
		if s == nil {
			s = &Source{Kinds: map[string]int{}, First: at}
			h.Sources[i.Source] = s
		}
		s.Last = at
		if i.Kind == core.KindBlock {
			s.Bans++
		} else {
			s.Kinds[i.Kind]++
			s.Blocked += blocked
		}
	}
	if i.Kind == core.KindBlock {
		h.Bans[i.Module]++
		h.bound(1)
		return nil
	}
	if i.Kind == core.KindADAlert || i.Kind == core.KindADLockout || i.Kind == core.KindADChange {
		n := slot(h.Notes, i.Rule+"|"+i.Host+"|"+i.Text)
		n.Kind, n.Rule, n.Name, n.Host, n.Text, n.Severity, n.Last = i.Kind, i.Rule, i.RuleName, i.Host, i.Text, i.Severity, at
		n.Count++
	}
	if i.Rule != "" {
		r := slot(h.Rules, i.Kind+"|"+clip(i.Rule, 200))
		r.Kind, r.ID, r.Name, r.Severity = i.Kind, clip(i.Rule, 200), clip(i.RuleName, 200), i.Severity
		r.Count++
		r.Blocked += blocked
	}
	// 防火牆拒絕紀錄的對象過於分散，沒有參考價值。
	if name, kind := clip(i.Target, 200), category(i.Kind); i.Kind != core.KindDeviceDeny {
		if i.Host != "" {
			name, kind = clip(i.Host, 200), "host"
		}
		if name != "" {
			t := slot(h.Targets, kind+"|"+name)
			t.Kind, t.Name = kind, name
			t.Count++
			t.Blocked += blocked
		}
	}
	if category(i.Kind) == "login" && i.Source.IsValid() {
		c.failed(failKey(i), at)
	}
	h.bound(1)
	return nil
}

// failKey 以來源與主機區分登入失敗，同一來源登入別台主機成功不應算在一起。
func failKey(i core.Incident) string { return i.Source.String() + "|" + i.Module + "|" + i.Host }

// failed 累計登入失敗。呼叫者必須持有鎖。
func (c *Collector) failed(key string, at time.Time) {
	f := c.fails[key]
	if at.Sub(f.last) > failWindow {
		f.n = 0
	}
	if f.n == 0 && len(c.fails) >= maxFails { // 大量偽造來源不可耗盡記憶體，隨機淘汰一筆
		for k := range c.fails {
			delete(c.fails, k)
			break
		}
	}
	c.fails[key] = failure{f.n + 1, at}
}

// login 記錄成功登入，並比對先前的失敗與是否第一次出現。呼叫者必須持有鎖。
func (c *Collector) login(h *Hour, i core.Incident, at time.Time) *Suspicious {
	key := strings.Join([]string{i.Module, i.Host, clip(i.Target, 100), i.Source.String()}, "|")
	l := slot(h.Logins, key)
	l.Module, l.Host, l.User, l.Source, l.Last = i.Module, clip(i.Host, 200), clip(i.Target, 100), i.Source, at
	l.Count++
	s := Suspicious{Login: *l}
	s.Count = 1
	prune(h.Logins, keepLogins, func(l *Login) int { return l.Count })

	_, seen := c.mem.Known[key]
	if !seen && len(c.mem.Known) >= maxKnown {
		oldest := ""
		for k, v := range c.mem.Known {
			if oldest == "" || v.Before(c.mem.Known[oldest]) {
				oldest = k
			}
		}
		delete(c.mem.Known, oldest)
	}
	c.mem.Known[key] = at

	f := c.fails[failKey(i)]
	delete(c.fails, failKey(i))
	switch {
	case i.Source.IsValid() && f.n >= failLimit && at.Sub(f.last) <= failWindow:
		s.Reason, s.Fails = "failures", f.n
	case !seen && i.Source.IsValid() && at.Sub(c.mem.Since) > learning:
		s.Reason = "new"
	default:
		return nil
	}
	if len(h.Suspicious) < 50 {
		h.Suspicious = append(h.Suspicious, s)
	}
	return &s
}

// tell 判斷一個狀況現在是否該警示；同一狀況一天只警示一次。
func (c *Collector) tell(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if t, ok := c.mem.Told[id]; ok && now.Sub(t) < 24*time.Hour {
		return false
	}
	if len(c.mem.Told) >= maxTold { // 內容可由攻擊者影響，數量必須有上限；狀況仍會列在分析結果
		return false
	}
	c.mem.Told[id] = now
	return true
}

// since 回傳開始蒐集的時間。
func (c *Collector) since() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mem.Since
}

// save 把統計寫入磁碟。編碼在鎖內完成，寫檔在鎖外，不拖慢送出事件的模組。
func (c *Collector) save() error {
	c.mu.Lock()
	c.hour()
	now := c.now()
	for k, f := range c.fails {
		if now.Sub(f.last) > failWindow {
			delete(c.fails, k)
		}
	}
	for k, t := range c.mem.Known {
		if now.Sub(t) > knownLife {
			delete(c.mem.Known, k)
		}
	}
	for k, t := range c.mem.Told {
		if now.Sub(t) > 48*time.Hour {
			delete(c.mem.Told, k)
		}
	}
	ready := c.ready
	c.ready = nil
	cur, err := json.Marshal(c.cur)
	start := c.cur.Start
	state, serr := json.Marshal(c.mem)
	c.mu.Unlock()
	if err := errors.Join(err, serr); err != nil {
		return err
	}
	var errs []error
	for _, h := range ready {
		cut(h.Sources, keepSources, (*Source).weight) // 已結束的小時縮到名額以內再保存
		b, err := json.Marshal(h)
		if err == nil {
			err = c.write(h.Start, b)
		}
		if err != nil {
			errs = append(errs, err)
			c.mu.Lock()
			c.ready = append(c.ready, h)
			c.mu.Unlock()
		}
	}
	errs = append(errs, c.write(start, cur), policy.WriteFileAtomic(filepath.Join(c.dir, "state.json"), state))
	return errors.Join(errs...)
}

// file 回傳某小時的檔案位置。
func (c *Collector) file(start time.Time) string {
	return filepath.Join(c.dir, start.UTC().Format(hourLayout)+hourSuffix)
}

// write 壓縮並寫入一個小時的統計。
func (c *Collector) write(start time.Time, b []byte) error {
	z, err := pack(b)
	if err != nil {
		return err
	}
	return policy.WriteFileAtomic(c.file(start), z)
}

// read 讀取磁碟上某小時的統計。
func (c *Collector) read(start time.Time) (*Hour, error) {
	b, err := os.ReadFile(c.file(start))
	if err != nil {
		return nil, err
	}
	h := &Hour{}
	if err := unpack(b, h); err != nil {
		return nil, fmt.Errorf("%s：%w", c.file(start), err)
	}
	h.Start = start
	h.fill()
	return h, nil
}

// load 依序取得 [from, to) 內有資料的小時，並交給 fn。檔案損壞時略過，報表會顯示資料不完整。
func (c *Collector) load(from, to time.Time, fn func(*Hour)) error {
	for t := from.UTC().Truncate(time.Hour); t.Before(to); t = t.Add(time.Hour) {
		h, err := c.snapshot(t)
		if err != nil {
			return err
		}
		if h == nil {
			if h, err = c.read(t); err != nil {
				continue
			}
		}
		fn(h)
	}
	return nil
}

// snapshot 複製仍在記憶體中的小時；不在記憶體中時回傳 nil。
func (c *Collector) snapshot(t time.Time) (*Hour, error) {
	c.mu.Lock()
	var b []byte
	var err error
	for _, h := range append([]*Hour{c.cur}, c.ready...) {
		if h.Start.Equal(t) {
			b, err = json.Marshal(h)
		}
	}
	c.mu.Unlock()
	if b == nil || err != nil {
		return nil, err
	}
	out := &Hour{}
	if err := json.Unmarshal(b, out); err != nil {
		return nil, err
	}
	out.fill()
	return out, nil
}

// expire 刪除超過保存期限的統計。
func (c *Collector) expire(before time.Time) error {
	es, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range es {
		name, ok := strings.CutSuffix(e.Name(), hourSuffix)
		if t, err := time.Parse(hourLayout, name); ok && err == nil && t.Before(before) {
			errs = append(errs, os.Remove(filepath.Join(c.dir, e.Name())))
		}
	}
	return errors.Join(errs...)
}

// pack 以 gzip 壓縮。
func pack(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	_, err := z.Write(b)
	err = errors.Join(err, z.Close()) // 關閉後內容才完整，必須在取出之前
	return buf.Bytes(), err
}

// unpack 解壓並解析，大小有上限。
func unpack(b []byte, v any) error {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(z, maxHour))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// clip 把文字截短到 n 個字元，並移除不合法的內容。
func clip(s string, n int) string {
	if len(s) <= n && strings.ToValidUTF8(s, "") == s {
		return s
	}
	if r := []rune(strings.ToValidUTF8(s, "?")); len(r) > n {
		return string(r[:n]) + "…"
	} else {
		return string(r)
	}
}

// where 描述登入的地點。
func (l Login) where() string {
	switch {
	case l.Host != "":
		return "主機 " + l.Host
	case l.Module == "admin":
		return "管理介面"
	default:
		return "堡壘機"
	}
}

// show 顯示來源；單一位址不加遮罩。
func show(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// suspiciousText 說明一次可疑的登入。
func suspiciousText(s Suspicious) string {
	if s.Reason == "failures" {
		return fmt.Sprintf("%s 連續登入失敗 %d 次後，以帳號 %s 成功登入%s，密碼可能已被破解", show(s.Source), s.Fails, s.User, s.where())
	}
	return fmt.Sprintf("帳號 %s 第一次從 %s 登入%s", s.User, show(s.Source), s.where())
}
