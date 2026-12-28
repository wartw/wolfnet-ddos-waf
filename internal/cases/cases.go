// Package cases 把各模組的資安事件關聯成案件，並提供處理流程：指派、期限、逾時升級、處置與結案。
//
// 關聯的依據是「同一台主機」與「同一個來源」。單一模組的零星事件不會開案；
// 出現明確的入侵跡象，或同一個來源同時出現在不同層面時才開案，值班人員才不會被淹沒。
package cases

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/notify"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

const (
	queueSize    = 8192
	quietAfter   = 24 * time.Hour // 案件這麼久沒有新事件後，再發生時另開新案
	trailWindow  = time.Hour      // 關聯不同層面事件的時間
	maxTrails    = 20000
	maxOpen      = 1000
	maxCases     = 5000
	keepClosed   = 180 * 24 * time.Hour
	maxTimeline  = 300
	maxNotes     = 200
	massWindow   = 5 * time.Minute
	massSources  = 50 // 這段時間內封鎖這麼多來源，視為大規模攻擊
	maxReminders = 4
)

// 案件狀態。
const (
	StatusNew       = "new"       // 尚未有人接手
	StatusWorking   = "working"   // 處理中
	StatusContained = "contained" // 已控制，等待復原或調查
	StatusClosed    = "closed"
)

// 結案原因。
const (
	ResolvedFixed  = "fixed"          // 已處理
	ResolvedFalse  = "false_positive" // 誤判
	ResolvedBenign = "expected"       // 確有其事，但屬於正常作業
)

// Entry 是時間軸上的一筆事件；重複的事件會合併次數。
type Entry struct {
	Time     time.Time    `json:"time"`
	Last     time.Time    `json:"last"`
	Kind     string       `json:"kind"`
	Module   string       `json:"module"`
	Host     string       `json:"host"`
	Source   netip.Prefix `json:"source"`
	Rule     string       `json:"rule"`
	RuleName string       `json:"rule_name"`
	Target   string       `json:"target"`
	Severity int          `json:"severity"`
	Blocked  bool         `json:"blocked"`
	Text     string       `json:"text"`
	Count    int          `json:"count"`
}

// Note 是人員或系統留下的處理紀錄。
type Note struct {
	Time   time.Time `json:"time"`
	Author string    `json:"author"`
	Text   string    `json:"text"`
	Auto   bool      `json:"auto"` // 由系統自動產生
}

// Case 是一個案件。
type Case struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	Severity   int            `json:"severity"`
	Status     string         `json:"status"`
	Resolution string         `json:"resolution"`
	Assignee   string         `json:"assignee"`
	Created    time.Time      `json:"created"`
	Updated    time.Time      `json:"updated"` // 最後一次事件的時間
	Acked      time.Time      `json:"acked"`
	Closed     time.Time      `json:"closed"`
	Due        time.Time      `json:"due"` // 必須接手的期限；零值為沒有期限
	Reminders  int            `json:"reminders"`
	Hosts      []string       `json:"hosts"`
	Sources    []netip.Prefix `json:"sources"`
	Layers     []string       `json:"layers"` // 涉及的層面
	Related    []string       `json:"related"`
	Events     int            `json:"events"`
	Graded     bool           `json:"graded"` // 嚴重度已由人員決定
	Mass       bool           `json:"mass"`   // 大規模攻擊案件，不列出個別來源
	Held       bool           `json:"held"`   // 事件數還沒達到通知閥值，尚未通知
	Timeline   []Entry        `json:"timeline,omitempty"`
	Notes      []Note         `json:"notes,omitempty"`
}

// open 判斷案件是否尚未結案。
func (c *Case) open() bool { return c.Status != StatusClosed }

// Mute 是一條忽略規則，用來排除確認過的誤判。
type Mute struct {
	ID      string    `json:"id"`
	Host    string    `json:"host"` // 空白代表所有主機
	Rule    string    `json:"rule"`
	Target  string    `json:"target"` // 空白代表所有對象
	Reason  string    `json:"reason"`
	Author  string    `json:"author"`
	Created time.Time `json:"created"`
	Hits    int       `json:"hits"`
}

// matches 判斷事件是否應忽略。
func (m Mute) matches(i core.Incident) bool {
	return m.Rule == i.Rule && (m.Host == "" || m.Host == i.Host) && (m.Target == "" || m.Target == i.Target)
}

// Settings 是案件流程的設定。
type Settings struct {
	AckMinutes  [5]int `json:"ack_minutes"`  // 各嚴重度必須接手的分鐘數，索引即嚴重度；0 為沒有期限
	AutoIsolate bool   `json:"auto_isolate"` // 嚴重的主機入侵跡象出現時自動隔離
	Mutes       []Mute `json:"mutes"`
}

// defaults 是預設的處理期限：嚴重 15 分鐘、高 1 小時、中 8 小時。
func defaults() Settings { return Settings{AckMinutes: [5]int{0, 15, 60, 480, 0}, Mutes: []Mute{}} }

// Responder 執行對主機的處置，由 edr 模組實作。
type Responder interface {
	// Find 以名稱找出主機編號與目前是否要求隔離。
	Find(name string) (id string, isolated, ok bool)
	// SetIsolated 要求隔離或解除隔離。
	SetIsolated(id string, on bool, reason string) error
}

// Sender 送出告警，由 notify 模組實作。
type Sender interface {
	Send(notify.Message)
	// MinEvents 是中、低等級的案件要累積幾件事件才通知。
	MinEvents() int
}

// trail 是一個來源在一小時內出現過的層面。
type trail struct {
	last   time.Time
	layers map[string]time.Time
	events []Entry // 開案時一併放進時間軸
}

// Manager 是案件模組。
type Manager struct {
	dir     string
	send    Sender
	hosts   Responder // 沒有啟用主機代理時為 nil
	audit   func(action, object, detail string)
	queue   chan core.Incident
	urgent  chan core.Incident // 足以開案的事件走獨立佇列，不會被大量攻擊事件擠掉
	dropped atomic.Int64

	saving sync.Mutex // 一次只有一個寫檔動作，避免較舊的內容蓋掉較新的

	mu       sync.Mutex
	cases    map[string]*Case
	active   []*Case // 未結案件；每件事件都要比對，因此另外列出
	dirty    map[string]bool
	settings Settings
	saveCfg  bool
	trails   map[netip.Prefix]*trail
	blocks   map[netip.Prefix]time.Time // 近期封鎖的來源，用來判斷大規模攻擊
}

// New 載入既有案件。audit 用來記錄系統自動執行的處置。
func New(dataDir string, send Sender, hosts Responder, audit func(action, object, detail string)) (*Manager, error) {
	m := &Manager{dir: filepath.Join(dataDir, "cases"), send: send, hosts: hosts, audit: audit, queue: make(chan core.Incident, queueSize), urgent: make(chan core.Incident, queueSize), cases: map[string]*Case{}, dirty: map[string]bool{},
		settings: defaults(), trails: map[netip.Prefix]*trail{}, blocks: map[netip.Prefix]time.Time{}}
	if err := platform.SecureDir(m.dir); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(m.settingsPath())
	if err == nil {
		err = json.Unmarshal(b, &m.settings)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("案件設定無法讀取：%w", err)
	}
	if m.settings.Mutes == nil {
		m.settings.Mutes = []Mute{}
	}
	files, err := filepath.Glob(filepath.Join(m.dir, "C*.json"))
	if err != nil {
		return nil, err
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		c := &Case{}
		if err == nil {
			err = json.Unmarshal(b, c)
		}
		if err != nil || c.ID+".json" != filepath.Base(p) { // 單一案件損壞不應讓整個防護停擺
			slog.Error("案件檔無法讀取，已略過", "file", p, "err", err)
			continue
		}
		m.cases[c.ID] = c
	}
	m.refreshLocked()
	return m, nil
}

// refreshLocked 重新整理未結案件的清單。呼叫者必須持有鎖。
func (m *Manager) refreshLocked() {
	m.active = nil
	for _, c := range m.cases {
		if c.open() {
			m.active = append(m.active, c)
		}
	}
}

// settingsPath 是流程設定的位置。
func (m *Manager) settingsPath() string { return filepath.Join(m.dir, "settings.json") }

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "事件案件" }

// OnEvent 不處理給人看的事件；需要的內容都在結構化事件中。
func (m *Manager) OnEvent(core.Event) {}

// OnIncident 把事件放進佇列，立即返回。攻擊量過大時捨棄並計數，不拖慢防護。
func (m *Manager) OnIncident(i core.Incident) {
	q := m.queue
	if serious(i) {
		q = m.urgent
	}
	select {
	case q <- i:
	default:
		m.dropped.Add(1)
	}
}

// Run 處理事件、期限與存檔，直到 ctx 結束。
func (m *Manager) Run(ctx context.Context) error {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return m.flush()
		case i := <-m.urgent:
			m.handle(i)
		case i := <-m.queue:
			m.handle(i)
		case now := <-t.C:
			m.tick(now)
			if err := m.flush(); err != nil {
				slog.Error("案件無法存檔", "err", err)
			}
		}
	}
}

// layerOf 把事件種類歸到一個層面。封鎖是處置的結果，不算獨立的跡象，因此沒有層面。
func layerOf(kind string) string {
	switch {
	case kind == core.KindWAF || kind == core.KindHTTPRate || kind == core.KindAccess || kind == core.KindBot:
		return "web"
	case kind == core.KindSSHLogin || kind == core.KindAdminLogin || kind == core.KindHostLogin || kind == core.KindADLogin || kind == core.KindADLockout:
		return "login"
	case kind == core.KindIDS || kind == core.KindDeviceIDS || kind == core.KindDeviceDeny:
		return "network"
	case strings.HasPrefix(kind, "host_") || kind == core.KindADAlert:
		return "host"
	}
	return ""
}

// serious 判斷單一事件是否足以開案。
// 來自外部網路的攻擊嘗試每天都有，本身不代表受害；主機上出現的跡象才代表可能已經入侵。
func serious(i core.Incident) bool {
	if i.Severity < 1 {
		return false
	}
	switch i.Kind {
	case core.KindDeviceIDS:
		return i.Severity == 1 && !i.Blocked
	case core.KindLoginOK:
		return false
	}
	return (strings.HasPrefix(i.Kind, "host_") || i.Kind == core.KindADAlert) && i.Severity <= 2
}

// entry 轉成時間軸的格式。
func entry(i core.Incident) Entry {
	return Entry{Time: i.Time, Last: i.Time, Kind: i.Kind, Module: i.Module, Host: i.Host, Source: i.Source, Rule: i.Rule, RuleName: i.RuleName, Target: clip(i.Target, 300), Severity: i.Severity, Blocked: i.Blocked, Text: clip(i.Text, 1500), Count: 1}
}

// clip 限制長度。
func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// handle 處理一件事件：忽略、併入既有案件，或開新案件。
func (m *Manager) handle(i core.Incident) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k := range m.settings.Mutes {
		if m.settings.Mutes[k].matches(i) {
			m.settings.Mutes[k].Hits++
			m.saveCfg = true
			return
		}
	}
	if i.Kind == core.KindBlock {
		m.massLocked(i, now)
	}
	e, layer := entry(i), layerOf(i.Kind)
	c := m.findLocked(i, now)
	if c == nil {
		multi := m.trackLocked(i, e, layer, now)
		if !serious(i) && !multi {
			return
		}
		if c = m.createLocked(i, now); c == nil {
			return
		}
		if t := m.trails[i.Source]; t != nil {
			for _, old := range t.events {
				m.addLocked(c, old, layerOf(old.Kind))
			}
			delete(m.trails, i.Source)
		} else {
			m.addLocked(c, e, layer)
		}
		m.gradeLocked(c)
		m.announceLocked(c, "新案件")
	} else {
		before := c.Severity
		m.addLocked(c, e, layer)
		m.gradeLocked(c)
		if c.Severity < before {
			m.dueLocked(c, now)
			m.announceLocked(c, "案件升為"+severityName(c.Severity))
		} else if c.Held && c.Status == StatusNew && c.Events >= m.send.MinEvents() {
			m.announceLocked(c, "新案件")
		}
	}
	m.isolateLocked(c, i)
}

// severityName 是嚴重度的名稱。
func severityName(n int) string {
	return []string{"一般", "嚴重", "高", "中", "低"}[min(max(n, 0), 4)]
}

// findLocked 找出事件所屬的未結案件，主機優先於來源。兩者分屬不同案件時互相註明關聯。
func (m *Manager) findLocked(i core.Incident, now time.Time) *Case {
	var byHost, bySource *Case
	for _, c := range m.active {
		if c.Mass || now.Sub(c.Updated) > quietAfter {
			continue
		}
		if i.Host != "" && slices.Contains(c.Hosts, i.Host) && (byHost == nil || c.Created.After(byHost.Created)) {
			byHost = c
		}
		if i.Source.IsValid() && slices.Contains(c.Sources, i.Source) && (bySource == nil || c.Created.After(bySource.Created)) {
			bySource = c
		}
	}
	if byHost != nil && bySource != nil && byHost != bySource {
		m.relateLocked(byHost, bySource)
	}
	if byHost != nil {
		return byHost
	}
	return bySource
}

// relateLocked 讓兩個案件互相參照。
func (m *Manager) relateLocked(a, b *Case) {
	for _, p := range [][2]*Case{{a, b}, {b, a}} {
		if !slices.Contains(p[0].Related, p[1].ID) && len(p[0].Related) < 50 {
			p[0].Related = append(p[0].Related, p[1].ID)
			m.dirty[p[0].ID] = true
		}
	}
}

// trackLocked 記錄來源出現過的層面，回傳是否已跨越兩個以上的層面。
func (m *Manager) trackLocked(i core.Incident, e Entry, layer string, now time.Time) bool {
	if !i.Source.IsValid() || layer == "" {
		return false
	}
	t := m.trails[i.Source]
	if t == nil {
		if len(m.trails) >= maxTrails { // 偽造大量來源時隨機淘汰，限制記憶體
			for k := range m.trails {
				delete(m.trails, k)
				break
			}
		}
		t = &trail{layers: map[string]time.Time{}}
		m.trails[i.Source] = t
	}
	for l, at := range t.layers {
		if now.Sub(at) > trailWindow {
			delete(t.layers, l)
		}
	}
	t.last, t.layers[layer] = now, now
	if !merge(t.events, e) && len(t.events) < 20 {
		t.events = append(t.events, e)
	}
	return len(t.layers) >= 2
}

// merge 把相同的事件合併成一筆並累加次數；沒有相同的事件時回傳 false。
func merge(es []Entry, e Entry) bool {
	for k := len(es) - 1; k >= 0; k-- {
		if x := &es[k]; x.Kind == e.Kind && x.Rule == e.Rule && x.Target == e.Target && x.Host == e.Host && x.Source == e.Source {
			x.Count += e.Count
			x.Last, x.Text, x.Blocked = e.Last, e.Text, e.Blocked
			if e.Severity > 0 && (x.Severity == 0 || e.Severity < x.Severity) { // 保留最嚴重的一次，否則案件不會升級
				x.Severity = e.Severity
			}
			return true
		}
	}
	return false
}

// newID 產生案件編號：日期加亂數，方便口頭溝通。
func (m *Manager) newID(now time.Time) string {
	for {
		id := "C" + now.Local().Format("060102") + "-" + rand.Text()[:4]
		if m.cases[id] == nil {
			return id
		}
	}
}

// createLocked 建立案件；未結案件過多時不再新增，並記入捨棄數。
func (m *Manager) createLocked(i core.Incident, now time.Time) *Case {
	if len(m.active) >= maxOpen {
		m.dropped.Add(1)
		return nil
	}
	c := &Case{ID: m.newID(now), Status: StatusNew, Created: now, Updated: now, Severity: 4, Hosts: []string{}, Sources: []netip.Prefix{}, Layers: []string{}, Related: []string{}, Notes: []Note{}}
	if serious(i) { // 外部攻擊的嚴重度各模組標準不同，不直接採用
		c.Severity = min(i.Severity, 4)
	}
	switch {
	case i.Host != "":
		c.Title = i.Host + "：" + cmp.Or(i.RuleName, i.Kind)
	case i.Source.IsValid():
		c.Title = sourceText(i.Source) + " 對多個服務發動攻擊"
	default:
		c.Title = cmp.Or(i.RuleName, i.Kind)
	}
	m.cases[c.ID] = c
	m.active = append(m.active, c)
	m.dueLocked(c, now)
	return c
}

// sourceText 顯示來源；單一 IPv4 省略遮罩。
func sourceText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// dueLocked 依嚴重度設定接手期限；已接手的案件不再設定。
func (m *Manager) dueLocked(c *Case, now time.Time) {
	c.Due = time.Time{}
	if n := m.settings.AckMinutes[c.Severity]; n > 0 && c.Status == StatusNew {
		c.Due = now.Add(time.Duration(n) * time.Minute)
	}
}

// addLocked 把事件加入案件。
func (m *Manager) addLocked(c *Case, e Entry, layer string) {
	c.Events += e.Count
	if e.Last.After(c.Updated) || c.Updated.IsZero() {
		c.Updated = e.Last
	}
	if !merge(c.Timeline, e) {
		c.Timeline = append(c.Timeline, e)
		if len(c.Timeline) > maxTimeline {
			// 保留開頭與最近的內容，捨棄中間最不嚴重的一筆。
			at := 1
			for k := 1; k < len(c.Timeline)-1; k++ {
				if c.Timeline[k].Severity > c.Timeline[at].Severity {
					at = k
				}
			}
			c.Timeline = slices.Delete(c.Timeline, at, at+1)
		}
	}
	if e.Host != "" && !slices.Contains(c.Hosts, e.Host) && len(c.Hosts) < 50 {
		c.Hosts = append(c.Hosts, e.Host)
	}
	if e.Source.IsValid() && !slices.Contains(c.Sources, e.Source) && len(c.Sources) < 200 {
		c.Sources = append(c.Sources, e.Source)
	}
	if layer != "" && !slices.Contains(c.Layers, layer) {
		c.Layers = append(c.Layers, layer)
	}
	m.dirty[c.ID] = true
}

// gradeLocked 重新評估嚴重度，只會升高。同一個來源既攻擊網站或登入，又在主機上留下跡象，
// 代表攻擊可能已經成功，直接列為嚴重。
func (m *Manager) gradeLocked(c *Case) {
	if c.Graded { // 人員已自行判斷過，不再自動改變
		return
	}
	worst := 4
	fromSource := map[netip.Prefix][2]bool{} // 來源是否出現在外部層面、主機層面
	for _, e := range c.Timeline {
		if l := layerOf(e.Kind); l == "host" || (l == "login" && e.Host != "") {
			if e.Severity >= 1 {
				worst = min(worst, e.Severity)
			}
			if e.Source.IsValid() && l == "host" && (e.Kind != core.KindADAlert || e.Severity == 1) { // 密碼噴灑等 AD 警示只是嘗試，不代表已入侵
				x := fromSource[e.Source]
				x[1] = true
				fromSource[e.Source] = x
			}
		} else if l != "" && e.Source.IsValid() {
			x := fromSource[e.Source]
			x[0] = true
			fromSource[e.Source] = x
		}
	}
	if len(c.Layers) >= 2 {
		worst = min(worst, 3)
	}
	for _, x := range fromSource {
		if x[0] && x[1] {
			worst = 1
		}
	}
	c.Severity = min(c.Severity, worst)
}

// announceLocked 送出案件通知。內容只有摘要，不包含命令列。
// 中、低等級的案件要累積到閥值才通知；嚴重與高等級一律立即通知。
func (m *Manager) announceLocked(c *Case, what string) {
	if c.Held = c.Severity >= 3 && c.Events < m.send.MinEvents(); c.Held {
		return
	}
	m.send.Send(notify.Message{Severity: c.Severity, Case: c.ID, Title: what + "：" + c.Title, Text: summary(c)})
}

// summary 產生通知用的摘要。
func summary(c *Case) string {
	var b strings.Builder
	fmt.Fprintf(&b, "嚴重度：%s\n事件數：%d", severityName(c.Severity), c.Events)
	if len(c.Hosts) > 0 {
		b.WriteString("\n主機：" + strings.Join(c.Hosts[:min(5, len(c.Hosts))], "、"))
	}
	if n := len(c.Sources); n > 0 {
		var s []string
		for _, p := range c.Sources[:min(5, n)] {
			s = append(s, sourceText(p))
		}
		b.WriteString("\n來源：" + strings.Join(s, "、"))
		if n > 5 {
			fmt.Fprintf(&b, " 等 %d 個", n)
		}
	}
	seen := map[string]bool{}
	for _, e := range c.Timeline {
		if e.RuleName != "" && !seen[e.RuleName] && len(seen) < 5 {
			seen[e.RuleName] = true
			b.WriteString("\n・" + clip(e.RuleName, 80))
		}
	}
	return b.String()
}

// isolateLocked 在啟用自動隔離時，隔離出現嚴重入侵跡象的主機。
// 代理本身的狀態不算：離線或隔離失敗不代表入侵。
func (m *Manager) isolateLocked(c *Case, i core.Incident) {
	if !m.settings.AutoIsolate || m.hosts == nil || i.Module != "edr" || i.Severity != 1 || i.Kind == core.KindHostAgent || i.Host == "" {
		return
	}
	id, on, ok := m.hosts.Find(i.Host)
	if !ok || on {
		return
	}
	text := "系統自動隔離 " + i.Host + "：" + i.RuleName
	if err := m.hosts.SetIsolated(id, true, "案件 "+c.ID+"："+i.RuleName); err != nil {
		text = "無法自動隔離 " + i.Host + "：" + err.Error()
	} else {
		m.audit("host.isolate", i.Host, c.ID+"（自動）")
	}
	m.noteLocked(c, "系統", text, true)
	m.send.Send(notify.Message{Severity: 1, Case: c.ID, Title: text})
}

// massLocked 判斷是否為大規模攻擊。成立時只開一個案件並累加次數，不會每個來源各開一案。
func (m *Manager) massLocked(i core.Incident, now time.Time) {
	if len(m.blocks) < maxTrails {
		m.blocks[i.Source] = now
	}
	if len(m.blocks) < massSources {
		return
	}
	var c *Case
	for _, x := range m.active {
		if x.Mass && now.Sub(x.Updated) <= quietAfter {
			c = x
		}
	}
	fresh := c == nil
	if fresh {
		if c = m.createLocked(core.Incident{}, now); c == nil {
			return
		}
		c.Mass, c.Title, c.Severity = true, "大規模攻擊", 2
		m.dueLocked(c, now)
	}
	e := Entry{Time: now, Last: now, Kind: i.Kind, Module: i.Module, Rule: "mass_attack", RuleName: "短時間內封鎖大量來源", Severity: 2, Blocked: true, Count: 1,
		Text: fmt.Sprintf("最近 5 分鐘封鎖了 %d 個來源，最新的是 %s", len(m.blocks), sourceText(i.Source))}
	if fresh {
		e.Count = len(m.blocks)
	}
	m.addLocked(c, e, "network")
	if fresh {
		m.announceLocked(c, "新案件")
	}
}

// tick 處理逾時未接手的案件，並清理過期資料。
func (m *Manager) tick(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for p, t := range m.trails {
		if now.Sub(t.last) > trailWindow {
			delete(m.trails, p)
		}
	}
	for p, t := range m.blocks {
		if now.Sub(t) > massWindow {
			delete(m.blocks, p)
		}
	}
	for _, c := range m.active {
		if c.Status != StatusNew || c.Due.IsZero() || now.Before(c.Due) || c.Reminders >= maxReminders {
			continue
		}
		c.Reminders++
		m.noteLocked(c, "系統", fmt.Sprintf("逾時未接手，第 %d 次升級通知", c.Reminders), true)
		m.send.Send(notify.Message{Severity: c.Severity, Case: c.ID, Escalate: true, Title: c.Title, Text: summary(c)})
		// 每次提醒的間隔加倍。
		c.Due = now.Add(time.Duration(m.settings.AckMinutes[c.Severity]) * time.Minute << c.Reminders)
		if m.settings.AckMinutes[c.Severity] == 0 {
			c.Due = time.Time{}
		}
	}
	m.pruneLocked(now)
}

// pruneLocked 刪除過舊或過多的已結案件；未結案件永遠保留。
func (m *Manager) pruneLocked(now time.Time) {
	var closed []*Case
	for _, c := range m.cases {
		if !c.open() {
			closed = append(closed, c)
		}
	}
	slices.SortFunc(closed, func(a, b *Case) int { return a.Closed.Compare(b.Closed) })
	over := len(m.cases) - maxCases
	for k, c := range closed {
		if now.Sub(c.Closed) <= keepClosed && k >= over {
			break
		}
		if err := os.Remove(m.casePath(c.ID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Error("舊案件無法刪除", "id", c.ID, "err", err)
			continue
		}
		delete(m.cases, c.ID)
		delete(m.dirty, c.ID)
	}
}

// casePath 是案件檔的位置。編號由系統產生，不含使用者輸入。
func (m *Manager) casePath(id string) string { return filepath.Join(m.dir, id+".json") }

// flush 把變更過的案件與設定寫入磁碟。編碼在鎖內完成，寫檔在鎖外，避免拖慢事件處理。
func (m *Manager) flush() error {
	m.saving.Lock()
	defer m.saving.Unlock()
	files := map[string][]byte{}
	var errs []error
	m.mu.Lock()
	for id := range m.dirty {
		b, err := json.Marshal(m.cases[id])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		files[m.casePath(id)] = b
	}
	clear(m.dirty)
	if m.saveCfg {
		b, err := json.MarshalIndent(m.settings, "", " ")
		errs = append(errs, err)
		files[m.settingsPath()] = b
		m.saveCfg = false
	}
	m.mu.Unlock()
	for p, b := range files {
		if err := policy.WriteFileAtomic(p, b); err != nil {
			errs = append(errs, err)
			m.mu.Lock() // 下一次再試
			if id := strings.TrimSuffix(filepath.Base(p), ".json"); m.cases[id] != nil {
				m.dirty[id] = true
			} else {
				m.saveCfg = true
			}
			m.mu.Unlock()
		}
	}
	return errors.Join(errs...)
}

// noteLocked 加入處理紀錄。
func (m *Manager) noteLocked(c *Case, author, text string, auto bool) {
	c.Notes = append(c.Notes, Note{Time: time.Now(), Author: author, Text: clip(text, 4000), Auto: auto})
	c.Notes = c.Notes[max(0, len(c.Notes)-maxNotes):]
	m.dirty[c.ID] = true
}
