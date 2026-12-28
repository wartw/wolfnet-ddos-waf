package vulnscan

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/policy"
)

const (
	maxHistory = 200
	maxAlerts  = 20 // 一次掃描最多送出的個別事件數，其餘併入總結
	dbEvery    = 24 * time.Hour
	dbRetry    = time.Hour
)

// 使用者操作的錯誤。
var (
	ErrRunning = errors.New("已經有掃描在進行")
	ErrTarget  = errors.New("只能掃描設定檔 vuln_scan.targets 登記的網段")
)

// Schedule 是定期掃描的設定。
type Schedule struct {
	Every   string `json:"every"`   // off、daily、weekly、monthly
	Weekday int    `json:"weekday"` // 每週幾，0 為星期日
	Day     int    `json:"day"`     // 每月幾日，1 到 28
	Hour    int    `json:"hour"`
	Full    bool   `json:"full"` // 掃描所有連接埠
}

// Accept 是管理員標記為接受的弱點，不再提醒。
type Accept struct {
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	Time   time.Time `json:"time"`
	Until  time.Time `json:"until"` // 到期後重新提醒，避免永遠被遺忘
}

// Record 是一次掃描的紀錄。
type Record struct {
	ID      string         `json:"id"`
	Started time.Time      `json:"started"`
	Ended   time.Time      `json:"ended,omitzero"`
	By      string         `json:"by"`
	Targets []netip.Prefix `json:"targets"`
	Full    bool           `json:"full"`
	Total   int            `json:"total"`  // 掃描的位址數
	Hosts   int            `json:"hosts"`  // 有回應的設備數
	New     int            `json:"new"`    // 新出現的弱點
	Fixed   int            `json:"fixed"`  // 已經消失的弱點
	Status  string         `json:"status"` // running、done、cancelled、interrupted
}

// state 是保存在磁碟的狀態。設備清單只保留每台最近一次的結果。
type state struct {
	Schedule Schedule          `json:"schedule"`
	Hosts    map[string]*Host  `json:"hosts"`
	Accepted map[string]Accept `json:"accepted"`
	History  []Record          `json:"history"` // 由新到舊
}

// job 是進行中的掃描。
type job struct {
	rec    Record
	eng    *engine
	addrs  []netip.Addr
	cancel context.CancelFunc
}

// Scanner 是弱點掃描模組。
type Scanner struct {
	cfg       config.VulnScan
	dir       string
	db        *DB
	events    *core.Events
	kev       func(string) bool // 查詢動態名單中的已遭利用漏洞
	community []string
	defaults  int
	start     chan *job
	refresh   chan struct{}

	mu  sync.Mutex
	st  state
	cur *job
}

// New 建立弱點掃描模組。client 用於下載漏洞資料；kev 回報漏洞是否已知遭到利用。
func New(cfg config.VulnScan, dir string, ev *core.Events, client *http.Client, kev func(string) bool) (*Scanner, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Scanner{cfg: cfg, dir: dir, events: ev, kev: kev, start: make(chan *job, 1), refresh: make(chan struct{}, 1),
		community: []string{"public", "private"}, defaults: 2}
	if cfg.SNMPFile != "" {
		if err := config.CheckSecretFile(cfg.SNMPFile); err != nil {
			return nil, err
		}
		b, err := os.ReadFile(cfg.SNMPFile)
		if err != nil {
			return nil, err
		}
		for l := range strings.Lines(string(b)) {
			if l = strings.TrimSpace(l); l != "" && !slices.Contains(s.community, l) {
				s.community = append(s.community, l)
			}
		}
		if len(s.community) > 12 {
			return nil, errors.New("snmp_community_file 最多 10 個社群名稱")
		}
	}
	s.db = openDB(filepath.Join(dir, "vulndb.json.gz"), append([]string{cfg.DB.URL}, cfg.DB.Backups...), client)
	return s, s.load()
}

// Name 回傳模組名稱。
func (s *Scanner) Name() string { return "弱點掃描" }

// load 讀取上次的狀態。
func (s *Scanner) load() error {
	s.st = state{Schedule: Schedule{Every: "off", Weekday: 0, Day: 1, Hour: 2}, Hosts: map[string]*Host{}, Accepted: map[string]Accept{}, History: []Record{}}
	b, err := os.ReadFile(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err == nil {
		err = json.NewDecoder(io.LimitReader(z, 1<<30)).Decode(&s.st)
	}
	if err != nil {
		return fmt.Errorf("弱點掃描的紀錄 %s 損壞，請移走後重新啟動：%w", s.path(), err)
	}
	for i := range s.st.History {
		if s.st.History[i].Status == "running" { // 上次執行到一半時服務停止
			s.st.History[i].Status = "interrupted"
		}
	}
	// 從設定檔移除的網段不再顯示，也不再列入弱點統計。
	maps.DeleteFunc(s.st.Hosts, func(_ string, h *Host) bool { return !s.allowed(netip.PrefixFrom(h.Addr, h.Addr.BitLen())) })
	return nil
}

// path 是狀態檔的位置。
func (s *Scanner) path() string { return filepath.Join(s.dir, "state.json.gz") }

// save 保存狀態。呼叫者必須持有鎖。
func (s *Scanner) save() error {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := errors.Join(json.NewEncoder(z).Encode(s.st), z.Close()); err != nil {
		return err
	}
	return policy.WriteFileAtomic(s.path(), b.Bytes())
}

// allowed 判斷網段是否完全落在設定檔登記的範圍內。
func (s *Scanner) allowed(p netip.Prefix) bool {
	return slices.ContainsFunc(s.cfg.Targets, func(t netip.Prefix) bool { return t.Bits() <= p.Bits() && t.Contains(p.Addr()) })
}

// Run 處理掃描、定期排程與漏洞資料更新，直到 ctx 結束。
func (s *Scanner) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.updates(ctx) })
	next := s.next(time.Now())
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case j := <-s.start:
			s.scan(ctx, j)
		case <-tick.C:
			now := time.Now()
			if want := s.next(now); next.IsZero() || want.Before(next) || now.Before(next) {
				next = want // 排程剛被修改，或時間還沒到
				continue
			}
			next = s.next(now)
			s.mu.Lock()
			full := s.st.Schedule.Full
			s.mu.Unlock()
			if err := s.Start(s.cfg.Targets, full, "排程"); err != nil {
				s.events.Add("warn", "vuln", "定期弱點掃描沒有執行：%v", err)
			}
		}
	}
}

// next 計算 now 之後最近一次排程的時間；沒有排程時為零值。
func (s *Scanner) next(now time.Time) time.Time {
	s.mu.Lock()
	c := s.st.Schedule
	s.mu.Unlock()
	now = now.Local()
	y, m, d := now.Date()
	at := func(day int) time.Time { return time.Date(y, m, day, c.Hour, 0, 0, 0, time.Local) }
	switch c.Every {
	case "daily":
		if t := at(d); t.After(now) {
			return t
		}
		return at(d + 1)
	case "weekly":
		t := at(d + (c.Weekday-int(now.Weekday())+7)%7)
		if !t.After(now) {
			t = t.AddDate(0, 0, 7)
		}
		return t
	case "monthly":
		t := at(c.Day)
		if !t.After(now) {
			t = t.AddDate(0, 1, 0)
		}
		return t
	}
	return time.Time{}
}

// updates 定期更新漏洞資料庫，更新後用新的資料重新比對既有設備，不必重新掃描。
func (s *Scanner) updates(ctx context.Context) {
	wait := max(0, dbEvery-time.Since(s.db.Status().Updated))
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-s.refresh:
		}
		wait = dbEvery
		if err := s.db.Update(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			wait = dbRetry
			s.events.Add("warn", "vuln", "漏洞資料更新失敗，沿用現有內容：%v", err)
			continue
		}
		st := s.db.Status()
		s.events.Add("info", "vuln", "漏洞資料已更新，共 %d 筆與可辨識的產品有關", st.Entries)
		s.rematch()
	}
}

// Refresh 要求立即更新漏洞資料庫；一小時內更新過時略過，尊重來源的頻率限制。
func (s *Scanner) Refresh() error {
	st := s.db.Status()
	if st.Busy != "" {
		return errors.New("漏洞資料正在更新")
	}
	if time.Since(st.Updated) < time.Hour {
		return errors.New("漏洞資料在一小時內更新過")
	}
	select {
	case s.refresh <- struct{}{}:
	default:
	}
	return nil
}

// Start 開始一次掃描。
func (s *Scanner) Start(targets []netip.Prefix, full bool, by string) error {
	if len(targets) == 0 || len(targets) > 256 {
		return errors.New("請選擇要掃描的網段")
	}
	total := 0
	clean := make([]netip.Prefix, len(targets))
	for i, p := range targets {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return errors.New("網段不合法")
		}
		if clean[i] = policy.NormalizePrefix(p); !s.allowed(clean[i]) {
			return fmt.Errorf("%s：%w", p, ErrTarget)
		}
		if total += size(clean[i]); total > MaxAddresses {
			return fmt.Errorf("一次最多掃描 %d 個位址", MaxAddresses)
		}
	}
	if full && total > maxFull {
		return fmt.Errorf("掃描所有連接埠時，一次最多 %d 個位址", maxFull)
	}
	addrs := addresses(clean, s.cfg.Exclude)
	if len(addrs) == 0 {
		return errors.New("這個範圍的位址都被 vuln_scan.exclude 排除了")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		return ErrRunning
	}
	now := time.Now()
	s.cur = &job{addrs: addrs, rec: Record{ID: now.UTC().Format("20060102T150405.000"), Started: now, By: by, Targets: clean, Full: full, Total: len(addrs), Status: "running"},
		eng: &engine{rate: &limiter{step: time.Second / time.Duration(s.cfg.Rate)}, full: full, community: s.community, defaults: s.defaults, now: now}}
	s.start <- s.cur // 同時只有一個掃描，緩衝區一定有空位
	return nil
}

// Cancel 中止進行中的掃描；已完成的設備會保留結果。
func (s *Scanner) Cancel() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return errors.New("目前沒有掃描在進行")
	}
	if s.cur.cancel == nil {
		return errors.New("掃描正在準備，請稍後再試")
	}
	s.cur.cancel()
	return nil
}

// scan 執行一次掃描並保存結果。
func (s *Scanner) scan(ctx context.Context, j *job) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	j.cancel = cancel
	s.st.History = append([]Record{j.rec}, s.st.History[:min(len(s.st.History), maxHistory-1)]...)
	if err := s.save(); err != nil {
		slog.Error("弱點掃描的狀態無法寫入", "err", err)
	}
	s.mu.Unlock()
	kind := "快速"
	if j.rec.Full {
		kind = "完整"
	}
	s.events.Add("info", "vuln", "%s 開始%s弱點掃描，共 %d 個位址", j.rec.By, kind, j.rec.Total)

	var fresh []alert
	fixed := 0
	j.eng.run(ctx, j.addrs, func(a netip.Addr, h *Host) {
		s.mu.Lock()
		defer s.mu.Unlock()
		added, gone := s.apply(a, h, j.rec.Full)
		fresh = append(fresh, added...)
		fixed += gone
	})

	s.mu.Lock()
	r := &s.st.History[0]
	r.Ended, r.Hosts, r.New, r.Fixed, r.Status = time.Now(), int(j.eng.found.Load()), len(fresh), fixed, "done"
	if ctx.Err() != nil {
		r.Status = "cancelled"
	}
	rec := *r
	s.cur = nil
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		s.events.Add("alert", "vuln", "弱點掃描的結果無法寫入：%v", err)
	}
	what := "完成"
	if rec.Status == "cancelled" {
		what = "已中止"
	}
	s.events.Add("info", "vuln", "弱點掃描%s：%d 台設備有回應，新增 %d 項弱點，消失 %d 項", what, rec.Hosts, rec.New, rec.Fixed)
	s.report(fresh)
}

// alert 是新出現的弱點。
type alert struct {
	host    string
	finding Finding
}

// apply 併入一台設備的結果，回傳新出現的弱點與消失的弱點數。呼叫者必須持有鎖。
func (s *Scanner) apply(a netip.Addr, h *Host, full bool) (added []alert, gone int) {
	k := a.String()
	old := s.st.Hosts[k]
	if h == nil {
		if old != nil { // 離線不代表弱點已經修好，保留上次的結果
			old.Offline = true
		}
		return nil, 0
	}
	if old != nil {
		h.First = old.First
		if !full { // 快速掃描沒有檢查的連接埠，保留先前完整掃描的結果
			for _, x := range old.Services {
				if x.Proto == "tcp" && !slices.Contains(quickPorts, x.Port) {
					h.Services = append(h.Services, x)
				}
			}
			slices.SortFunc(h.Services, func(a, b Service) int { return cmp.Or(a.Port-b.Port, cmp.Compare(a.Proto, b.Proto)) })
		}
	}
	var before []Finding
	if old != nil {
		before = old.Findings
	}
	unsure := map[int]bool{}
	for _, x := range h.Services {
		unsure[x.Port] = unsure[x.Port] || x.Unsure
		// 連接埠仍然開放、卻忽然無法辨識時，多半是設備忙碌而不是已經修復。
		if old != nil && x.Banner == "" && len(x.Products) == 0 && len(x.Issues) == 0 {
			unsure[x.Port] = unsure[x.Port] || slices.ContainsFunc(old.Services, func(o Service) bool { return o.Port == x.Port && o.Proto == x.Proto && o.Name != x.Name })
		}
	}
	added, gone = s.judge(h, before, func(f Finding) bool {
		return unsure[f.Port] || !full && f.Proto == "tcp" && !slices.Contains(quickPorts, f.Port)
	})
	s.st.Hosts[k] = h
	return added, gone
}

// judge 重新計算設備的弱點，並與先前的結果比較。keep 決定哪些先前確認的弱點沿用。
// 呼叫者必須持有鎖。
func (s *Scanner) judge(h *Host, before []Finding, keep func(Finding) bool) (added []alert, gone int) {
	var now []Finding
	for i, x := range h.Services {
		now = append(now, x.Issues...)
		if x.Issues != nil { // 只有剛掃描完、還沒公開的設備會有；併入後清除，避免重新比對時重複
			h.Services[i].Issues = nil
		}
		now = append(now, matchCVEs(s.db, s.kev, x)...)
	}
	for _, f := range before {
		if f.Confirmed && keep(f) {
			now = append(now, f)
		}
	}
	key := func(f Finding) string { return Key(h.Addr, f) }
	was := map[string]Finding{}
	for _, f := range before {
		was[key(f)] = f
	}
	for i := range now {
		f := &now[i]
		f.First = time.Now()
		old, known := was[key(*f)]
		if known {
			f.First = old.First
			delete(was, key(*f))
		}
		// 既有的弱點變得更嚴重（例如新公布的漏洞或開始遭到利用）時，也要提醒。
		if !known || rank[f.Level] < rank[old.Level] {
			added = append(added, alert{h.Addr.String(), *f})
		}
	}
	slices.SortFunc(now, func(a, b Finding) int {
		return cmp.Or(rank[a.Level]-rank[b.Level], a.Port-b.Port, cmp.Compare(a.ID, b.ID))
	})
	h.Findings = now
	if h.Findings == nil {
		h.Findings = []Finding{}
	}
	return added, len(was)
}

// rematch 以新的漏洞資料重新比對所有設備。
func (s *Scanner) rematch() {
	s.mu.Lock()
	var fresh []alert
	for _, h := range s.st.Hosts {
		added, _ := s.judge(h, h.Findings, func(Finding) bool { return true })
		fresh = append(fresh, added...)
	}
	err := s.save()
	s.mu.Unlock()
	if err != nil {
		s.events.Add("alert", "vuln", "弱點掃描的結果無法寫入：%v", err)
	}
	s.report(fresh)
}

// Key 是一項弱點的固定識別碼。
func Key(a netip.Addr, f Finding) string { return fmt.Sprintf("%s|%s/%d|%s", a, f.Proto, f.Port, f.ID) }

// report 對新出現的高風險弱點送出警示；已接受的弱點不提醒。不可在持有鎖時呼叫。
func (s *Scanner) report(fresh []alert) {
	var list []alert
	s.mu.Lock()
	for _, a := range fresh {
		if rank[a.finding.Level] <= rank[High] && !s.accepted(a.host, a.finding) {
			list = append(list, a)
		}
	}
	s.mu.Unlock()
	if len(list) == 0 {
		return
	}
	slices.SortFunc(list, func(a, b alert) int {
		return cmp.Or(rank[a.finding.Level]-rank[b.finding.Level], cmp.Compare(a.host, b.host))
	})
	for _, a := range list[:min(len(list), maxAlerts)] {
		s.events.Incident(core.Incident{Kind: core.KindVuln, Module: "vuln", Host: a.host, Target: fmt.Sprintf("%s:%d", a.host, a.finding.Port),
			Rule: a.finding.ID, RuleName: a.finding.Title, Severity: rank[a.finding.Level] + 1, Text: a.finding.Title})
	}
	var text []string
	for _, a := range list[:min(len(list), 5)] {
		text = append(text, a.host+" "+a.finding.Title)
	}
	more := ""
	if n := len(list) - len(text); n > 0 {
		more = fmt.Sprintf("，另有 %d 項", n)
	}
	s.events.Add("alert", "vuln", "發現 %d 項新的高風險弱點：%s%s", len(list), strings.Join(text, "、"), more)
}

// accepted 判斷弱點是否已被接受且尚未到期。呼叫者必須持有鎖。
func (s *Scanner) accepted(host string, f Finding) bool {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	x, ok := s.st.Accepted[Key(a, f)]
	return ok && time.Now().Before(x.Until)
}

// SetSchedule 修改定期掃描。
func (s *Scanner) SetSchedule(c Schedule) error {
	if !slices.Contains([]string{"off", "daily", "weekly", "monthly"}, c.Every) || c.Weekday < 0 || c.Weekday > 6 || c.Day < 1 || c.Day > 28 || c.Hour < 0 || c.Hour > 23 {
		return errors.New("排程設定不合法")
	}
	total := 0
	for _, p := range s.cfg.Targets {
		total += size(p)
	}
	if c.Full && c.Every != "off" && total > maxFull {
		return fmt.Errorf("登記的網段共 %d 個位址，定期掃描所有連接埠最多 %d 個", total, maxFull)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Schedule = c
	return s.save()
}

// SetAccept 接受一項弱點，days 為 0 時取消接受。
func (s *Scanner) SetAccept(key, reason, by string, days int) error {
	reason = clean(reason, 200)
	s.mu.Lock()
	defer s.mu.Unlock()
	if days == 0 {
		delete(s.st.Accepted, key)
		return s.save()
	}
	if days < 1 || days > 365 || reason == "" {
		return errors.New("請填寫原因，期限最長 365 天")
	}
	if !slices.ContainsFunc(slices.Collect(maps.Values(s.st.Hosts)), func(h *Host) bool {
		return slices.ContainsFunc(h.Findings, func(f Finding) bool { return Key(h.Addr, f) == key })
	}) {
		return errors.New("找不到這項弱點")
	}
	now := time.Now()
	maps.DeleteFunc(s.st.Accepted, func(_ string, a Accept) bool { return now.After(a.Until) })
	s.st.Accepted[key] = Accept{Reason: reason, By: by, Time: now, Until: now.AddDate(0, 0, days)}
	return s.save()
}

// Forget 移除一台已經不存在的設備。
func (s *Scanner) Forget(a netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.Hosts[a.String()]; !ok {
		return errors.New("找不到這台設備")
	}
	delete(s.st.Hosts, a.String())
	return s.save()
}

// Row 是弱點清單的一列。
type Row struct {
	Finding
	Key      string  `json:"key"`
	Host     string  `json:"host"`
	Name     string  `json:"name"`
	Offline  bool    `json:"offline"`
	Accepted *Accept `json:"accepted"`
}

// Progress 是進行中的掃描進度。
type Progress struct {
	Record
	Done int `json:"done"`
}

// View 是管理介面需要的所有資料。
type View struct {
	Targets  []netip.Prefix `json:"targets"`
	Exclude  []netip.Prefix `json:"exclude"`
	DB       DBStatus       `json:"db"`
	Running  *Progress      `json:"running"`
	Schedule Schedule       `json:"schedule"`
	Next     time.Time      `json:"next,omitzero"`
	Counts   map[string]int `json:"counts"` // 尚未接受的弱點，依等級統計
	Findings []Row          `json:"findings"`
	Hosts    []*Host        `json:"hosts"`
	History  []Record       `json:"history"`
}

// View 回傳目前的狀態與結果。
func (s *Scanner) View() View {
	next := s.next(time.Now())
	v := View{Targets: s.cfg.Targets, Exclude: s.cfg.Exclude, DB: s.db.Status(), Next: next, Hosts: []*Host{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	v.Schedule, v.History = s.st.Schedule, slices.Clone(s.st.History)
	if j := s.cur; j != nil {
		v.Running = &Progress{Record: j.rec, Done: int(j.eng.done.Load())}
		v.Running.Hosts = int(j.eng.found.Load())
	}
	v.Findings, v.Counts = s.rows()
	for i := range v.Findings { // 畫面會定期更新，完整的漏洞清單在開啟詳細資料時才傳送
		c := v.Findings[i].CVEs
		v.Findings[i].CVEs = c[:min(len(c), 3)]
	}
	for _, h := range s.st.Hosts {
		c := *h // 複製外層即可；內部的清單只會整份替換，不會就地修改
		c.Findings = nil
		v.Hosts = append(v.Hosts, &c)
	}
	slices.SortFunc(v.Hosts, func(a, b *Host) int { return a.Addr.Compare(b.Addr) })
	return v
}

// rows 列出所有弱點，由嚴重到輕微，並統計尚未接受的數量。呼叫者必須持有鎖。
func (s *Scanner) rows() ([]Row, map[string]int) {
	out, counts, now := []Row{}, map[string]int{}, time.Now()
	for _, h := range s.st.Hosts {
		for _, f := range h.Findings {
			r := Row{Finding: f, Key: Key(h.Addr, f), Host: h.Addr.String(), Name: h.Name, Offline: h.Offline}
			if a, ok := s.st.Accepted[r.Key]; ok && now.Before(a.Until) {
				r.Accepted = &a
			} else {
				counts[f.Level]++
			}
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Row) int {
		return cmp.Or(rank[a.Level]-rank[b.Level], cmp.Compare(a.Host, b.Host), a.Port-b.Port, cmp.Compare(a.ID, b.ID))
	})
	return out, counts
}

// Detail 回傳一項弱點的完整內容。
func (s *Scanner) Detail(key string) (Row, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, _ := s.rows()
	if i := slices.IndexFunc(rs, func(r Row) bool { return r.Key == key }); i >= 0 {
		return rs[i], nil
	}
	return Row{}, errors.New("找不到這項弱點，可能已經修復")
}

// Open 回傳尚未接受的弱點，供日誌分析與報表使用。
func (s *Scanner) Open() []Row {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, _ := s.rows()
	return slices.DeleteFunc(rs, func(r Row) bool { return r.Accepted != nil })
}

// LevelName 是各等級的中文名稱。
var LevelName = map[string]string{Critical: "緊急", High: "高", Medium: "中", Low: "低"}

// CSV 匯出所有弱點，可直接用 Excel 開啟。
func (s *Scanner) CSV() ([]byte, error) {
	s.mu.Lock()
	rs, _ := s.rows()
	s.mu.Unlock()
	b := bytes.NewBufferString("\ufeff") // 讓 Excel 以 UTF-8 讀取
	w := csv.NewWriter(b)
	err := w.Write([]string{"設備", "名稱", "連接埠", "等級", "弱點", "確認方式", "CVE", "說明", "建議", "第一次發現", "狀態"})
	for _, r := range rs {
		how, status := "依版本推定", "待處理"
		if r.Confirmed {
			how = "連線確認"
		}
		if r.Accepted != nil {
			status = "已接受：" + r.Accepted.Reason
		}
		ids := make([]string, len(r.CVEs))
		for i, c := range r.CVEs {
			ids[i] = c.CVE
		}
		err = errors.Join(err, w.Write([]string{r.Host, cell(r.Name), fmt.Sprintf("%d/%s", r.Port, r.Proto), LevelName[r.Level], cell(r.Title), how,
			strings.Join(ids, " "), cell(r.Detail), cell(r.Advice), r.First.Local().Format("2006-01-02 15:04:05"), cell(status)}))
	}
	w.Flush()
	return b.Bytes(), errors.Join(err, w.Error())
}

// cell 避免試算表把設備回傳的內容當成公式執行。
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n|", rune(s[0])) {
		return "'" + s
	}
	return s
}
