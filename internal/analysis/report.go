package analysis

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"scrubd/internal/policy"
)

// 報表種類。
const (
	Daily   = "daily"
	Weekly  = "weekly"
	Monthly = "monthly"
	Custom  = "custom"
	Live    = "live" // 最近 24 小時的即時分析，不存檔
)

// keepReports 是各種報表保留的份數。
var keepReports = map[string]int{Daily: 400, Weekly: 110, Monthly: 60, Custom: 50}

// kindTitle 是各種報表的名稱。
var kindTitle = map[string]string{Daily: "每日報表", Weekly: "每週報表", Monthly: "每月報表", Custom: "自訂報表", Live: "最近 24 小時"}

// reportRE 是報表編號的格式，讀取時用來擋掉路徑穿越。
var reportRE = regexp.MustCompile(`^(daily-\d{8}|weekly-\d{8}|monthly-\d{6}|custom-\d{8}-\d{6})$`)

// Count 是一個項目的次數。
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Extra int    `json:"extra"` // 意義依表格而定：來源數或警示數
}

// SourceRow 是來源排行的一列。
type SourceRow struct {
	Prefix  string         `json:"prefix"`
	Country string         `json:"country"`
	ASN     uint32         `json:"asn"`
	ASName  string         `json:"as_name"`
	Kinds   map[string]int `json:"kinds"`
	Total   int            `json:"total"`
	Blocked int            `json:"blocked"`
	Bans    int            `json:"bans"`
	First   time.Time      `json:"first"`
	Last    time.Time      `json:"last"`
}

// SenderRow 是送出日誌的設備。
type SenderRow struct {
	Name string `json:"name"`
	Sender
}

// Point 是趨勢圖上的一格；沒有資料的時段 Seconds 為 0，不可當成流量為零。
type Point struct {
	Time    time.Time `json:"time"`
	Seconds float64   `json:"seconds"`
	InBPS   float64   `json:"in_bps"`
	DropBPS float64   `json:"drop_bps"`
	Attacks int       `json:"attacks"`
}

// Totals 是一段期間的總計。
type Totals struct {
	Traffic Traffic `json:"traffic"`
	Attacks int     `json:"attacks"`
	Blocked int     `json:"blocked"`
	Sources int     `json:"sources"`
	Bans    int     `json:"bans"`
}

// Report 是一份報表；網頁、PDF、HTML、CSV 與 JSON 都由它產生。
type Report struct {
	Meta
	Node     string         `json:"node"`
	Version  string         `json:"version"`
	DryRun   bool           `json:"dry_run"`
	Coverage float64        `json:"coverage"` // 有資料的時間比例
	Step     string         `json:"step"`     // hour 或 day
	Totals   Totals         `json:"totals"`
	Previous *Totals        `json:"previous"` // 前一期沒有足夠資料時為 null
	Series   []Point        `json:"series"`
	Findings []Finding      `json:"findings"`
	Kinds    map[string]int `json:"kinds"`
	Sources  []SourceRow    `json:"sources"`
	Trimmed  bool           `json:"trimmed"`
	Country  []Count        `json:"countries"`
	ASNs     []Count        `json:"asns"`
	Rules    []Rule         `json:"rules"`
	Targets  []Target       `json:"targets"`
	Bans     []Count        `json:"bans"`
	Modules  []Count        `json:"modules"`
	Actions  []Count        `json:"actions"`
	Logins   []Login        `json:"logins"`
	Senders  []SenderRow    `json:"senders"`
	Notes    []Note         `json:"notes"` // AD 重要事件，嚴重的在前
}

// Meta 是報表清單需要的欄位。
type Meta struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Title   string    `json:"title"`
	Level   string    `json:"level"`
	Count   int       `json:"count"` // 需要處理的發現數
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Created time.Time `json:"created"`
}

// totals 計算總計。
func totals(h *Hour) Totals {
	t := Totals{Traffic: h.Traffic, Attacks: h.attacks(), Blocked: h.Blocked}
	for _, s := range h.Sources {
		if s.total() > 0 || s.Bans > 0 {
			t.Sources++
		}
	}
	for _, n := range h.Bans {
		t.Bans += n
	}
	return t
}

// build 彙整 [from, to) 並產生報表。
func (a *Analyzer) build(kind string, from, to time.Time) (*Report, error) {
	r := &Report{Meta: Meta{Kind: kind, Title: kindTitle[kind], Level: OK, From: from, To: to, Created: a.col.now()},
		Node: a.opt.Node, Version: a.opt.Version, DryRun: a.opt.DryRun, Step: "hour"}
	if to.Sub(from) > 72*time.Hour {
		r.Step = "day"
	}
	sum := newHour(from)
	slots := r.slots()
	err := a.col.load(from, to, func(h *Hour) {
		i, _ := slices.BinarySearchFunc(slots, h.Start, func(p Point, t time.Time) int {
			if p.Time.After(t) {
				return 1
			}
			return -1
		})
		p := &slots[max(0, i-1)]
		p.Seconds += h.Traffic.Seconds
		p.InBPS += h.Traffic.InBytes * 8 // 先累計位元數，最後再除以時間
		p.DropBPS += h.Traffic.DropBytes * 8
		p.Attacks += h.attacks()
		sum.merge(h)
	})
	if err != nil {
		return nil, err
	}
	for i := range slots {
		if s := slots[i].Seconds; s > 0 {
			slots[i].InBPS /= s
			slots[i].DropBPS /= s
		}
	}
	r.Series = slots
	length := min(to.Sub(from), a.col.now().Sub(from))
	r.Coverage = coverage(sum, length)
	r.Totals, r.Kinds, r.Trimmed = totals(sum), sum.Kinds, sum.Trimmed

	before := newHour(from)
	if err := a.col.load(from.Add(-to.Sub(from)), from, before.merge); err != nil {
		return nil, err
	}
	until := to
	if now := a.col.now(); now.Before(to) { // 即時分析的期間對齊整點，結尾可能還沒到
		until = now
	}
	in := input{h: sum, to: until, coverage: r.Coverage, dryRun: a.opt.DryRun, geo: a.opt.Geo}
	// 前一期資料不足一半時不比較，否則剛安裝後的每一期都會像是暴增。
	if coverage(before, to.Sub(from)) >= 0.5 {
		t := totals(before)
		r.Previous, in.prev = &t, before
	}
	r.Findings = analyze(in)
	if a.opt.Extra != nil && a.col.now().Sub(to) < 24*time.Hour { // 狀況只有目前的，不可寫進過去期間的報表
		r.Findings = append(r.Findings, a.opt.Extra()...)
		slices.SortStableFunc(r.Findings, func(a, b Finding) int { return rank[a.Level] - rank[b.Level] })
	}
	for _, f := range r.Findings {
		if rank[f.Level] < rank[r.Level] {
			r.Level = f.Level
		}
		if rank[f.Level] <= rank[Medium] {
			r.Count++
		}
	}
	a.tables(r, sum)
	return r, nil
}

// coverage 是有資料的時間比例。
func coverage(h *Hour, length time.Duration) float64 {
	return min(1, h.Traffic.Seconds/max(1, length.Seconds()))
}

// slots 建立趨勢圖的所有時段；依當地時間切分日期，沒有資料的時段也會保留。
func (r *Report) slots() []Point {
	var out []Point
	for t := r.From; t.Before(r.To); {
		out = append(out, Point{Time: t})
		if r.Step == "day" {
			t = t.AddDate(0, 0, 1)
		} else {
			t = t.Truncate(time.Hour).Add(time.Hour)
		}
	}
	return out
}

// counts 把對照表轉成排行。
func counts(m map[string]int, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{Name: k, Count: v})
	}
	return best(out, n)
}

// best 依次數排序並只留前 n 名。
func best(cs []Count, n int) []Count {
	slices.SortFunc(cs, func(a, b Count) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Name, b.Name)) })
	return cs[:min(n, len(cs))]
}

// values 把對照表轉成排行，依 weight 由多到少。
func values[T any](m map[string]*T, n int, weight func(*T) int) []T {
	keys := slices.SortedFunc(maps.Keys(m), func(a, b string) int { return cmp.Or(weight(m[b])-weight(m[a]), cmp.Compare(a, b)) })
	out := make([]T, 0, min(n, len(keys)))
	for _, k := range keys[:min(n, len(keys))] {
		out = append(out, *m[k])
	}
	return out
}

// tables 填入各項排行。
func (a *Analyzer) tables(r *Report, h *Hour) {
	country, asn, from := map[string]*Count{}, map[string]*Count{}, map[string]*Count{}
	r.Sources = []SourceRow{}
	for p, s := range h.Sources {
		row := SourceRow{Prefix: show(p), Kinds: s.Kinds, Total: s.total(), Blocked: s.Blocked, Bans: s.Bans, First: s.First, Last: s.Last}
		if row.Total == 0 && s.Bans == 0 {
			continue
		}
		if a.opt.Geo != nil {
			i := a.opt.Geo.Lookup(p.Addr())
			row.Country, row.ASN, row.ASName = i.Country, i.ASN, i.Name
		}
		add := func(m map[string]*Count, name string) {
			c := slot(m, name)
			c.Name = name
			c.Count += row.Total
			c.Extra++
		}
		if row.Country != "" {
			add(country, row.Country)
		}
		if row.ASN != 0 {
			add(asn, strings.TrimSpace(fmt.Sprintf("AS%d %s", row.ASN, row.ASName)))
		}
		r.Sources = append(r.Sources, row)
	}
	slices.SortFunc(r.Sources, func(a, b SourceRow) int {
		return cmp.Or(b.Total-a.Total, b.Bans-a.Bans, cmp.Compare(a.Prefix, b.Prefix))
	})
	r.Sources = r.Sources[:min(100, len(r.Sources))]
	byCount := func(c *Count) int { return c.Count }
	r.Country, r.ASNs = values(country, 20, byCount), values(asn, 20, byCount)
	r.Rules = values(h.Rules, 30, func(x *Rule) int { return x.Count })
	r.Targets = values(h.Targets, 30, func(x *Target) int { return x.Count })
	r.Logins = values(h.Logins, 50, func(x *Login) int { return x.Count })
	r.Notes = values(h.Notes, 50, (*Note).weight)
	r.Bans, r.Actions = counts(h.Bans, 20), counts(h.Actions, 30)
	for k, m := range h.Modules {
		c := slot(from, k)
		c.Name, c.Count, c.Extra = k, m.Warn+m.Alert, m.Alert
	}
	r.Modules = values(from, 30, byCount)
	r.Senders = []SenderRow{}
	for k, s := range h.Senders {
		r.Senders = append(r.Senders, SenderRow{k, *s})
	}
	slices.SortFunc(r.Senders, func(a, b SenderRow) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Name, b.Name)) })
	r.Senders = r.Senders[:min(50, len(r.Senders))]
}

// day 回傳 t 當地日期的零時。
func day(t time.Time) time.Time {
	y, m, d := t.Local().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.Local)
}

// lastPeriod 回傳 now 之前最近一個完整的日、週（週一起算）或月，以及報表編號。
func lastPeriod(kind string, now time.Time) (id string, from, to time.Time) {
	to = day(now)
	switch kind {
	case Weekly:
		to = to.AddDate(0, 0, -(int(to.Weekday())+6)%7)
		from = to.AddDate(0, 0, -7)
	case Monthly:
		to = to.AddDate(0, 0, 1-to.Day())
		from = to.AddDate(0, -1, 0)
		return kind + "-" + from.Format("200601"), from, to
	default:
		from = to.AddDate(0, 0, -1)
	}
	return kind + "-" + from.Format("20060102"), from, to
}

// path 回傳報表檔案位置；編號不合法時回傳不存在。
func (a *Analyzer) path(id string) (string, error) {
	if !reportRE.MatchString(id) {
		return "", fs.ErrNotExist
	}
	return filepath.Join(a.reports, id+hourSuffix), nil
}

// Get 讀取一份報表。
func (a *Analyzer) Get(id string) (*Report, error) {
	p, err := a.path(id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	r := &Report{}
	return r, unpack(b, r)
}

// List 由新到舊列出報表。
func (a *Analyzer) List() []Meta {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := slices.Collect(maps.Values(a.index))
	slices.SortFunc(out, func(x, y Meta) int { return cmp.Or(y.To.Compare(x.To), cmp.Compare(y.ID, x.ID)) })
	return out
}

// loadIndex 讀取所有報表的摘要；損壞的檔案略過。
func (a *Analyzer) loadIndex() error {
	es, err := os.ReadDir(a.reports)
	if err != nil {
		return err
	}
	for _, e := range es {
		id, ok := strings.CutSuffix(e.Name(), hourSuffix)
		if !ok || !reportRE.MatchString(id) {
			continue
		}
		if r, err := a.Get(id); err == nil {
			r.ID = id
			a.index[id] = r.Meta
		}
	}
	return nil
}

// store 儲存報表，並刪除同種類中過舊的。
func (a *Analyzer) store(r *Report) error {
	p, err := a.path(r.ID)
	if err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err == nil {
		b, err = pack(b)
	}
	if err == nil {
		err = policy.WriteFileAtomic(p, b)
	}
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.index[r.ID] = r.Meta
	var ids []string
	for id, m := range a.index {
		if m.Kind == r.Kind {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids) // 編號依時間排序
	var errs []error
	for _, id := range ids[:max(0, len(ids)-keepReports[r.Kind])] {
		p, _ := a.path(id)
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		delete(a.index, id)
	}
	return errors.Join(errs...)
}
