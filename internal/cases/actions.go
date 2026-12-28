package cases

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
)

// 本檔是值班人員在介面上的操作。每次操作都會寫進案件的處理紀錄，稽核由管理介面負責。

var errNoCase = errors.New("找不到這個案件")

// Update 是一次案件更新；空白欄位代表不變更。
type Update struct {
	Status     string `json:"status"`
	Resolution string `json:"resolution"` // 結案時必填
	Assignee   string `json:"assignee"`
	Severity   int    `json:"severity"`
	Note       string `json:"note"`
}

// statusNames 是狀態與結案原因的中文名稱。
var statusNames = map[string]string{StatusNew: "待接手", StatusWorking: "處理中", StatusContained: "已控制", StatusClosed: "已結案",
	ResolvedFixed: "已處理", ResolvedFalse: "誤判", ResolvedBenign: "正常作業"}

// Change 更新案件並留下紀錄。
func (m *Manager) Change(id, actor string, u Update) error {
	u.Note = strings.TrimSpace(u.Note)
	if len([]rune(u.Note)) > 4000 || len([]rune(u.Assignee)) > 60 || strings.ContainsFunc(u.Assignee, unicode.IsControl) {
		return errors.New("內容過長或含有不允許的字元")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cases[id]
	if c == nil {
		return errNoCase
	}
	now := time.Now()
	var log []string
	switch u.Status {
	case "", c.Status:
	case StatusWorking, StatusContained:
		if !c.open() {
			log = append(log, "重新開啟案件")
			c.Closed, c.Resolution = time.Time{}, ""
			c.Updated = now // 讓後續事件能繼續併入
		}
	case StatusClosed:
		if u.Resolution != ResolvedFixed && u.Resolution != ResolvedFalse && u.Resolution != ResolvedBenign {
			return errors.New("結案時必須選擇結案原因")
		}
		c.Closed, c.Resolution = now, u.Resolution
	default:
		return errors.New("狀態不正確")
	}
	if u.Severity != 0 && u.Severity != c.Severity {
		if u.Severity < 1 || u.Severity > 4 {
			return errors.New("嚴重度不正確")
		}
		log = append(log, "嚴重度改為"+severityName(u.Severity))
		c.Severity, c.Graded = u.Severity, true
	}
	if u.Status != "" && u.Status != c.Status {
		s := "狀態改為" + statusNames[u.Status]
		if u.Status == StatusClosed {
			s += "（" + statusNames[u.Resolution] + "）"
		}
		log = append(log, s)
		c.Status = u.Status
		if c.Acked.IsZero() {
			c.Acked = now
		}
		c.Due = time.Time{}
		m.refreshLocked()
		if c.Assignee == "" && u.Assignee == "" {
			u.Assignee = actor
		}
	}
	if u.Assignee != "" && u.Assignee != c.Assignee {
		log = append(log, "指派給 "+u.Assignee)
		c.Assignee = u.Assignee
	}
	if len(log) > 0 {
		m.noteLocked(c, actor, strings.Join(log, "；"), true)
	}
	if u.Note != "" {
		m.noteLocked(c, actor, u.Note, false)
	}
	return nil
}

// Record 把已執行的處置寫入案件，例如封鎖來源或隔離主機；案件不存在時略過。
func (m *Manager) Record(id, actor, text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.cases[id]; c != nil {
		m.noteLocked(c, actor, text, true)
	}
}

// Get 回傳案件的完整內容。
func (m *Manager) Get(id string) (Case, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cases[id]
	if c == nil {
		return Case{}, errNoCase
	}
	out := *c
	out.Timeline, out.Notes = slices.Clone(c.Timeline), slices.Clone(c.Notes)
	out.Hosts, out.Sources, out.Layers, out.Related = slices.Clone(c.Hosts), slices.Clone(c.Sources), slices.Clone(c.Layers), slices.Clone(c.Related)
	slices.SortStableFunc(out.Timeline, func(a, b Entry) int { return a.Time.Compare(b.Time) })
	return out, nil
}

// Stats 是處理成效的統計。
type Stats struct {
	Open       [5]int  `json:"open"` // 各嚴重度的未結案件，索引即嚴重度
	Waiting    int     `json:"waiting"`
	Overdue    int     `json:"overdue"`
	Closed30   int     `json:"closed_30d"`
	False30    int     `json:"false_30d"`
	AckMinutes float64 `json:"ack_minutes"`   // 近 30 天平均接手時間（MTTA）
	FixMinutes float64 `json:"close_minutes"` // 近 30 天平均結案時間（MTTR）
	Dropped    int64   `json:"dropped"`
}

// List 列出案件摘要，未結案件在前，再依嚴重度與時間排序。
func (m *Manager) List(closed bool, limit int) ([]Case, Stats) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := []Case{}
	st := Stats{Dropped: m.dropped.Load()}
	acks, fixes := 0, 0
	for _, c := range m.cases {
		if c.open() {
			st.Open[c.Severity]++
			if c.Status == StatusNew {
				st.Waiting++
			}
			if c.Status == StatusNew && c.Reminders > 0 {
				st.Overdue++
			}
		}
		if !c.Acked.IsZero() && now.Sub(c.Created) < 30*24*time.Hour {
			st.AckMinutes += c.Acked.Sub(c.Created).Minutes()
			acks++
		}
		if !c.open() && now.Sub(c.Closed) < 30*24*time.Hour {
			st.Closed30++
			st.FixMinutes += c.Closed.Sub(c.Created).Minutes()
			fixes++
			if c.Resolution == ResolvedFalse {
				st.False30++
			}
		}
		if c.open() == closed {
			continue
		}
		x := *c
		x.Timeline, x.Notes = nil, nil
		x.Hosts, x.Sources, x.Layers, x.Related = slices.Clone(c.Hosts), slices.Clone(c.Sources), slices.Clone(c.Layers), slices.Clone(c.Related)
		out = append(out, x)
	}
	if acks > 0 {
		st.AckMinutes /= float64(acks)
	}
	if fixes > 0 {
		st.FixMinutes /= float64(fixes)
	}
	slices.SortFunc(out, func(a, b Case) int {
		if closed {
			return b.Closed.Compare(a.Closed)
		}
		return cmp.Or(cmp.Compare(a.Severity, b.Severity), b.Updated.Compare(a.Updated))
	})
	return out[:min(limit, len(out))], st
}

// Settings 回傳流程設定。
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.settings
	s.Mutes = slices.Clone(s.Mutes)
	return s
}

// SetFlow 修改處理期限與自動隔離。
func (m *Manager) SetFlow(ack [5]int, autoIsolate bool) error {
	for _, n := range ack {
		if n < 0 || n > 7*24*60 {
			return errors.New("期限必須介於 0 與 10080 分鐘")
		}
	}
	m.mu.Lock()
	ack[0] = 0
	m.settings.AckMinutes, m.settings.AutoIsolate, m.saveCfg = ack, autoIsolate, true
	m.mu.Unlock()
	return m.flush()
}

// AddMute 新增忽略規則。必須指定規則編號；同時不限主機又不限對象的規則影響過大，不允許。
func (m *Manager) AddMute(x Mute, actor string) error {
	x.Host, x.Rule, x.Target, x.Reason = strings.TrimSpace(x.Host), strings.TrimSpace(x.Rule), strings.TrimSpace(x.Target), strings.TrimSpace(x.Reason)
	if x.Rule == "" || (x.Host == "" && x.Target == "") {
		return errors.New("必須指定規則，以及主機或對象其中一項")
	}
	if len(x.Host) > 200 || len(x.Rule) > 200 || len(x.Target) > 2000 || len(x.Reason) > 1000 {
		return errors.New("內容過長")
	}
	m.mu.Lock()
	if len(m.settings.Mutes) >= 500 {
		m.mu.Unlock()
		return errors.New("忽略規則最多 500 條")
	}
	x.ID, x.Author, x.Created, x.Hits = strings.ToLower(rand.Text()[:12]), actor, time.Now(), 0
	m.settings.Mutes, m.saveCfg = append(m.settings.Mutes, x), true
	m.mu.Unlock()
	return m.flush()
}

// DeleteMute 刪除忽略規則。
func (m *Manager) DeleteMute(id string) error {
	m.mu.Lock()
	n := len(m.settings.Mutes)
	m.settings.Mutes = slices.DeleteFunc(slices.Clone(m.settings.Mutes), func(x Mute) bool { return x.ID == id })
	gone := len(m.settings.Mutes) < n
	m.saveCfg = m.saveCfg || gone
	m.mu.Unlock()
	if !gone {
		return errors.New("找不到這條忽略規則")
	}
	return m.flush()
}

// HasSource 確認來源屬於這個案件，避免從案件頁封鎖到無關的位址。
func (m *Manager) HasSource(id string, p netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cases[id]
	if c == nil {
		return errNoCase
	}
	if !slices.Contains(c.Sources, p) {
		return fmt.Errorf("%s 不屬於這個案件", p)
	}
	return nil
}
