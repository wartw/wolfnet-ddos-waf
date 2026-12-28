// Package analysis 自動分析各模組的日誌，找出需要處理的狀況，並產生每日、每週與每月報表。
//
// 做法是把事件即時彙整成每小時一份的統計，而不是事後重讀原始日誌，
// 因此攻擊再大，記憶體、磁碟與分析時間都有上限。原始日誌仍由各模組自行保存。
package analysis

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"scrubd/internal/core"
)

// 各項統計保留的筆數。超過兩倍時，只留下次數最多的這些。
const (
	keepSources = 500
	keepNames   = 300
	keepAlerts  = 50
	keepLogins  = 300
	// periodFactor 是合併多個小時時放大的倍數，讓長期報表仍找得到每小時次數不多、但持續出現的來源。
	periodFactor = 40
)

// Source 是一個來源的統計。
type Source struct {
	Kinds   map[string]int `json:"kinds"`             // 各種類的次數
	Blocked int            `json:"blocked,omitempty"` // 當下就擋下的次數
	Bans    int            `json:"bans,omitempty"`    // 被本系統封鎖的次數
	First   time.Time      `json:"first"`
	Last    time.Time      `json:"last"`
}

// total 是攻擊事件的總數。
func (s *Source) total() int {
	n := 0
	for k, v := range s.Kinds {
		if isAttack(k) {
			n += v
		}
	}
	return n
}

// weight 決定名額不足時保留誰；被封鎖過的來源優先。
func (s *Source) weight() int {
	n := s.Bans * 100
	for _, v := range s.Kinds {
		n += v
	}
	return n
}

// Rule 是一條規則的命中統計。
type Rule struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity int    `json:"severity,omitempty"`
	Count    int    `json:"count"`
	Blocked  int    `json:"blocked"`
}

// Target 是一個受攻擊的對象，例如網站或主機。
type Target struct {
	Kind    string `json:"kind"` // web、login、host
	Name    string `json:"name"`
	Count   int    `json:"count"`
	Blocked int    `json:"blocked"`
}

// Module 是一個模組的事件數。
type Module struct {
	Warn  int `json:"warn"`
	Alert int `json:"alert"`
}

// Alert 是一則警示；內容相同的合併計數。
type Alert struct {
	Module string    `json:"module"`
	Text   string    `json:"text"`
	Count  int       `json:"count"`
	Last   time.Time `json:"last"`
}

// Login 是一組成功登入的人員與來源。
type Login struct {
	Module string       `json:"module"`
	Host   string       `json:"host,omitempty"`
	User   string       `json:"user"`
	Source netip.Prefix `json:"source"`
	Count  int          `json:"count"`
	Last   time.Time    `json:"last"`
}

// Suspicious 是一次值得確認的成功登入。
type Suspicious struct {
	Login
	Reason string `json:"reason"` // failures：先前多次失敗；new：第一次從這個來源登入
	Fails  int    `json:"fails,omitempty"`
}

// Sender 是一台送出 Syslog 的設備。
type Sender struct {
	Count  int       `json:"count"`
	Errors int       `json:"errors"` // 嚴重程度為 error 以上的筆數
	Hours  int       `json:"hours"`  // 有送出日誌的小時數
	Last   time.Time `json:"last"`
}

// Note 是一項 AD 重要事件；內容相同的合併計數。
type Note struct {
	Kind     string    `json:"kind"`
	Rule     string    `json:"rule"`
	Name     string    `json:"name"`
	Host     string    `json:"host"`
	Text     string    `json:"text"`
	Severity int       `json:"severity"` // 1 入侵跡象、2 高風險、3 一般
	Count    int       `json:"count"`
	Last     time.Time `json:"last"`
}

// weight 決定名額不足時保留誰；嚴重的優先。
func (n *Note) weight() int { return (4-n.Severity)*1_000_000 + min(n.Count, 999_999) }

// Traffic 是流量統計。
type Traffic struct {
	Seconds     float64   `json:"seconds"` // 有觀測到的時間，用來判斷資料是否完整
	InBytes     float64   `json:"in_bytes"`
	InPackets   float64   `json:"in_packets"`
	DropBytes   float64   `json:"drop_bytes"`
	DropPackets float64   `json:"drop_packets"`
	PeakInBPS   float64   `json:"peak_in_bps"`
	PeakInPPS   float64   `json:"peak_in_pps"`
	PeakDropPPS float64   `json:"peak_drop_pps"`
	PeakDropBPS float64   `json:"peak_drop_bps"`
	PeakAt      time.Time `json:"peak_at"` // 丟棄封包率最高的時間；沒有丟棄時為流量最高的時間
}

// Hour 是一段時間的統計；磁碟上每小時一份，產生報表時再合併。
type Hour struct {
	Start      time.Time                `json:"start"`
	Traffic    Traffic                  `json:"traffic"`
	Kinds      map[string]int           `json:"kinds"`
	Blocked    int                      `json:"blocked"` // 當下就擋下的攻擊事件數
	Sources    map[netip.Prefix]*Source `json:"sources"`
	Trimmed    bool                     `json:"trimmed,omitempty"` // 名額不足，較少出現的來源沒有列入
	Rules      map[string]*Rule         `json:"rules"`
	Targets    map[string]*Target       `json:"targets"`
	Bans       map[string]int           `json:"bans"` // 各模組下達的封鎖數
	Modules    map[string]*Module       `json:"modules"`
	Alerts     map[string]*Alert        `json:"alerts"`
	Actions    map[string]int           `json:"actions"` // 稽核動作
	Logins     map[string]*Login        `json:"logins"`
	Suspicious []Suspicious             `json:"suspicious"`
	Senders    map[string]*Sender       `json:"senders"`
	Notes      map[string]*Note         `json:"notes"`
}

// newHour 建立空的統計。
func newHour(start time.Time) *Hour {
	h := &Hour{Start: start}
	h.fill()
	return h
}

// fill 補上讀檔後可能為空的對照表。
func (h *Hour) fill() {
	init := func(m *map[string]int) {
		if *m == nil {
			*m = map[string]int{}
		}
	}
	init(&h.Kinds)
	init(&h.Bans)
	init(&h.Actions)
	fillMap(&h.Sources)
	fillMap(&h.Rules)
	fillMap(&h.Targets)
	fillMap(&h.Modules)
	fillMap(&h.Alerts)
	fillMap(&h.Logins)
	fillMap(&h.Senders)
	fillMap(&h.Notes)
	for _, s := range h.Sources {
		if s.Kinds == nil {
			s.Kinds = map[string]int{}
		}
	}
}

// fillMap 補上空的對照表，並移除內容為空的項目，避免損壞的檔案造成錯誤。
func fillMap[K comparable, V any](m *map[K]*V) {
	if *m == nil {
		*m = map[K]*V{}
	}
	maps.DeleteFunc(*m, func(_ K, v *V) bool { return v == nil })
}

// slot 取得對照表中的項目，沒有時建立。
func slot[K comparable, V any](m map[K]*V, k K) *V {
	v := m[k]
	if v == nil {
		v = new(V)
		m[k] = v
	}
	return v
}

// prune 在項目超過兩倍名額時只留下最重要的 keep 筆。攤平後每次新增的成本是固定的。
func prune[K comparable, V any](m map[K]*V, keep int, weight func(*V) int) bool {
	if len(m) <= keep*2 {
		return false
	}
	cut(m, keep, weight)
	return true
}

// cut 只留下最重要的 keep 筆。
func cut[K comparable, V any](m map[K]*V, keep int, weight func(*V) int) {
	if len(m) <= keep {
		return
	}
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b K) int { return cmp.Compare(weight(m[b]), weight(m[a])) })
	for _, k := range keys[keep:] {
		delete(m, k)
	}
}

// bound 限制各項統計的筆數；factor 是名額的放大倍數。
func (h *Hour) bound(factor int) {
	if prune(h.Sources, keepSources*factor, (*Source).weight) {
		h.Trimmed = true
	}
	prune(h.Rules, keepNames*factor, func(r *Rule) int { return r.Count })
	prune(h.Targets, keepNames*factor, func(t *Target) int { return t.Count })
	prune(h.Alerts, keepAlerts*factor, func(a *Alert) int { return a.Count })
	prune(h.Logins, keepLogins*factor, func(l *Login) int { return l.Count })
	prune(h.Senders, keepNames*factor, func(s *Sender) int { return s.Count })
	prune(h.Notes, keepNames*factor, (*Note).weight)
}

// category 把種類歸成幾個大類；同一來源橫跨多類代表有計畫的攻擊。
func category(kind string) string {
	switch kind {
	case core.KindWAF, core.KindHTTPRate, core.KindAccess, core.KindBot:
		return "web"
	case core.KindSSHLogin, core.KindAdminLogin, core.KindHostLogin, core.KindADLogin:
		return "login"
	case core.KindIDS, core.KindDeviceIDS:
		return "ids"
	}
	if strings.HasPrefix(kind, "host_") {
		return "host"
	}
	return ""
}

// isAttack 判斷種類是否計入攻擊事件。其他設備的防火牆拒絕紀錄多半是網路上的背景雜訊，只分開列出。
func isAttack(kind string) bool {
	switch kind {
	case core.KindBlock, core.KindLoginOK, core.KindDeviceDeny, core.KindADChange, core.KindVuln, "host_agent":
		return false
	}
	return true
}

// attacks 是攻擊事件的總數。
func (h *Hour) attacks() int {
	n := 0
	for k, v := range h.Kinds {
		if isAttack(k) {
			n += v
		}
	}
	return n
}

// later 回傳較晚的時間。
func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// merge 把 o 併入 h。o 之後不可再使用。
func (h *Hour) merge(o *Hour) {
	t, u := &h.Traffic, o.Traffic
	if u.PeakDropPPS > t.PeakDropPPS || t.PeakDropPPS == 0 && u.PeakInPPS > t.PeakInPPS {
		t.PeakAt = u.PeakAt
	}
	t.Seconds += u.Seconds
	t.InBytes += u.InBytes
	t.InPackets += u.InPackets
	t.DropBytes += u.DropBytes
	t.DropPackets += u.DropPackets
	t.PeakInBPS = max(t.PeakInBPS, u.PeakInBPS)
	t.PeakInPPS = max(t.PeakInPPS, u.PeakInPPS)
	t.PeakDropPPS = max(t.PeakDropPPS, u.PeakDropPPS)
	t.PeakDropBPS = max(t.PeakDropBPS, u.PeakDropBPS)

	h.Blocked += o.Blocked
	h.Trimmed = h.Trimmed || o.Trimmed
	for _, x := range []struct{ to, from map[string]int }{{h.Kinds, o.Kinds}, {h.Bans, o.Bans}, {h.Actions, o.Actions}} {
		for k, v := range x.from {
			x.to[k] += v
		}
	}
	for k, v := range o.Sources {
		s := h.Sources[k]
		if s == nil {
			h.Sources[k] = v
			continue
		}
		for n, c := range v.Kinds {
			s.Kinds[n] += c
		}
		s.Blocked += v.Blocked
		s.Bans += v.Bans
		if v.First.Before(s.First) {
			s.First = v.First
		}
		s.Last = later(s.Last, v.Last)
	}
	for k, v := range o.Rules {
		r := slot(h.Rules, k)
		n, b := r.Count, r.Blocked
		*r = *v
		r.Count += n
		r.Blocked += b
	}
	for k, v := range o.Targets {
		t := slot(h.Targets, k)
		t.Kind, t.Name = v.Kind, v.Name
		t.Count += v.Count
		t.Blocked += v.Blocked
	}
	for k, v := range o.Modules {
		m := slot(h.Modules, k)
		m.Warn += v.Warn
		m.Alert += v.Alert
	}
	for k, v := range o.Alerts {
		a := slot(h.Alerts, k)
		a.Module, a.Text = v.Module, v.Text
		a.Count += v.Count
		a.Last = later(a.Last, v.Last)
	}
	for k, v := range o.Logins {
		l := slot(h.Logins, k)
		n, last := l.Count, l.Last
		*l = *v
		l.Count += n
		l.Last = later(last, v.Last)
	}
	for k, v := range o.Senders {
		s := slot(h.Senders, k)
		s.Count += v.Count
		s.Errors += v.Errors
		s.Hours += max(1, v.Hours)
		s.Last = later(s.Last, v.Last)
	}
	for k, v := range o.Notes {
		n := slot(h.Notes, k)
		c, last := n.Count, n.Last
		*n = *v
		n.Count += c
		n.Last = later(last, v.Last)
	}
	if room := 500 - len(h.Suspicious); room > 0 {
		h.Suspicious = append(h.Suspicious, o.Suspicious[:min(room, len(o.Suspicious))]...)
	}
	h.bound(periodFactor)
}
