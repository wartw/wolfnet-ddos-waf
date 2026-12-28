package notify

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/policy"
)

// 本檔負責避免通知轟炸，分成兩層：
//   - 同類合併（group）：同一種告警在一段時間內只送第一則，期滿再送一則摘要說明又發生幾次。
//   - 通道限速（box）：每個通道有最短間隔與每小時上限，超過時先保留，之後合併成一則。
//
// 任何告警都不會因為限速而消失：不是送出、併入摘要，就是等待送出；每一筆都留在通知紀錄。

const (
	maxGroups   = 1000 // 同時追蹤的同類告警數
	maxPending  = 200  // 每個通道保留完整內容的等待筆數，超過的只計數
	maxHistory  = 1000 // 通知紀錄保留筆數
	burstUrgent = 3    // 不受上限的告警每分鐘可逐則送出的數量，超過時合併
	hardPerMin  = 60   // 沒有設定間隔的通道，每分鐘最多送出的則數
	resumeAge   = time.Hour
)

// 通知紀錄中各通道的處理結果。
const (
	stateWaiting = "waiting" // 等待送出
	stateSent    = "sent"    // 單獨送出
	stateMerged  = "merged"  // 併入摘要送出
	stateFailed  = "failed"  // 重試後仍然失敗
	stateGone    = "gone"    // 通道已停用或刪除
)

// Limits 是所有通道共用的閥值。
type Limits struct {
	RepeatMinutes int `json:"repeat_minutes"` // 同類告警的合併時間；0 為不合併
	MinEvents     int `json:"min_events"`     // 中、低等級的案件累積幾件事件才通知
	Urgent        int `json:"urgent"`         // 這個等級以上不受間隔與每小時上限影響
}

// defaultLimits 是預設的閥值。
func defaultLimits() Limits { return Limits{RepeatMinutes: 30, MinEvents: 1, Urgent: 1} }

// validate 檢查閥值範圍。
func (l Limits) validate() error {
	switch {
	case l.RepeatMinutes < 0 || l.RepeatMinutes > 1440:
		return errors.New("同類告警的合併時間必須為 0 到 1440 分鐘")
	case l.MinEvents < 1 || l.MinEvents > 10000:
		return errors.New("累積事件數必須為 1 到 10000")
	case l.Urgent < 1 || l.Urgent > 2:
		return errors.New("不受上限的等級只能是嚴重，或高以上")
	}
	return nil
}

// defaultRate 回傳通道種類的預設限速。給人看的通道較嚴格，交給其他系統的通道不限制。
func defaultRate(kind string) (gap, perHour int) {
	if kind == Telegram || kind == Email {
		return 60, 20
	}
	return 0, 0
}

// Record 是一筆通知紀錄。同類告警合併在同一筆並累加次數。
type Record struct {
	Time     time.Time         `json:"time"`
	Last     time.Time         `json:"last"`
	Severity int               `json:"severity"`
	Title    string            `json:"title"`
	Text     string            `json:"text"`
	Case     string            `json:"case"`
	Escalate bool              `json:"escalated"`
	Count    int               `json:"count"`
	Channels map[string]string `json:"channels"` // 通道編號對應處理結果；沒有符合的通道時為空
}

// history 是通知紀錄，由舊到新。
type history struct {
	mu    sync.Mutex
	list  []*Record
	dirty bool
}

// add 新增一筆紀錄。
func (h *history) add(m Message) *Record {
	r := &Record{Time: m.Time, Last: m.Time, Severity: m.Severity, Title: m.Title, Text: m.Text, Case: m.Case, Escalate: m.Escalate, Count: 1, Channels: map[string]string{}}
	h.mu.Lock()
	h.list = append(h.list, r)
	h.list = h.list[max(0, len(h.list)-maxHistory):]
	h.dirty = true
	h.mu.Unlock()
	return r
}

// again 記錄同類告警又發生一次。
func (h *history) again(r *Record, at time.Time) {
	h.mu.Lock()
	r.Count++
	r.Last, h.dirty = at, true
	h.mu.Unlock()
}

// mark 更新紀錄在某個通道的處理結果。
func (h *history) mark(recs []*Record, channel, state string) {
	h.mu.Lock()
	for _, r := range recs {
		r.Channels[channel] = state
	}
	h.dirty = h.dirty || len(recs) > 0
	h.mu.Unlock()
}

// load 讀取上次的紀錄；檔案損壞時從空白開始，不影響告警。
func (h *history) load(path string) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(b, &h.list)
	}
	if err != nil {
		slog.Error("通知紀錄無法讀取，重新開始記錄", "err", err)
		h.list = nil
	}
	h.list = slices.DeleteFunc(h.list, func(r *Record) bool { return r == nil })
	for _, r := range h.list {
		if r.Channels == nil {
			r.Channels = map[string]string{}
		}
	}
}

// flush 有變更時寫入磁碟。
func (h *history) flush(path string) {
	h.mu.Lock()
	if !h.dirty {
		h.mu.Unlock()
		return
	}
	b, err := json.Marshal(h.list)
	h.dirty = false
	h.mu.Unlock()
	if err == nil {
		err = policy.WriteFileAtomic(path, b)
	}
	if err != nil {
		slog.Error("通知紀錄無法寫入", "err", err)
		h.mu.Lock()
		h.dirty = true
		h.mu.Unlock()
	}
}

// History 由新到舊列出通知紀錄。
func (n *Notifier) History() []Record {
	n.hist.mu.Lock()
	defer n.hist.mu.Unlock()
	out := make([]Record, 0, len(n.hist.list))
	for _, r := range slices.Backward(n.hist.list) {
		c := *r
		c.Channels = make(map[string]string, len(r.Channels))
		for k, v := range r.Channels {
			c.Channels[k] = v
		}
		out = append(out, c)
	}
	return out
}

// variable 是同類告警之間會變動的部分：IP、網段、網卡位址與獨立的數字。
// 接在名稱後面的數字（例如 wan1、eth0）不會移除，否則第二條線路中斷會被當成重複。
var variable = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b|[0-9a-f]*:[0-9a-f:]*:[0-9a-f.]*(/\d+)?|\b\d+(\.\d+)*(/\d+)?\b`)

// groupKey 判斷哪些告警屬於同一類。
func groupKey(m Message, kind string) string {
	return m.Case + "\x00" + variable.ReplaceAllString(cmp.Or(kind, m.Title), "#")
}

// group 是一種正在合併的告警。
type group struct {
	until    time.Time // 合併時間結束
	severity int
	held     int // 這段時間內沒有另外送出的次數
	last     Message
	rec      *Record
}

// holdLocked 判斷告警是否應併入先前的同類告警。比先前嚴重的一律立即送出。呼叫者必須持有鎖。
func (n *Notifier) holdLocked(key string, m Message) bool {
	g := n.groups[key]
	if g == nil || n.limits.RepeatMinutes == 0 || m.Severity < g.severity {
		return false
	}
	g.held++
	g.last = m
	n.hist.again(g.rec, m.Time)
	return true
}

// openLocked 開始合併一種告警。追蹤的種類過多時不再合併，仍由通道限速把關。呼叫者必須持有鎖。
func (n *Notifier) openLocked(key string, m Message, r *Record) {
	if n.limits.RepeatMinutes == 0 || (n.groups[key] == nil && len(n.groups) >= maxGroups) {
		return
	}
	n.groups[key] = &group{until: m.Time.Add(time.Duration(n.limits.RepeatMinutes) * time.Minute), severity: m.Severity, rec: r}
}

// sweep 處理合併時間已到的告警：期間又發生過就送出一則摘要並繼續合併，否則結束合併。
func (n *Notifier) sweep(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for key, g := range n.groups {
		if now.Before(g.until) && n.limits.RepeatMinutes > 0 {
			continue
		}
		if g.held == 0 {
			delete(n.groups, key)
			continue
		}
		m := g.last
		m.Time = now
		m.Title = oneLine(m.Title, 160) + fmt.Sprintf("（又發生 %d 次）", g.held)
		m.Text = "以下是最近一次的內容：\n" + m.Text
		g.held, g.until = 0, now.Add(time.Duration(n.limits.RepeatMinutes)*time.Minute)
		n.routeLocked(m, g.rec)
	}
}

// item 是等待送出的一則告警與它的紀錄。
type item struct {
	m   Message
	rec *Record
}

// batch 是一組等待送出的告警；超過 maxPending 的只保留標題以外的統計。
type batch struct {
	items []item
	extra int       // 沒有保留內容的則數
	worst int       // extra 中最嚴重的等級
	recs  []*Record // extra 的紀錄
}

// size 是等待的則數。
func (b *batch) size() int { return len(b.items) + b.extra }

// add 加入一則告警。滿了之後以較嚴重的取代最不嚴重的，確保摘要列得出重要的內容。
func (b *batch) add(it item) {
	if len(b.items) >= maxPending {
		low := 0
		for i := range b.items {
			if b.items[i].m.Severity >= b.items[low].m.Severity {
				low = i
			}
		}
		if it.m.Severity < b.items[low].m.Severity {
			out := b.items[low]
			b.items = append(slices.Delete(b.items, low, low+1), it)
			it = out
		}
		if b.worst == 0 || it.m.Severity < b.worst {
			b.worst = it.m.Severity
		}
		b.extra++
		if len(b.recs) < maxHistory {
			b.recs = append(b.recs, it.rec)
		}
		return
	}
	b.items = append(b.items, it)
}

// join 併入另一組告警。
func (b *batch) join(o batch) {
	for _, it := range o.items {
		b.add(it)
	}
	b.extra += o.extra
	b.recs = append(b.recs, o.recs...)
	b.recs = b.recs[max(0, len(b.recs)-maxHistory):]
	if b.worst == 0 || (o.worst > 0 && o.worst < b.worst) {
		b.worst = o.worst
	}
}

// job 是決定要送出的一則訊息，以及它包含的告警。
type job struct {
	m      Message
	from   batch
	urgent bool
}

// records 列出訊息包含的紀錄。
func (j job) records() []*Record {
	out := slices.Clone(j.from.recs)
	for _, it := range j.from.items {
		out = append(out, it.rec)
	}
	return out
}

// box 是一個通道的待送內容與限速狀態。修改通道設定時會保留，不會遺失等待中的告警。
type box struct {
	mu     sync.Mutex
	urgent batch
	normal batch
	sent   []sentAt // 最近一小時送出的時間
	closed bool     // 通道已停用或刪除
	wake   chan struct{}
}

// sentAt 是一次送出的時間與種類。
type sentAt struct {
	at     time.Time
	urgent bool
}

// newBox 建立空的待送區。
func newBox() *box { return &box{wake: make(chan struct{}, 1)} }

// put 加入一則告警並喚醒通道。
func (b *box) put(it item, urgent bool) {
	b.mu.Lock()
	if urgent {
		b.urgent.add(it)
	} else {
		b.normal.add(it)
	}
	b.mu.Unlock()
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// back 把沒有送完的訊息放回去；用在通道設定變更或服務停止時。
// 通道已停用時回傳 false。
func (b *box) back(j job) bool {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return false
	}
	to := &b.normal
	if j.urgent {
		to = &b.urgent
	}
	later := *to
	*to = j.from
	to.join(later)
	b.mu.Unlock()
	select {
	case b.wake <- struct{}{}:
	default:
	}
	return true
}

// next 依限速決定現在該送什麼。沒有可送的內容時回傳 nil 與下次檢查前應等待的時間；0 代表等新告警。
func (b *box) next(c Channel, now time.Time) (*job, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = slices.DeleteFunc(b.sent, func(s sentAt) bool { return now.Sub(s.at) >= time.Hour || s.at.After(now) })
	// recent 計算最近一分鐘送出的則數，以及其中最早一則滿一分鐘還要多久。
	recent := func(urgent bool) (int, time.Duration) {
		n, first := 0, time.Duration(0)
		for _, s := range b.sent {
			if d := now.Sub(s.at); d < time.Minute && (s.urgent || !urgent) {
				if n++; n == 1 {
					first = time.Minute - d
				}
			}
		}
		return n, first
	}
	full := c.PerHour > 0 && len(b.sent) >= c.PerHour
	wait := time.Duration(0)
	sooner := func(d time.Duration) {
		if wait == 0 || d < wait {
			wait = max(d, time.Millisecond)
		}
	}
	if b.urgent.size() > 0 {
		room := burstUrgent
		if full { // 超過每小時上限時不延後，但改為每分鐘合併成一則
			room = 1
		} else if c.Gap == 0 {
			room = hardPerMin
		}
		if n, d := recent(true); n < room {
			if full { // 順便帶上其他等待中的告警，避免它們一直排不到
				b.urgent.join(b.normal)
				b.normal = batch{}
			}
			return b.takeLocked(&b.urgent, room-n, true, now), 0
		} else {
			sooner(d)
		}
	}
	if b.normal.size() > 0 {
		room, delay := hardPerMin, time.Duration(0)
		if c.Gap > 0 {
			room = 1
			for _, s := range b.sent {
				if !s.urgent {
					delay = time.Duration(c.Gap)*time.Second - now.Sub(s.at)
				}
			}
		} else if n, d := recent(false); n >= room {
			delay = d
		} else {
			room -= n
		}
		if full {
			delay = max(delay, time.Hour-now.Sub(b.sent[len(b.sent)-c.PerHour].at))
		}
		if delay <= 0 {
			return b.takeLocked(&b.normal, room, false, now), 0
		}
		sooner(delay)
	}
	return nil, wait
}

// takeLocked 取出要送的內容：還有餘裕時逐則送出，否則全部合併成一則。呼叫者必須持有鎖。
func (b *box) takeLocked(from *batch, room int, urgent bool, now time.Time) *job {
	b.sent = append(b.sent, sentAt{now, urgent})
	j := &job{urgent: urgent}
	if n := from.size(); n == 1 || (from.extra == 0 && n <= room) {
		j.from.items = slices.Clone(from.items[:1])
		from.items = slices.Delete(from.items, 0, 1)
		j.m = j.from.items[0].m
		return j
	}
	j.from, *from = *from, batch{}
	j.m = digest(j.from, now)
	return j
}

// waiting 是等待送出的告警數。
func (b *box) waiting() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.urgent.size() + b.normal.size()
}

// drain 取出所有等待中的紀錄；用在通道停用或刪除時。
func (b *box) drain() []*Record {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append(job{from: b.urgent}.records(), job{from: b.normal}.records()...)
	b.urgent, b.normal, b.closed = batch{}, batch{}, true
	return out
}

// digest 把多則告警合併成一則摘要，嚴重的排在前面，並保留最嚴重的等級。
func digest(b batch, now time.Time) Message {
	items := slices.Clone(b.items)
	slices.SortStableFunc(items, func(x, y item) int { return x.m.Severity - y.m.Severity })
	out := Message{Time: now, Severity: items[0].m.Severity, Title: fmt.Sprintf("合併 %d 則告警", b.size()), Case: items[0].m.Case}
	if b.worst > 0 {
		out.Severity = min(out.Severity, b.worst)
	}
	var s strings.Builder
	shown := 0
	for _, it := range items {
		if it.m.Escalate {
			out.Escalate = true
		}
		if it.m.Case != out.Case {
			out.Case = "" // 涉及多個案件時不指定其中一個
		}
		if shown < 10 {
			shown++
			title := it.m.Title
			if it.m.Case != "" {
				title += "（" + it.m.Case + "）"
			}
			fmt.Fprintf(&s, "［%s］%s\n", severityText(it.m.Severity), clip(title, 120))
		}
	}
	if n := b.size() - shown; n > 0 {
		fmt.Fprintf(&s, "另有 %d 則，請到管理介面的「告警通知」查看", n)
	}
	out.Text = strings.TrimSpace(s.String())
	return out
}
