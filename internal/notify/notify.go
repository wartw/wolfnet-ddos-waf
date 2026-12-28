// Package notify 把告警送到系統外部：Telegram、Email、Syslog 與 Webhook。
//
// 每個通道有自己的佇列與重試，一個通道故障不會影響其他通道，也不會拖慢防護。
// 送到外部的內容只有摘要，不包含命令列等可能帶有機密的細節。
package notify

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"scrubd/internal/core"
	"scrubd/internal/policy"
)

const (
	maxChannels = 20
	maxTries    = 6
)

// 通道種類。
const (
	Telegram = "telegram"
	Email    = "email"
	Syslog   = "syslog"
	Webhook  = "webhook"
)

// Message 是一則告警。
type Message struct {
	Time     time.Time `json:"time"`
	Severity int       `json:"severity"` // 1 嚴重、2 高、3 中、4 低
	Title    string    `json:"title"`
	Text     string    `json:"text"`
	Case     string    `json:"case"`      // 案件編號；系統告警為空
	Escalate bool      `json:"escalated"` // 逾時未處理的升級通知
}

// Channel 是一個通知通道的設定。Secret 只寫入磁碟，不會回傳給介面。
type Channel struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Enabled  bool   `json:"enabled"`
	Severity int    `json:"severity"` // 只送出這個等級以上（數字越小越嚴重）
	Escalate bool   `json:"escalate"` // 只接收逾時升級的通知，適合主管或備援人員
	System   bool   `json:"system"`   // 是否接收系統告警，例如引擎故障
	Gap      int    `json:"gap"`      // 兩則通知至少間隔幾秒，期間的告警合併成一則；0 為不限
	PerHour  int    `json:"per_hour"` // 每小時最多幾則，超過時延後並合併；0 為不限

	Target string `json:"target"` // telegram：聊天室編號；email：收件人；syslog：位址；webhook：網址
	Secret string `json:"secret,omitempty"`

	Server string `json:"server"` // email：SMTP 主機:連接埠
	User   string `json:"user"`   // email：SMTP 帳號
	From   string `json:"from"`   // email：寄件人
	Proto  string `json:"proto"`  // syslog：udp、tcp、tls；email：starttls、tls
	CA     string `json:"ca"`     // syslog、email、webhook：自訂根憑證（PEM），選填
}

// Status 是通道的狀態。
type Status struct {
	Channel
	HasSecret bool      `json:"has_secret"`
	LastOK    time.Time `json:"last_ok"`
	LastError string    `json:"last_error"`
	ErrorAt   time.Time `json:"error_at"`
	Sent      int       `json:"sent"`
	Dropped   int       `json:"dropped"` // 重試後仍然失敗的訊息數
	Merged    int       `json:"merged"`  // 併入摘要的告警數
	Waiting   int       `json:"waiting"`
}

// worker 是一個通道的執行狀態。
type worker struct {
	ch     Channel
	box    *box
	hist   *history
	cancel context.CancelFunc

	mu     sync.Mutex
	status Status
}

// Notifier 是通知模組。
type Notifier struct {
	path   string
	node   string
	events *core.Events

	mu      sync.Mutex
	list    []Channel
	workers map[string]*worker
	ctx     context.Context
	wg      sync.WaitGroup
	limits  Limits
	groups  map[string]*group // 正在合併的同類告警
	hist    history
}

// New 載入通道設定。
func New(dataDir, node string, events *core.Events) (*Notifier, error) {
	n := &Notifier{path: filepath.Join(dataDir, "notify.json"), node: node, events: events, workers: map[string]*worker{}, limits: defaultLimits(), groups: map[string]*group{}}
	if err := n.loadLimits(); err != nil {
		return nil, err
	}
	n.hist.load(n.file("notify-history.json"))
	b, err := os.ReadFile(n.path)
	if errors.Is(err, fs.ErrNotExist) {
		return n, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &n.list); err != nil {
		return nil, fmt.Errorf("%s 內容損壞：%w", n.path, err)
	}
	// 0.18.0 以前的設定沒有限速欄位，補上該種類的預設值。
	var old []struct {
		Gap     *int `json:"gap"`
		PerHour *int `json:"per_hour"`
	}
	if err := json.Unmarshal(b, &old); err != nil {
		return nil, fmt.Errorf("%s 內容損壞：%w", n.path, err)
	}
	for i := range n.list {
		gap, hour := defaultRate(n.list[i].Kind)
		if old[i].Gap == nil {
			n.list[i].Gap = gap
		}
		if old[i].PerHour == nil {
			n.list[i].PerHour = hour
		}
	}
	return n, nil
}

// file 回傳與通道設定同目錄的檔案位置。
func (n *Notifier) file(name string) string { return filepath.Join(filepath.Dir(n.path), name) }

// loadLimits 載入共用閥值；沒有檔案時使用預設值。
func (n *Notifier) loadLimits() error {
	p := n.file("notify-limits.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(b, &n.limits)
	}
	if err == nil {
		err = n.limits.validate()
	}
	if err != nil {
		return fmt.Errorf("%s 無法使用：%w", p, err)
	}
	return nil
}

// Limits 回傳共用閥值。
func (n *Notifier) Limits() Limits {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.limits
}

// MinEvents 回傳中、低等級的案件要累積幾件事件才通知。
func (n *Notifier) MinEvents() int { return n.Limits().MinEvents }

// SetLimits 修改共用閥值，立即生效。
func (n *Notifier) SetLimits(l Limits) error {
	if err := l.validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := policy.WriteFileAtomic(n.file("notify-limits.json"), b); err != nil {
		return err
	}
	n.limits = l
	return nil
}

// Name 回傳模組名稱。
func (n *Notifier) Name() string { return "告警通知" }

// Run 啟動所有通道，直到 ctx 結束。
func (n *Notifier) Run(ctx context.Context) error {
	n.mu.Lock()
	n.ctx = ctx
	for _, c := range n.list {
		n.startLocked(c)
	}
	n.resumeLocked(time.Now())
	n.mu.Unlock()
	t, saved := time.NewTicker(time.Second), time.Now()
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			n.wg.Wait()
			n.hist.flush(n.file("notify-history.json"))
			return nil
		case now := <-t.C:
			n.sweep(now)
			if now.Sub(saved) >= 10*time.Second {
				saved = now
				n.hist.flush(n.file("notify-history.json"))
			}
		}
	}
}

// resumeLocked 把上次停止時還沒送出的告警放回佇列；太舊的只留在紀錄。呼叫者必須持有鎖。
func (n *Notifier) resumeLocked(now time.Time) {
	type todo struct {
		r  *Record
		id string
	}
	var list []todo
	n.hist.mu.Lock()
	for _, r := range n.hist.list {
		for id, state := range r.Channels {
			if state == stateWaiting {
				list = append(list, todo{r, id})
			}
		}
	}
	n.hist.mu.Unlock()
	for _, x := range list {
		w := n.workers[x.id]
		if w == nil || now.Sub(x.r.Last) > resumeAge {
			n.hist.mark([]*Record{x.r}, x.id, stateGone)
			continue
		}
		m := Message{Time: x.r.Last, Severity: x.r.Severity, Title: x.r.Title, Text: x.r.Text, Case: x.r.Case, Escalate: x.r.Escalate}
		w.box.put(item{m, x.r}, m.Escalate || m.Severity <= n.limits.Urgent)
	}
}

// startLocked 啟動一個通道；尚未開始執行或通道停用時不做事。呼叫者必須持有鎖。
func (n *Notifier) startLocked(c Channel) {
	old, b := n.workers[c.ID], newBox()
	if old != nil {
		old.cancel()
		delete(n.workers, c.ID)
		b = old.box // 保留等待中的告警與限速狀態
	}
	if n.ctx == nil || n.ctx.Err() != nil || !c.Enabled {
		n.hist.mark(b.drain(), c.ID, stateGone)
		return
	}
	ctx, cancel := context.WithCancel(n.ctx)
	w := &worker{ch: c, box: b, hist: &n.hist, cancel: cancel}
	if old != nil {
		old.mu.Lock()
		w.status = old.status
		old.mu.Unlock()
	}
	n.workers[c.ID] = w
	n.wg.Go(func() { w.run(ctx, n.node) })
}

// OnIncident 不直接通知；結構化事件由案件模組彙整後才送出，避免洗版。
func (n *Notifier) OnIncident(core.Incident) {}

// OnEvent 送出「警示」等級的系統事件，以及 DoS 防護偵測到大量封包的事件。
// 主機與 AD 的事件已由案件通知，不重複送。
func (n *Notifier) OnEvent(e core.Event) {
	severity := 2
	switch {
	case e.Module == "netguard" && e.Level == "warn":
		severity = 3
	case e.Level != "alert" || e.Module == "edr" || strings.HasPrefix(e.Text, core.ADAlertPrefix):
		return
	}
	n.submit(Message{Time: e.Time, Severity: severity, Title: "系統警示", Text: e.Text}, e.Module+"\x00"+e.Text)
}

// Send 送出一則告警，立即返回。
func (n *Notifier) Send(m Message) { n.submit(m, "") }

// submit 合併同類告警，再交給符合條件的通道。系統警示的標題都相同，改以 kind 分類。
func (n *Notifier) submit(m Message, kind string) {
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	m.Title, m.Text = oneLine(m.Title, 200), clip(m.Text, 1500)
	key := groupKey(m, kind)
	n.mu.Lock()
	defer n.mu.Unlock()
	if !m.Escalate && n.holdLocked(key, m) { // 升級通知本身已逐次拉長間隔，不合併
		return
	}
	r := n.hist.add(m)
	if !m.Escalate {
		n.openLocked(key, m, r)
	}
	n.routeLocked(m, r)
}

// routeLocked 把告警放進所有符合條件的通道。呼叫者必須持有鎖。
func (n *Notifier) routeLocked(m Message, r *Record) {
	for id, w := range n.workers {
		if m.Severity > w.ch.Severity || (w.ch.Escalate && !m.Escalate) || (m.Case == "" && !w.ch.System) {
			continue
		}
		n.hist.mark([]*Record{r}, id, stateWaiting)
		w.box.put(item{m, r}, m.Escalate || m.Severity <= n.limits.Urgent)
	}
}

// oneLine 移除換行與控制字元並限制長度；標題會進入郵件標頭與 Syslog，不可換行。
func oneLine(s string, max int) string {
	return clip(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s), max)
}

// clip 限制長度。
func clip(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

// run 依限速送出等待中的告警，直到 ctx 結束。
func (w *worker) run(ctx context.Context, node string) {
	for ctx.Err() == nil {
		j, d := w.box.next(w.ch, time.Now())
		if j == nil {
			if d == 0 {
				d = time.Hour
			}
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
			case <-w.box.wake:
			case <-t.C:
			}
			t.Stop()
			continue
		}
		if ok := w.deliver(ctx, j.m, node); ctx.Err() != nil && !ok {
			if !w.box.back(*j) {
				w.hist.mark(j.records(), w.ch.ID, stateGone)
			}
			return
		} else if !ok {
			w.hist.mark(j.records(), w.ch.ID, stateFailed)
		} else if j.from.size() > 1 {
			w.hist.mark(j.records(), w.ch.ID, stateMerged)
			w.mu.Lock()
			w.status.Merged += j.from.size()
			w.mu.Unlock()
		} else {
			w.hist.mark(j.records(), w.ch.ID, stateSent)
		}
	}
}

// deliver 送出一則訊息並回報是否成功；失敗時逐次拉長間隔重試。
func (w *worker) deliver(ctx context.Context, m Message, node string) bool {
	gap := 2 * time.Second
	for try := 1; ; try++ {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := send(c, w.ch, m, node)
		cancel()
		if err != nil && ctx.Err() != nil {
			return false
		}
		w.mu.Lock()
		if err == nil {
			w.status.Sent++
			w.status.LastOK = time.Now()
			w.status.LastError = ""
		} else {
			w.status.LastError, w.status.ErrorAt = err.Error(), time.Now()
			if try == maxTries {
				w.status.Dropped++
			}
		}
		w.mu.Unlock()
		if err == nil {
			return true
		}
		slog.Warn("告警通知失敗", "channel", w.ch.Name, "try", try, "err", err)
		if try == maxTries || !wait(ctx, gap) {
			return false
		}
		gap *= 3
	}
}

// wait 等待一段時間；ctx 結束時回傳 false。
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// List 列出通道與狀態，不包含密碼與金鑰。
func (n *Notifier) List() []Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Status, 0, len(n.list))
	for _, c := range n.list {
		var s Status
		if w := n.workers[c.ID]; w != nil {
			w.mu.Lock()
			s = w.status
			w.mu.Unlock()
			s.Waiting = w.box.waiting()
		}
		s.Channel, s.HasSecret = c, c.Secret != ""
		s.Secret = ""
		out = append(out, s)
	}
	return out
}

// resolveLocked 補上編號與沿用的密碼並檢查內容。呼叫者必須持有鎖。
// 傳送對象改變時必須重新輸入密碼，避免既有密碼被送到新的伺服器。
func (n *Notifier) resolveLocked(c Channel) (Channel, int, error) {
	i := slices.IndexFunc(n.list, func(x Channel) bool { return x.ID == c.ID })
	if c.ID != "" && i < 0 {
		return c, i, errors.New("這個通道已被刪除")
	}
	if c.ID != "" && c.Secret == "" {
		old := n.list[i]
		if old.Secret != "" && (old.Kind != c.Kind || old.Server != c.Server || old.User != c.User || old.Proto != c.Proto || old.CA != c.CA || (c.Kind == Webhook && old.Target != c.Target)) {
			return c, i, errors.New("連線對象已變更，請重新輸入密碼或金鑰")
		}
		c.Secret = old.Secret
	}
	return c, i, c.validate()
}

// Save 新增或修改通道；ID 空白代表新增。Secret 留空代表沿用原本的。
func (n *Notifier) Save(c Channel) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, i, err := n.resolveLocked(c)
	if err != nil {
		return err
	}
	next := slices.Clone(n.list)
	if i < 0 {
		if len(next) >= maxChannels {
			return fmt.Errorf("通道最多 %d 個", maxChannels)
		}
		c.ID = strings.ToLower(rand.Text()[:12])
		next = append(next, c)
	} else {
		next[i] = c
	}
	if err := n.writeLocked(next); err != nil {
		return err
	}
	n.startLocked(c)
	return nil
}

// Delete 刪除通道。
func (n *Notifier) Delete(id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.ContainsFunc(n.list, func(c Channel) bool { return c.ID == id }) {
		return errors.New("找不到這個通道")
	}
	if err := n.writeLocked(slices.DeleteFunc(slices.Clone(n.list), func(c Channel) bool { return c.ID == id })); err != nil {
		return err
	}
	if w := n.workers[id]; w != nil {
		w.cancel()
		delete(n.workers, id)
		n.hist.mark(w.box.drain(), id, stateGone)
	}
	return nil
}

// writeLocked 寫入磁碟，成功後才換上新內容。呼叫者必須持有鎖。
func (n *Notifier) writeLocked(next []Channel) error {
	b, err := json.MarshalIndent(next, "", " ")
	if err == nil {
		err = policy.WriteFileAtomic(n.path, b)
	}
	if err == nil {
		n.list = next
	}
	return err
}

// Test 立即以指定的內容送出一則測試訊息並回傳結果。內容可以是尚未儲存的設定。
func (n *Notifier) Test(ctx context.Context, c Channel) error {
	n.mu.Lock()
	c, _, err := n.resolveLocked(c)
	n.mu.Unlock()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return send(ctx, c, Message{Time: time.Now(), Severity: 4, Title: "測試通知", Text: "這是一則測試訊息，收到代表通知設定正確。"}, n.node)
}
