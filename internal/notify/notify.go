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
	queueSize   = 200
	perMinute   = 10 // 每個通道每分鐘最多送出的訊息數，超過時合併
	maxTries    = 6
	repeatGap   = 10 * time.Minute // 相同系統告警的最短間隔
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
	Dropped   int       `json:"dropped"`
	Waiting   int       `json:"waiting"`
}

// worker 是一個通道的執行狀態。
type worker struct {
	ch     Channel
	queue  chan Message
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
	recent  map[string]time.Time // 系統告警最近一次送出的時間
}

// New 載入通道設定。
func New(dataDir, node string, events *core.Events) (*Notifier, error) {
	n := &Notifier{path: filepath.Join(dataDir, "notify.json"), node: node, events: events, workers: map[string]*worker{}, recent: map[string]time.Time{}}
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
	return n, nil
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
	n.mu.Unlock()
	<-ctx.Done()
	n.wg.Wait()
	return nil
}

// startLocked 啟動一個通道；尚未開始執行或通道停用時不做事。呼叫者必須持有鎖。
func (n *Notifier) startLocked(c Channel) {
	if old := n.workers[c.ID]; old != nil {
		old.cancel()
		delete(n.workers, c.ID)
	}
	if n.ctx == nil || n.ctx.Err() != nil || !c.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(n.ctx)
	w := &worker{ch: c, queue: make(chan Message, queueSize), cancel: cancel}
	n.workers[c.ID] = w
	n.wg.Go(func() { w.run(ctx, n.node) })
}

// OnIncident 不直接通知；結構化事件由案件模組彙整後才送出，避免洗版。
func (n *Notifier) OnIncident(core.Incident) {}

// OnEvent 送出「警示」等級的系統事件。主機與 AD 的事件已由案件通知，不重複送。
func (n *Notifier) OnEvent(e core.Event) {
	if e.Level != "alert" || e.Module == "edr" || strings.HasPrefix(e.Text, core.ADAlertPrefix) {
		return
	}
	key := e.Module + "\x00" + e.Text
	n.mu.Lock()
	for k, t := range n.recent {
		if e.Time.Sub(t) > repeatGap {
			delete(n.recent, k)
		}
	}
	_, dup := n.recent[key]
	if !dup && len(n.recent) < 1000 {
		n.recent[key] = e.Time
	}
	n.mu.Unlock()
	if !dup {
		n.Send(Message{Time: e.Time, Severity: 2, Title: "系統警示", Text: e.Text})
	}
}

// Send 把告警放進所有符合條件的通道，立即返回。通道塞滿時捨棄並計數。
func (n *Notifier) Send(m Message) {
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	m.Title, m.Text = oneLine(m.Title, 200), clip(m.Text, 1500)
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, w := range n.workers {
		if m.Severity > w.ch.Severity || (w.ch.Escalate && !m.Escalate) || (m.Case == "" && !w.ch.System) {
			continue
		}
		select {
		case w.queue <- m:
		default:
			w.mu.Lock()
			w.status.Dropped++
			w.mu.Unlock()
		}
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

// run 依序送出佇列中的告警。
func (w *worker) run(ctx context.Context, node string) {
	var sent []time.Time // 最近一分鐘送出的時間
	for {
		var m Message
		select {
		case <-ctx.Done():
			return
		case m = <-w.queue:
		}
		now := time.Now()
		sent = slices.DeleteFunc(sent, func(t time.Time) bool { return now.Sub(t) > time.Minute })
		if len(sent) >= perMinute {
			if !wait(ctx, sent[0].Add(time.Minute).Sub(now)) {
				return
			}
			m = w.merge(m)
		}
		sent = append(sent, time.Now())
		w.deliver(ctx, m, node)
	}
}

// merge 把佇列中等待的告警合併成一則，保留最嚴重的等級。
func (w *worker) merge(first Message) Message {
	all := []Message{first}
	for len(all) < queueSize {
		select {
		case m := <-w.queue:
			all = append(all, m)
			continue
		default:
		}
		break
	}
	if len(all) == 1 {
		return first
	}
	slices.SortStableFunc(all, func(a, b Message) int { return a.Severity - b.Severity })
	out := Message{Time: time.Now(), Severity: all[0].Severity, Title: fmt.Sprintf("合併 %d 則告警", len(all)), Case: all[0].Case}
	var b strings.Builder
	for i, m := range all {
		if i == 10 {
			fmt.Fprintf(&b, "另有 %d 則，請看管理介面", len(all)-10)
			break
		}
		fmt.Fprintf(&b, "［%s］%s\n", severityText(m.Severity), m.Title)
	}
	out.Text = strings.TrimSpace(b.String())
	return out
}

// deliver 送出一則告警；失敗時逐次拉長間隔重試。
func (w *worker) deliver(ctx context.Context, m Message, node string) {
	gap := 2 * time.Second
	for try := 1; ; try++ {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := send(c, w.ch, m, node)
		cancel()
		if ctx.Err() != nil {
			return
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
			return
		}
		slog.Warn("告警通知失敗", "channel", w.ch.Name, "try", try, "err", err)
		if try == maxTries || !wait(ctx, gap) {
			return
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
			s.Waiting = len(w.queue)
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
