package dnsfilter

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"scrubd/internal/adguard"
	"scrubd/internal/config"
	"scrubd/internal/core"
)

// 本檔負責由本系統管理的 AdGuard Home：開關、監聽位址、允許的來源與更新結果。
// 實際的下載、啟動與換版在 scrubd-dns 服務中進行。

// Scope 是 DNS 服務的範圍，由目前的網路介面與規則決定。
type Scope struct {
	Listen []string // 監聽位址，不含本機
	Allow  []string // 可以查詢的來源
}

// managed 是受管理時才需要的狀態。
type managed struct {
	link    *adguard.Link
	scope   func() Scope
	changed func() // 開關改變時呼叫，用來重新核對放行的連接埠

	mu       sync.Mutex // 保護以下欄位
	st       adguard.State
	known    bool // 至少成功查詢過一次
	allow    []string
	reported time.Time // 已提出事件的換版結果
	problem  string
	check    string
	misses   int // 連續沒有回應的次數
}

// Service 是 AdGuard Home 的執行與更新狀態，不含帳號密碼。
type Service struct {
	Enabled    bool            `json:"enabled"`
	Phase      string          `json:"phase"`
	Error      string          `json:"error"`
	Current    string          `json:"current"`
	Latest     string          `json:"latest"`
	Checked    time.Time       `json:"checked"`
	CheckError string          `json:"check_error"`
	AutoUpdate bool            `json:"auto_update"`
	Bad        string          `json:"bad"` // 換版失敗、不再自動嘗試的版本
	Last       *adguard.Result `json:"last"`
	Listen     []string        `json:"listen"`
}

// NewManaged 建立由本系統管理的用戶端。scope 與 changed 會在背景呼叫。
func NewManaged(link *adguard.Link, ev *core.Events, scope func() Scope, changed func()) *Client {
	c := newClient(config.DNSFilter{DNSPort: 53, Interval: 5 * time.Second}, ev)
	c.managed = &managed{link: link, scope: scope, changed: changed}
	return c
}

// Enabled 判斷 DNS 過濾是否啟用；使用者自行安裝時固定為啟用。
func (c *Client) Enabled() bool {
	if c.managed == nil {
		return true
	}
	c.managed.mu.Lock()
	defer c.managed.mu.Unlock()
	return c.managed.st.Enabled
}

// Port 是回答 DNS 查詢的連接埠。
func (c *Client) Port() int { return c.cfg.DNSPort }

// target 回傳 API 的位址與帳號密碼。
func (c *Client) target() (url, user, password string, err error) {
	m := c.managed
	if m == nil {
		return c.cfg.URL, c.cfg.User, c.password, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case !m.known:
		return "", "", "", errors.New("DNS 服務（scrubd-dns）沒有回應")
	case !m.st.Enabled:
		return "", "", "", errors.New("DNS 過濾已停用，請先啟用")
	case m.st.URL == "":
		return "", "", "", errors.New("AdGuard Home 還沒有準備好" + reason(m.st.Error))
	}
	return m.st.URL, adguard.User, m.st.Password, nil
}

// reason 把原因接在訊息後面；沒有原因時不加。
func reason(s string) string {
	if s == "" {
		return ""
	}
	return "：" + s
}

// refresh 向服務查詢最新狀態並記下。
func (m *managed) refresh(ctx context.Context) (adguard.State, error) {
	st, err := m.link.State(ctx)
	return st, m.remember(st, err)
}

// remember 記下服務回報的狀態；開關改變時通知主程式。
func (m *managed) remember(st adguard.State, err error) error {
	m.mu.Lock()
	was := m.st.Enabled
	if err == nil {
		m.st, m.known = st, true
	} else {
		m.st.URL = "" // 保留開關狀態：服務短暫中斷時不應收回放行的連接埠
	}
	now := m.st.Enabled
	m.mu.Unlock()
	if was != now {
		m.changed()
	}
	return err
}

// follow 讓服務的設定跟上目前的網路，並回報狀態變化。回傳 false 代表目前沒有可以操作的 AdGuard Home。
func (c *Client) follow(ctx context.Context) bool {
	m := c.managed
	st, err := m.refresh(ctx)
	if ctx.Err() != nil {
		return false
	}
	c.report(st, err)
	if err != nil || !st.Enabled {
		return false
	}
	want := m.scope()
	if !slices.Equal(st.Listen, want.Listen) {
		if st, err = m.link.Change(ctx, adguard.Change{Listen: &want.Listen}); m.remember(st, err) != nil {
			c.events.Add("alert", "dns", "無法更新 DNS 的監聽位址：%v", err)
		}
		return false // 重新啟動中，下一輪再確認
	}
	if st.Phase != adguard.Running {
		m.allow = nil
		return false
	}
	if err := c.syncAccess(ctx, want.Allow); err != nil && ctx.Err() == nil {
		c.events.Add("alert", "dns", "無法更新可以查詢 DNS 的來源：%v", err)
	}
	return true
}

// report 只在狀態改變時提出事件，避免重複通知。
func (c *Client) report(st adguard.State, err error) {
	m := c.managed
	problem := st.Error
	if err == nil {
		m.misses = 0
	} else if m.misses++; m.misses < 4 {
		return // 開機或更新時服務會短暫沒有回應，不必立刻告警
	} else {
		problem = err.Error()
	}
	if problem != m.problem {
		if problem != "" {
			c.events.Add("alert", "dns", "AdGuard Home 沒有正常執行：%s", problem)
		} else {
			c.events.Add("info", "dns", "AdGuard Home 已恢復")
		}
		m.problem = problem
	}
	if err != nil {
		return
	}
	if st.Check != m.check {
		if m.check = st.Check; m.check != "" {
			c.events.Add("warn", "dns", "無法檢查 AdGuard Home 的新版本，將自動重試：%s", st.Check)
		}
	}
	// 主程式剛啟動時，很久以前的結果不必再提一次。
	if l := st.Last; l != nil && l.Time.After(m.reported) {
		if m.reported = l.Time; time.Since(l.Time) < 10*time.Minute {
			if l.Error == "" {
				c.events.Add("info", "dns", "AdGuard Home 已從 %s 更新到 %s", l.From, l.To)
			} else {
				c.events.Add("alert", "dns", "AdGuard Home 更新到 %s 失敗，繼續使用 %s：%s", l.To, l.From, l.Error)
			}
		}
	}
}

// syncAccess 只允許內部網路查詢；防火牆與監聽位址之外的第三層保護。其餘存取設定保留。
func (c *Client) syncAccess(ctx context.Context, allow []string) error {
	m := c.managed
	if m.allow != nil && slices.Equal(m.allow, allow) {
		return nil
	}
	var a struct {
		Allowed    []string `json:"allowed_clients"`
		Disallowed []string `json:"disallowed_clients"`
		Hosts      []string `json:"blocked_hosts"`
	}
	if err := c.do(ctx, "access/list", nil, &a); err != nil {
		return err
	}
	if !slices.Equal(a.Allowed, allow) {
		a.Allowed = allow
		a.Disallowed, a.Hosts = nonNil(a.Disallowed), nonNil(a.Hosts)
		if err := c.do(ctx, "access/set", a, nil); err != nil {
			return err
		}
	}
	m.allow = allow
	return nil
}

// nonNil 把 nil 換成空清單；API 不接受 null。
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Service 回傳執行與更新狀態；使用者自行安裝時回傳 nil。
func (c *Client) Service(ctx context.Context) *Service {
	m := c.managed
	if m == nil {
		return nil
	}
	st, err := m.refresh(ctx)
	if err != nil {
		return &Service{Enabled: c.Enabled(), Phase: adguard.Failed, Error: err.Error(), Listen: []string{}}
	}
	return &Service{Enabled: st.Enabled, Phase: st.Phase, Error: st.Error, Current: st.Version, Latest: st.Latest, Checked: st.Checked,
		CheckError: st.Check, AutoUpdate: st.AutoUpdate, Bad: st.Bad, Last: st.Last, Listen: nonNil(st.Listen)}
}

// errExternal 是使用者自行安裝時，不支援的操作。
var errExternal = errors.New("目前使用自行安裝的 AdGuard Home，請在原本的地方管理它的執行與更新")

// Control 變更開關、自動更新，或要求立即更新。
func (c *Client) Control(ctx context.Context, ch adguard.Change) error {
	m := c.managed
	if m == nil {
		return errExternal
	}
	if ch.Enabled != nil && *ch.Enabled { // 一開始就用正確的位址啟動
		l := m.scope().Listen
		ch.Listen = &l
	}
	st, err := m.link.Change(ctx, ch)
	if err := m.remember(st, err); err != nil {
		return unavailable(err)
	}
	c.wake()
	return nil
}
