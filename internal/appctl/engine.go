package appctl

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// rule 是編譯後的規則。
type rule struct {
	name    string
	block   bool
	src     []netip.Prefix
	apps    Set
	domains map[string][]string // 網域對應的路徑開頭；空字串代表整個網站
}

// Compiled 是編譯完成、可以直接套用的規則。
type Compiled struct {
	rules     []rule
	allowQUIC bool
}

// Compile 檢查並編譯規則；引用不存在的應用時回傳錯誤。
func Compile(p policy.AppPolicy) (*Compiled, error) {
	c := &Compiled{allowQUIC: p.AllowQUIC}
	for i, r := range p.Rules {
		if !r.Enabled {
			continue
		}
		set, err := NewSet(r.Apps)
		if err != nil {
			return nil, fmt.Errorf("應用規則第 %d 條：%w", i+1, err)
		}
		x := rule{name: r.Name, block: r.Action == "drop", src: r.Src, apps: set, domains: map[string][]string{}}
		if x.name == "" {
			x.name = fmt.Sprintf("第 %d 條", i+1)
		}
		for _, d := range r.Domains {
			host, prefix, _ := strings.Cut(d, "/")
			if prefix != "" {
				prefix = "/" + prefix
			}
			x.domains[host] = append(x.domains[host], prefix)
		}
		c.rules = append(c.rules, x)
	}
	return c, nil
}

// matchDomain 判斷主機與路徑是否符合規則的網域條件；含子網域。
func (r *rule) matchDomain(host, p string) bool {
	if len(r.domains) == 0 || host == "" {
		return false
	}
	for h := host; ; {
		for _, prefix := range r.domains[h] {
			if prefix == "" || p != "" && underPath(p, prefix) {
				return true
			}
		}
		_, rest, ok := strings.Cut(h, ".")
		if !ok {
			return false
		}
		h = rest
	}
}

// underPath 判斷路徑是否位於 prefix 之下。先整理路徑，避免用 //、/./ 或大小寫繞過。
func underPath(p, prefix string) bool {
	p, prefix = strings.ToLower(path.Clean("/"+p)), strings.ToLower(path.Clean(prefix))
	return p == prefix || strings.HasPrefix(p, strings.TrimSuffix(prefix, "/")+"/")
}

// Decision 是對一條連線的判定。
type Decision struct {
	app   int16
	Block bool
	Rule  string // 決定結果的規則；沒有符合任何規則時為空
}

// App 回傳辨識出的應用。
func (d Decision) App() App { return apps[d.app] }

// Flow 是一筆連線紀錄，供管理介面查詢。
type Flow struct {
	Time   time.Time  `json:"time"`
	Src    netip.Addr `json:"src"`
	Dst    netip.Addr `json:"dst"`
	Port   uint16     `json:"port"`
	App    string     `json:"app"`
	Host   string     `json:"host"`
	Rule   string     `json:"rule"`
	Block  bool       `json:"blocked"`
	Opened bool       `json:"decrypted"` // 是否由 SSL 解密檢查得知
}

// Usage 是一個應用的累計連線數。
type Usage struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Category string    `json:"category"`
	Conns    uint64    `json:"conns"`
	Blocked  uint64    `json:"blocked"`
	Last     time.Time `json:"last"`
}

// counter 是單一應用的計數。
type counter struct {
	conns, blocked atomic.Uint64
	last           atomic.Int64
}

const (
	recentFlows = 500
	noticeEvery = 10 * time.Minute // 同一來源、同一應用被封鎖時，多久提醒一次
	maxNotices  = 4096
)

// noticeKey 用來避免重複提醒。
type noticeKey struct {
	src netip.Addr
	app int16
}

// Engine 是應用程式控制的判定核心，封包佇列與 SSL 解密模組共用同一份規則。
type Engine struct {
	events  *core.Events
	observe atomic.Pointer[func(Identified)]
	catalog atomic.Pointer[Catalog]
	rules   atomic.Pointer[Compiled] // 為 nil 代表未啟用
	count   []counter

	dns       atomic.Pointer[dnsGuard]            // 強制 DNS；為 nil 代表未啟用
	resolvers atomic.Pointer[map[string]struct{}] // 名單中的外部加密 DNS 網域

	mu      sync.Mutex
	flows   []Flow
	next    int
	notices map[noticeKey]time.Time
}

// NewEngine 建立引擎並載入內附的應用特徵。
func NewEngine(ev *core.Events) (*Engine, error) {
	c, err := Builtin()
	if err != nil {
		return nil, err
	}
	e := &Engine{events: ev, count: make([]counter, len(apps)), notices: map[noticeKey]time.Time{}}
	e.catalog.Store(c)
	return e, nil
}

// SetRules 換上新規則；nil 代表停用。只影響之後的新連線。
func (e *Engine) SetRules(c *Compiled) { e.rules.Store(c) }

// Active 回報目前是否正在辨識連線。
func (e *Engine) Active() bool { return e.rules.Load() != nil }

// Matcher 判斷連線是否屬於指定的應用或網域，供選路等其他功能使用。
type Matcher struct{ r rule }

// NewMatcher 檢查應用代號並建立比對條件；網域包含子網域。
func NewMatcher(ids, domains []string) (*Matcher, error) {
	set, err := NewSet(ids)
	if err != nil {
		return nil, err
	}
	if err := policy.CheckDomains(domains); err != nil {
		return nil, err
	}
	m := &Matcher{rule{apps: set, domains: map[string][]string{}}}
	for _, d := range domains {
		m.r.domains[d] = []string{""}
	}
	return m, nil
}

// Identified 是一條已辨識且放行的連線。
type Identified struct {
	Dst         netip.AddrPort
	UDP         bool
	host        string
	site, proto int16
}

// Is 判斷這條連線是否符合條件。
func (i Identified) Is(m *Matcher) bool {
	return m.r.apps.Has(i.site) || m.r.apps.Has(i.proto) || m.r.matchDomain(i.host, "")
}

// Observe 登記辨識完成時的通知；nil 代表取消。fn 在封包處理路徑上執行，必須很快返回。
func (e *Engine) Observe(fn func(Identified)) {
	if fn == nil {
		e.observe.Store(nil)
		return
	}
	e.observe.Store(&fn)
}

// notify 通知已辨識的連線。
func (e *Engine) notify(dst netip.AddrPort, udp bool, r Result) {
	if fn := e.observe.Load(); fn != nil {
		site, proto := e.Identify(r)
		(*fn)(Identified{Dst: dst, UDP: udp, host: r.Host, site: site, proto: proto})
	}
}

// Update 以下載的資料更新應用特徵，回傳網域筆數。資料不完整時沿用現有內容。
func (e *Engine) Update(b []byte) (int, error) {
	c, err := NewCatalog(b)
	if err != nil {
		return 0, err
	}
	e.catalog.Store(c)
	return c.domains, nil
}

// Domains 回傳目前的網域筆數。
func (e *Engine) Domains() int { return e.catalog.Load().domains }

// Identify 找出應用：網域有對應的服務時以服務為準，否則以協定為準。
func (e *Engine) Identify(r Result) (site, proto int16) {
	proto, ok := appIndex[r.Proto]
	if !ok {
		proto = appIndex[appUnknown]
	}
	if r.Host != "" {
		if i, ok := e.catalog.Load().Lookup(r.Host); ok {
			return i, proto
		}
	}
	return proto, proto
}

// Decide 依規則由上往下判定，先符合的先生效；沒有符合時放行。
func (e *Engine) Decide(src netip.Addr, r Result) Decision {
	site, proto := e.Identify(r)
	d := Decision{app: site}
	c := e.rules.Load()
	if c == nil {
		return d
	}
	if proto == appIndex[appQUIC] && !c.allowQUIC {
		d.Block, d.Rule = true, "封鎖 QUIC"
		return d
	}
	for i := range c.rules {
		x := &c.rules[i]
		if len(x.src) > 0 && !slices.ContainsFunc(x.src, func(p netip.Prefix) bool { return p.Contains(src) }) {
			continue
		}
		if x.apps.Has(site) || x.apps.Has(proto) || x.matchDomain(r.Host, r.Path) {
			d.Block, d.Rule = x.block, x.name
			return d
		}
	}
	return d
}

// Record 更新統計與最近連線；被封鎖時提醒操作人員。
func (e *Engine) Record(src netip.Addr, dst netip.AddrPort, r Result, d Decision, opened bool) {
	now := time.Now()
	c := &e.count[d.app]
	c.conns.Add(1)
	c.last.Store(now.Unix())
	if d.Block {
		c.blocked.Add(1)
	}
	f := Flow{Time: now, Src: src, Dst: dst.Addr(), Port: dst.Port(), App: apps[d.app].Name, Host: r.Host, Rule: d.Rule, Block: d.Block, Opened: opened}
	e.mu.Lock()
	if len(e.flows) < recentFlows {
		e.flows = append(e.flows, f)
	} else {
		e.flows[e.next] = f
	}
	e.next = (e.next + 1) % recentFlows
	notify := false
	if d.Block {
		k := noticeKey{src, d.app}
		if now.Sub(e.notices[k]) > noticeEvery {
			if len(e.notices) >= maxNotices {
				clear(e.notices)
			}
			e.notices[k] = now
			notify = true
		}
	}
	e.mu.Unlock()
	if notify {
		target := r.Host
		if target == "" {
			target = dst.String()
		}
		e.events.Add("info", "app", "封鎖 %s 使用 %s（%s），規則：%s", src, apps[d.app].Name, target, d.Rule)
	}
}

// Recent 由新到舊回傳最近的連線。
func (e *Engine) Recent() []Flow {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := len(e.flows)
	out := make([]Flow, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, e.flows[(e.next-i+recentFlows)%recentFlows])
	}
	return out
}

// Usage 回傳各應用的使用量，由多到少。
func (e *Engine) Usage() []Usage {
	out := []Usage{}
	for i := range e.count {
		c := &e.count[i]
		if n := c.conns.Load(); n > 0 {
			out = append(out, Usage{apps[i].ID, apps[i].Name, apps[i].Category, n, c.blocked.Load(), time.Unix(c.last.Load(), 0)})
		}
	}
	slices.SortFunc(out, func(a, b Usage) int { return cmp.Or(cmp.Compare(b.Conns, a.Conns), strings.Compare(a.ID, b.ID)) })
	return out
}

// Apps 回傳應用目錄，供介面建立選單。
func Apps() []App { return apps }

// Module 把引擎接到核心的封包佇列。
type Module struct {
	engine  *Engine
	backend platform.Backend
}

// NewModule 建立應用程式控制模組。
func NewModule(e *Engine, b platform.Backend) *Module { return &Module{e, b} }

// Name 回傳模組名稱。
func (m *Module) Name() string { return "應用程式控制" }

// Run 處理核心送來的封包直到 ctx 結束。
func (m *Module) Run(ctx context.Context) error {
	return m.backend.Queue(ctx, func() func(platform.QueuedPacket) platform.Verdict {
		t := newTracker(m.engine)
		return func(q platform.QueuedPacket) (v platform.Verdict) {
			defer func() {
				if r := recover(); r != nil { // 單一封包的錯誤只影響那條連線，不讓整個防護停擺
					slog.Error("辨識封包時發生未預期錯誤", "panic", r)
					v = platform.VerdictBlock
				}
			}()
			return t.handle(q)
		}
	})
}
