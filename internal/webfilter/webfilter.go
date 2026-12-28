// Package webfilter 是網站過濾閘道：反向代理加上 Coraza WAF 與 OWASP CRS 規則。
package webfilter

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	corazahttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
	"golang.org/x/crypto/acme"
	"golang.org/x/net/netutil"

	"scrubd/internal/certstore"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/feed"
	"scrubd/internal/platform"
	"scrubd/internal/scrub"
)

// Stats 是網站過濾的累計數字。
type Stats struct {
	Requests uint64   `json:"requests"`
	Denied   uint64   `json:"denied"`  // 來源已被封鎖，或不在允許的來源內
	Limited  uint64   `json:"limited"` // 超過請求速率
	Matched  uint64   `json:"matched"` // 被 WAF 判定為攻擊
	Bot      BotStats `json:"bot"`
}

// site 是執行中的網站。
type site struct {
	Site
	proxy   http.Handler
	handler http.Handler // 經過 WAF 再交給 proxy；模式為 off 時就是 proxy
	limit   *limiter     // 沒有自訂時與其他網站共用
	limits  []*limiter   // 與 Limits 對應
	maxBody int64
	matched atomic.Uint64
	bots    botCount
	surge   surge
}

// table 是一組可以整批替換的執行狀態，更換時不中斷進行中的請求。
type table struct {
	sites  []*site
	byHost map[string]*site
	wafs   map[string]coraza.WAF // 以規則內容為鍵，設定相同的網站共用一份
}

// Filter 是網站過濾模組。
type Filter struct {
	cfg      config.WebFilter
	guard    *scrub.Guard
	events   *core.Events
	limit    *limiter
	certs    Certs
	files    *certstore.Store // 手動上傳的憑證
	static   *tls.Certificate // 設定檔指定的憑證
	secure   atomic.Bool      // 是否使用 HTTPS；開啟後直到重新啟動都不會關閉
	switched chan struct{}    // 通知服務改用 HTTPS
	log      *attackLog
	bots     *botGuard
	file     string

	table atomic.Pointer[table]

	mu      sync.Mutex // 保護以下欄位，並確保同時只有一個人在更換設定
	saved   saved
	bundle  *feed.Bundle
	proxies map[proxyKey]http.Handler // 後端不變時沿用連線池

	requests, denied, limited, matched atomic.Uint64
}

// New 建立網站過濾模組並載入規則；規則有誤時直接失敗。certs 為 nil 代表沒有啟用自動憑證。
func New(cfg config.WebFilter, dataDir string, certs Certs, g *scrub.Guard, ev *core.Events, b *feed.Bundle) (*Filter, error) {
	f := &Filter{cfg: cfg, guard: g, events: ev, certs: certs, limit: newLimiter(cfg.RatePerSec, cfg.RateBurst),
		file: filepath.Join(dataDir, "web.json"), bundle: b, proxies: map[proxyKey]http.Handler{}, switched: make(chan struct{}, 1)}
	var err error
	if f.files, err = certstore.Open(filepath.Join(dataDir, "certs"), ev); err != nil {
		return nil, err
	}
	if cfg.TLSCert != "" {
		c, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, err
		}
		f.static = &c
	}
	f.secure.Store(f.static != nil || certs != nil)
	if f.log, err = openLog(filepath.Join(dataDir, "web-attacks.jsonl")); err != nil {
		return nil, err
	}
	if f.bots, err = newBotGuard(filepath.Join(dataDir, "bot.key")); err != nil {
		return nil, err
	}
	if f.saved, err = loadSites(f.file, cfg); err != nil {
		return nil, err
	}
	f.warnConfig()
	t, err := f.build(f.saved.Sites, b)
	if err != nil {
		return nil, err
	}
	f.swap(t)
	select { // 還沒開始服務，不需要切換
	case <-f.switched:
	default:
	}
	return f, nil
}

// warnConfig 提醒設定檔裡沒有作用的內容，避免以為修改已經生效。
func (f *Filter) warnConfig() {
	known := map[string]bool{}
	for _, s := range f.saved.Sites {
		for _, h := range s.Hosts {
			known[h] = true
		}
		for h, c := range s.Certs {
			if c.Source == SourceACME && f.certs == nil {
				f.events.Add("warn", "web", "%s 設定了自動憑證，但自動憑證沒有啟用", h)
			}
			if c.Source == SourceFile && f.files.Get(c.ID) == nil {
				f.events.Add("alert", "web", "%s 使用的上傳憑證無法讀取，請重新上傳並選擇", h)
			}
		}
	}
	for _, s := range f.cfg.Sites {
		for _, h := range s.Hosts {
			if !known[h] {
				f.events.Add("warn", "web", "設定檔的 web_filter.sites 只在第一次啟動時匯入；%s 沒有生效，請改在管理介面新增", h)
			}
		}
	}
}

// proxyKey 決定哪些網站可以共用同一組後端連線。
type proxyKey struct {
	upstream   string
	skipVerify bool
}

// newProxy 建立指向後端的反向代理。
func newProxy(u *url.URL, skipVerify bool) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.Out.Host = r.In.Host
			// Rewrite 會先清掉用戶自帶的 X-Forwarded-*，這裡重新填入可信的值。
			r.SetXForwarded()
			// 部分框架會用這些標頭取代網址，可能被拿來繞過路徑限制；X-Real-IP 則會偽造來源。
			for _, h := range []string{"X-Original-URL", "X-Rewrite-URL", "X-Real-IP"} {
				r.Out.Header.Del(h)
			}
		},
		ModifyResponse: func(r *http.Response) error {
			if i := infoOf(r.Request.Context()); i != nil && i.site.HSTS && r.Request.Header.Get("X-Forwarded-Proto") == "https" {
				r.Header.Set("Strict-Transport-Security", "max-age=31536000")
			}
			return nil
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			MaxIdleConns:          1000,
			MaxIdleConnsPerHost:   200,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
			DisableCompression:    true,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: skipVerify}, // 只有管理者明確選擇時才略過驗證
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				slog.Warn("後端連線失敗", "host", r.Host, "err", err)
			}
			http.Error(w, "後端暫時無法服務", http.StatusBadGateway)
		},
	}
}

// exceptionID 是例外規則的起始編號，避開 CRS 與 CVE 規則包使用的範圍。
const exceptionID = 2_000_000

// directives 組出某個網站的完整 WAF 規則。寫入的使用者內容都已在 validate 限制格式。
func (f *Filter) directives(s Site, b *feed.Bundle) string {
	engine := "DetectionOnly"
	if s.Mode == ModeBlock {
		engine = "On"
	}
	var ex strings.Builder
	for i, e := range s.Exceptions {
		// 路徑含有 .. 或特殊寫法時不給例外，否則攻擊者可以借用例外的路徑去攻擊其他頁面。
		fmt.Fprintf(&ex, "SecRule REQUEST_URI_RAW \"!@rx (?i)^[^?]*(?:\\.\\.|//|\\x5c|;|%%(?:2e|2f|5c|25|3b))|^[^/]\" \"id:%d,phase:1,pass,t:none,nolog,chain\"\n", exceptionID+i)
		fmt.Fprintf(&ex, "SecRule REQUEST_FILENAME \"@beginsWith %s\" \"t:none", e.Path)
		for _, id := range e.Rules {
			if e.Target == "" {
				fmt.Fprintf(&ex, ",ctl:ruleRemoveById=%d", id)
			} else {
				fmt.Fprintf(&ex, ",ctl:ruleRemoveTargetById=%d;%s", id, e.Target)
			}
		}
		ex.WriteString("\"\n")
	}
	return fmt.Sprintf(`Include @coraza.conf-recommended
SecRuleEngine %s
SecRequestBodyLimit %d
SecRequestBodyInMemoryLimit 131072
SecResponseBodyAccess Off
SecAuditEngine Off
%s%s
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
Include @owasp_crs/*.conf
`, engine, f.maxBody(s), ex.String(), b.Directives(), s.Paranoia)
}

// maxBody 是網站允許的請求大小。
func (f *Filter) maxBody(s Site) int64 {
	if s.MaxBodyMB > 0 {
		return int64(s.MaxBodyMB) << 20
	}
	return int64(f.cfg.MaxBodyMB) << 20
}

// build 依網站清單建立執行狀態；任何一個網站有問題就整批失敗。呼叫者必須持有鎖或確定沒有其他人使用。
func (f *Filter) build(sites []Site, b *feed.Bundle) (*table, error) {
	t := &table{byHost: map[string]*site{}, wafs: map[string]coraza.WAF{}}
	old := f.table.Load()
	keep := map[proxyKey]http.Handler{}
	fail := func(s Site, err error) (*table, error) {
		t.close(old)
		return nil, fmt.Errorf("網站「%s」：%w", s.Name, err)
	}
	for _, s := range sites {
		if !s.Enabled {
			continue
		}
		u, err := url.Parse(s.Upstream)
		if err != nil {
			return fail(s, err)
		}
		k := proxyKey{s.Upstream, s.SkipVerify}
		if keep[k] == nil {
			if keep[k] = f.proxies[k]; keep[k] == nil {
				keep[k] = newProxy(u, s.SkipVerify)
			}
		}
		x := &site{Site: s, proxy: keep[k], limit: f.limit, maxBody: f.maxBody(s)}
		if s.RatePerSec > 0 {
			x.limit = newLimiter(s.RatePerSec, max(1, s.RatePerSec*4))
		}
		for _, l := range s.Limits {
			x.limits = append(x.limits, newLimiter(float64(l.PerMinute)/60, float64(l.PerMinute)))
		}
		x.handler = x.proxy
		if s.Mode != ModeOff {
			rules := f.directives(s, b)
			waf := t.wafs[rules]
			if waf == nil && old != nil {
				waf = old.wafs[rules]
			}
			if waf == nil {
				if waf, err = coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(rules)); err != nil {
					return fail(s, err)
				}
			}
			t.wafs[rules] = waf
			x.handler = corazahttp.WrapHandler(observedWAF{waf, f}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				infoOf(r.Context()).passed = true
				x.proxy.ServeHTTP(w, r)
			}))
		}
		t.sites = append(t.sites, x)
		for _, h := range s.Hosts {
			t.byHost[h] = x
		}
	}
	f.proxies = keep
	return t, nil
}

// close 釋放 except 沒有使用的 WAF；處理中的請求不受影響。
func (t *table) close(except *table) {
	for k, w := range t.wafs {
		if except != nil && except.wafs[k] == w {
			continue
		}
		if c, ok := w.(experimental.WAFCloser); ok {
			c.Close()
		}
	}
}

// swap 換上新的執行狀態，並更新需要憑證的網域。
func (f *Filter) swap(t *table) {
	if old := f.table.Swap(t); old != nil {
		old.close(t)
	}
	hosts := map[string]string{}
	for _, s := range t.sites {
		for h, c := range s.Certs {
			if c.Source == SourceACME {
				hosts[h] = c.ID
			} else if !f.secure.Swap(true) { // 第一次選用上傳的憑證，服務改用 HTTPS
				f.switched <- struct{}{}
			}
		}
	}
	if f.certs != nil {
		f.certs.SetHosts("網站", hosts)
	}
}

// Reload 換上新的 CVE 規則包；編譯失敗時保留現有規則。
func (f *Filter) Reload(b *feed.Bundle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, err := f.build(f.saved.Sites, b)
	if err != nil {
		return err
	}
	f.bundle = b
	f.swap(t)
	return nil
}

// ErrStale 代表設定已被其他人修改。
var ErrStale = errors.New("網站設定剛被其他人修改過，請重新整理後再試")

// SetSites 儲存並套用整份網站清單。rev 必須與目前版本相同。
func (f *Filter) SetSites(rev int, sites []Site) error {
	for i := range sites {
		sites[i] = sites[i].upgrade()
	}
	if err := validateSites(sites); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if rev != f.saved.Rev {
		return ErrStale
	}
	if err := f.checkCerts(sites); err != nil {
		return err
	}
	t, err := f.build(sites, f.bundle)
	if err != nil {
		return err
	}
	if sites == nil {
		sites = []Site{} // 介面需要清單，不可為 null
	}
	x := saved{Rev: rev + 1, Sites: sites}
	if err := writeSites(f.file, x); err != nil {
		t.close(f.table.Load())
		return err
	}
	f.saved = x
	f.swap(t)
	return nil
}

// Sites 回傳目前的網站清單與版本。
func (f *Filter) Sites() (int, []Site) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.saved.Rev, f.saved.Sites
}

// SiteStat 是單一網站的執行資訊。
type SiteStat struct {
	Name    string   `json:"name"`
	Matched uint64   `json:"matched"` // 上次修改設定以來判定的攻擊數
	Bot     BotStats `json:"bot"`
	Surge   bool     `json:"surge"` // 流量突增，暫時驗證所有訪客
}

// SiteStats 列出啟用中網站的統計。
func (f *Filter) SiteStats() []SiteStat {
	out := []SiteStat{}
	for _, s := range f.table.Load().sites {
		out = append(out, SiteStat{s.Name, s.matched.Load(), s.bots.stats(), s.surge.active()})
	}
	return out
}

// Attacks 回傳最近的攻擊紀錄，以及來不及記錄的筆數。
func (f *Filter) Attacks() ([]Entry, uint64) { return f.log.list(), f.log.dropped.Load() }

// Info 是介面需要的固定設定。
type Info struct {
	Listen     string  `json:"listen"`
	TLS        bool    `json:"tls"`
	Static     bool    `json:"static"` // 設定檔是否指定了憑證
	MaxBodyMB  int     `json:"max_body_mb"`
	RatePerSec float64 `json:"rate_per_sec"`
}

// Info 回傳固定設定。
func (f *Filter) Info() Info {
	return Info{f.cfg.Listen, f.useTLS(), f.static != nil, f.cfg.MaxBodyMB, f.cfg.RatePerSec}
}

// observedWAF 讓每個請求結束時都會檢查觸發了哪些規則。
type observedWAF struct {
	coraza.WAF
	f *Filter
}

// NewTransactionWithOptions 建立會回報結果的檢查作業；沿用請求編號，讓阻擋頁面與紀錄一致。
func (w observedWAF) NewTransactionWithOptions(o experimental.Options) types.Transaction {
	i := infoOf(o.Context)
	o.ID = i.id
	return observedTx{w.WAF.(experimental.WAFWithOptions).NewTransactionWithOptions(o), w.f, i, infoRequest(o.Context)}
}

type requestKey struct{}

// infoRequest 取出原始請求，供紀錄使用。
func infoRequest(ctx context.Context) *http.Request {
	r, _ := ctx.Value(requestKey{}).(*http.Request)
	return r
}

// observedTx 是單一請求的檢查作業。
type observedTx struct {
	types.Transaction
	f    *Filter
	info *reqInfo
	req  *http.Request
}

// ProcessLogging 在請求結束時由 WAF 呼叫，整理這次的判定結果。
func (t observedTx) ProcessLogging() {
	t.Transaction.ProcessLogging()
	t.f.review(t.info, t.req, t.MatchedRules(), t.IsInterrupted())
}

// anomalyRule 是 CRS 在總分達到門檻時觸發的規則編號。
const anomalyRule = 949110

// review 判斷這次請求是否為攻擊；是的話寫入紀錄，阻擋模式下另外通報來源。
func (f *Filter) review(i *reqInfo, r *http.Request, rules []types.MatchedRule, interrupted bool) {
	attack, scored, custom := interrupted, false, false
	var hits []Hit
	for _, m := range rules {
		id := m.Rule().ID()
		isCustom := id >= 1_000_000 && id < 2_000_000 // CVE 規則包
		if id == anomalyRule || isCustom {
			attack = true
		}
		scored = scored || id == anomalyRule
		custom = custom || isCustom
		// 200000 開頭是引擎本身對畸形請求的檢查；其餘計分規則不必列出。
		if len(hits) >= 10 || !isCustom && !(id >= 200_000 && id < 201_000) && !ruleAllowed(id) || m.Message() == "" {
			continue
		}
		h := Hit{ID: id, Msg: clip(m.Message(), 200)}
		if ds := m.MatchedDatas(); len(ds) > 0 {
			h.Target = ds[0].Variable().Name()
			if k := ds[0].Key(); k != "" {
				h.Target += ":" + clip(k, 100)
			}
			if h.Data = clip(ds[0].Value(), 160); sensitive(h.Target) {
				h.Data = "（已遮蔽）"
			}
		}
		hits = append(hits, h)
	}
	if !attack {
		return
	}
	f.matched.Add(1)
	i.site.matched.Add(1)
	f.record(i, r, interrupted, "waf", hits)
	first := "請求格式異常"
	if len(hits) > 0 {
		first = fmt.Sprintf("規則 %d", hits[0].ID)
	}
	detail := fmt.Sprintf("%s，路徑 %q", first, clip(r.URL.Path, 200))
	verb := "判定為攻擊，僅記錄"
	if interrupted {
		verb = "判定為攻擊並阻擋"
	}
	f.events.Add("warn", "web", "%s 對「%s」的請求%s：%s", i.src, i.site.Name, verb, detail)
	inc := core.Incident{Kind: core.KindWAF, Blocked: interrupted, Text: detail}
	if len(hits) > 0 {
		inc.Rule, inc.RuleName = strconv.Itoa(hits[0].ID), hits[0].Msg
	}
	f.incident(i, inc)
	// 觀察模式不可影響訪客，因此不通報來源，否則誤判仍會累積成封鎖。
	// 單純的格式錯誤可能來自有問題的正常程式，也不通報。
	if i.site.Mode != ModeBlock || !custom && !scored {
		return
	}
	weight := 25.0
	if custom {
		weight = 50
	}
	f.guard.Report(context.Background(), scrub.Signal{Source: i.src, Origin: "web", Kind: "waf", Weight: weight, Detail: detail})
}

// incident 送出結構化事件，補上來源與網站。
func (f *Filter) incident(i *reqInfo, inc core.Incident) {
	inc.Module, inc.Source, inc.Target = "web", platform.SourceOf(i.src), i.site.Name
	f.events.Incident(inc)
}

// record 寫入一筆攻擊紀錄。
func (f *Filter) record(i *reqInfo, r *http.Request, blocked bool, kind string, hits []Hit) {
	action := "detected"
	if blocked {
		action = "blocked"
	}
	f.log.add(Entry{Time: time.Now(), ID: i.id, Site: i.site.Name, Host: clip(r.Host, 200), Source: i.src.String(), Method: clip(r.Method, 20),
		URI: clip(maskQuery(i.uri), 400), Agent: clip(r.UserAgent(), 200), Action: action, Kind: kind, Hits: hits})
}

// clientAddr 判定真正的用戶位址。只有連線來自受信任的代理時才採信 X-Forwarded-For，
// 並由右往左略過受信任的代理，避免用戶自行偽造。
func (f *Filter) clientAddr(r *http.Request) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	addr := ap.Addr().Unmap().WithZone("")
	trusted := func(a netip.Addr) bool {
		return slices.ContainsFunc(f.cfg.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	if !trusted(addr) {
		return addr, nil
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, h := range slices.Backward(hops) {
		a, err := netip.ParseAddr(strings.TrimSpace(h))
		if err != nil {
			break
		}
		addr = a.Unmap().WithZone("")
		if !trusted(addr) {
			break
		}
	}
	return addr, nil
}

// ServeHTTP 依成本由低到高檢查：封鎖名單、網域、請求速率、機器人驗證，最後才交給 WAF。
func (f *Filter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	src, err := f.clientAddr(r)
	if err != nil {
		http.Error(w, "無法識別來源", http.StatusBadRequest)
		return
	}
	if f.guard.Denied(src) {
		f.denied.Add(1)
		w.Header().Set("Connection", "close")
		http.Error(w, "拒絕存取", http.StatusForbidden)
		return
	}
	x := f.site(r)
	if x == nil {
		http.Error(w, "沒有這個網站", http.StatusMisdirectedRequest)
		return
	}
	info := &reqInfo{id: rand.Text()[:16], site: x, src: src, uri: r.URL.RequestURI()}
	if !f.admit(w, r, info) || !f.screen(w, r, info) {
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), infoKey{}, info))
	r = r.WithContext(context.WithValue(r.Context(), requestKey{}, r))
	r.RemoteAddr = netip.AddrPortFrom(src, 0).String() // 讓 WAF 與後端看到同一個真實來源
	if x.Mode == ModeOff {
		info.passed = true
		r.Body = http.MaxBytesReader(w, r.Body, x.maxBody)
	}
	x.handler.ServeHTTP(newWriter(w, info), r)
}

// admit 檢查請求頻率與路徑的存取限制；不放行時已寫入回應。
func (f *Filter) admit(w http.ResponseWriter, r *http.Request, i *reqInfo) bool {
	x, now, from := i.site, time.Now(), platform.SourceOf(i.src)
	fast := !x.limit.allow(from, now)
	if len(x.Access)+len(x.Limits) > 0 && !fast {
		forms := pathForms(r.URL.EscapedPath())
		for _, a := range x.Access {
			if underPath(forms, a.Path) && !slices.ContainsFunc(a.Allow, func(p netip.Prefix) bool { return p.Contains(i.src) }) {
				f.denied.Add(1)
				f.record(i, r, true, "access", nil)
				f.incident(i, core.Incident{Kind: core.KindAccess, Blocked: true})
				blockPage(w, http.StatusForbidden, i.id)
				return false
			}
		}
		for n, l := range x.Limits {
			if underPath(forms, l.Path) && !x.limits[n].allow(from, now) {
				fast = true
				break
			}
		}
	}
	if !fast {
		return true
	}
	f.limited.Add(1)
	f.incident(i, core.Incident{Kind: core.KindHTTPRate, Blocked: true})
	f.guard.Report(r.Context(), scrub.Signal{Source: i.src, Origin: "web", Kind: "http_rate", Weight: 2, Detail: "請求過於頻繁"})
	w.Header().Set("Retry-After", "5")
	http.Error(w, "請求過於頻繁", http.StatusTooManyRequests)
	return false
}

// site 依 Host 標頭找出對應的網站；找不到時回傳 nil。
func (f *Filter) site(r *http.Request) *site {
	return f.table.Load().byHost[hostOnly(r.Host)]
}

// ServePlain 處理由 HTTP 連接埠進來的請求：需要 HTTPS 的網站轉址，其餘照常檢查後轉送。
func (f *Filter) ServePlain(w http.ResponseWriter, r *http.Request) {
	x := f.site(r)
	if x == nil || !x.ForceHTTPS || !f.useTLS() {
		f.ServeHTTP(w, r)
		return
	}
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if _, port, err := net.SplitHostPort(f.cfg.Listen); err == nil && port != "443" && port != "https" {
		host = net.JoinHostPort(host, port)
	}
	w.Header().Set("Connection", "close")
	// host 已確認是設定過的網域，不會被利用來轉到其他網站。
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
}

// useTLS 判斷網站服務是否使用 HTTPS。
func (f *Filter) useTLS() bool { return f.secure.Load() }

// Name 回傳模組名稱。
func (f *Filter) Name() string { return "網站過濾" }

// Run 啟動網站服務直到 ctx 結束。執行期間改用 HTTPS 時會重新開始監聽。
func (f *Filter) Run(ctx context.Context) error {
	logged := make(chan struct{})
	lctx, lstop := context.WithCancel(context.Background()) // 服務停止後才停，最後的紀錄才不會遺失
	go func() { defer close(logged); f.log.run(lctx) }()
	defer func() { lstop(); <-logged }()
	rctx, rstop := context.WithCancel(ctx)
	defer rstop()
	go f.remind(rctx)
	for {
		if err := f.serve(ctx); err != nil || ctx.Err() != nil {
			return err
		}
		f.events.Add("info", "web", "網站服務已改用 HTTPS")
	}
}

// serve 執行一輪網站服務；ctx 結束或需要改用 HTTPS 時返回。
func (f *Filter) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ln, err := net.Listen("tcp", f.cfg.Listen)
	if err != nil {
		return err
	}
	ln = netutil.LimitListener(ln, f.cfg.MaxConns)
	srv := &http.Server{
		Handler:           f,
		ReadHeaderTimeout: 10 * time.Second, // 防 Slowloris
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: f.certificate, GetConfigForClient: noteHello, NextProtos: []string{"h2", "http/1.1"}},
		ConnContext:       withHello,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	if f.certs != nil {
		srv.TLSConfig.NextProtos = append(srv.TLSConfig.NextProtos, acme.ALPNProto) // 供 TLS-ALPN-01 驗證使用
	}
	secure := f.useTLS()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
		case <-f.switched:
		}
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			srv.Close()
		}
	}()
	if secure {
		err = srv.ServeTLS(helloListener{ln}, "", "")
	} else {
		err = srv.Serve(ln)
	}
	cancel()
	<-stopped // 等進行中的請求結束，紀錄才完整
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Stats 回傳累計數字。
func (f *Filter) Stats() Stats {
	return Stats{f.requests.Load(), f.denied.Load(), f.limited.Load(), f.matched.Load(), f.bots.stats()}
}

// CRSCoverage 找出 OWASP CRS 規則中明確提及的 CVE，供 CVE 頁面標示。
func CRSCoverage() (map[string]bool, error) {
	out := map[string]bool{}
	re := regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
	files, err := fs.Glob(coreruleset.FS, "@owasp_crs/*.conf")
	if err != nil {
		return nil, err
	}
	for _, name := range files {
		b, err := fs.ReadFile(coreruleset.FS, name)
		if err != nil {
			return nil, err
		}
		for _, c := range re.FindAllString(string(b), -1) {
			out[c] = true
		}
	}
	return out, nil
}
