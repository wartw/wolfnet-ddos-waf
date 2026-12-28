package webfilter

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/scrub"
)

// 機器人驗證的模式。
const (
	BotOff     = "off"
	BotObserve = "observe" // 只統計有多少請求會被要求驗證
	BotAuto    = "auto"    // 可疑的請求，或流量突增時才驗證
	BotAlways  = "always"  // 所有訪客都要先通過驗證
)

// Bot 是一個網站的機器人驗證設定。
type Bot struct {
	Mode          string         `json:"mode"`
	Level         int            `json:"level"`       // 1 到 3，越高運算越久
	TTLMinutes    int            `json:"ttl_minutes"` // 通過驗證後的有效時間
	Budget        int            `json:"budget"`      // 每次通過後可用的請求數，用完要重新運算
	SurgeRPS      int            `json:"surge_rps"`   // 未驗證的請求每秒超過這個數量時，暫時驗證所有訪客；0 代表不使用
	BlockAI       bool           `json:"block_ai"`    // 直接擋下自報身分的 AI 爬蟲
	AllowCrawlers bool           `json:"allow_crawlers"`
	Roaming       bool           `json:"roaming"` // 換了網路位址仍沿用通行憑證
	ExemptPaths   []string       `json:"exempt_paths"`
	ExemptSources []netip.Prefix `json:"exempt_sources"`
}

// botDefaults 是新網站與舊版設定採用的內容。
var botDefaults = Bot{Mode: BotOff, Level: 2, TTLMinutes: 60, Budget: 3000, SurgeRPS: 200, AllowCrawlers: true}

// validate 檢查設定。
func (b Bot) validate() error {
	if !slices.Contains([]string{BotOff, BotObserve, BotAuto, BotAlways}, b.Mode) {
		return errors.New("機器人驗證的模式不正確")
	}
	if powLevels[b.Level] == 0 {
		return errors.New("機器人驗證的運算難度必須介於 1 與 3")
	}
	if b.TTLMinutes < 5 || b.TTLMinutes > 7*24*60 {
		return errors.New("驗證的有效時間必須介於 5 分鐘與 7 天")
	}
	if b.Budget < 100 || b.Budget > 1e6 || b.SurgeRPS < 0 || b.SurgeRPS > 1e6 {
		return errors.New("每次驗證可用的請求數必須介於 100 與 1000000，流量門檻不可超過 1000000")
	}
	if len(b.ExemptPaths) > maxPerSite || len(b.ExemptSources) > 1000 {
		return errors.New("機器人驗證的例外過多")
	}
	for _, p := range b.ExemptPaths {
		if !pathRE.MatchString(p) {
			return fmt.Errorf("不需驗證的路徑 %q 不合法", p)
		}
	}
	if slices.ContainsFunc(b.ExemptSources, func(p netip.Prefix) bool { return !p.IsValid() }) {
		return errors.New("不需驗證的來源不合法")
	}
	return nil
}

const (
	botPrefix  = "/.scrubd/" // 驗證頁使用的路徑，只在啟用時由本系統處理
	passCookie = "scrubd_pass"

	surgeHold     = 10 * time.Minute // 流量突增後，持續驗證所有訪客的時間
	navPerMinute  = 30               // 未驗證的來源每分鐘開啟的頁面數，超過即視為可疑
	reqPerMinute  = 600
	unsolvedLimit = 60 // 十分鐘內收到驗證頁卻沒有完成的次數，超過後開始累積封鎖分數
	solvesPerStep = 20 // 同一來源每小時每通過這個次數，題目就加重一倍；一般家庭與公司很少達到
	verifyWait    = 3 * time.Second
)

//go:embed bot/bot.js
var botJS []byte

//go:embed bot/page.html
var botPage string

// botVersion 讓瀏覽器在程式更新後重新下載。
var botVersion = func() string { h := sha256.Sum256(botJS); return hex.EncodeToString(h[:6]) }()

// BotStats 是機器人驗證的累計數字。
type BotStats struct {
	Challenged uint64 `json:"challenged"` // 要求驗證的請求；觀察模式為「會被要求驗證」
	Passed     uint64 `json:"passed"`     // 完成驗證
	Failed     uint64 `json:"failed"`     // 答案錯誤或過期
	Blocked    uint64 `json:"blocked"`    // 確定為自動化瀏覽器，或自報身分的 AI 爬蟲
}

// botCount 是執行中的計數。
type botCount struct{ challenged, passed, failed, blocked atomic.Uint64 }

// stats 讀出目前的數字。
func (c *botCount) stats() BotStats {
	return BotStats{c.challenged.Load(), c.passed.Load(), c.failed.Load(), c.blocked.Load()}
}

// botGuard 是所有網站共用的驗證狀態，修改網站設定時不會清除。
type botGuard struct {
	signer
	crawlers *verifier
	slots    chan struct{} // 同時驗算答案的數量，其餘處理器時間留給一般請求

	used     *ledger // 已交卷的題目，每題只能用一次
	spent    *ledger // 每張通行憑證用掉的請求數
	solves   *ledger // 各來源一小時內通過的次數
	unsolved *ledger // 各來源收到卻沒有完成的次數
	navs     *ledger // 未驗證來源每分鐘開啟的頁面
	reqs     *ledger // 未驗證來源每分鐘的所有請求
	noted    *ledger // 已寫入攻擊紀錄的來源，避免同一來源洗掉其他紀錄

	botCount
}

// newBotGuard 建立共用狀態。
func newBotGuard(keyFile string) (*botGuard, error) {
	s, err := openSigner(keyFile)
	if err != nil {
		return nil, err
	}
	// 憑證到期後仍有寬限期，因此用量至少要記到最長有效時間的兩倍。
	return &botGuard{signer: s, crawlers: newVerifier(), slots: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)),
		used: newLedger(challengeTTL), spent: newLedger(2 * 7 * 24 * time.Hour), solves: newLedger(time.Hour), unsolved: newLedger(10 * time.Minute),
		navs: newLedger(time.Minute), reqs: newLedger(time.Minute), noted: newLedger(time.Minute)}, nil
}

// surge 偵測單一網站的流量突增。
type surge struct {
	mu    sync.Mutex
	sec   int64
	n     int
	until time.Time
}

// add 計入一個未驗證的請求，回傳目前是否處於突增狀態，以及是否剛剛開始。
func (s *surge) add(limit int, now time.Time) (active, started bool) {
	if limit == 0 {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := now.Unix(); t != s.sec {
		s.sec, s.n = t, 0
	}
	s.n++
	active = now.Before(s.until)
	if s.n > limit {
		started = !active
		active, s.until = true, now.Add(surgeHold)
	}
	return active, started
}

// active 回傳是否處於突增狀態。
func (s *surge) active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.until)
}

// pass 是通行憑證的內容，簽章後放在 Cookie。
type pass struct {
	ID     string `json:"i"`
	Host   string `json:"h"`
	Source string `json:"s"`
	Agent  string `json:"a"`
	Expire int64  `json:"e"`
}

// isNavigation 判斷是否為開啟頁面；只有這種請求才能顯示驗證頁。
func isNavigation(r *http.Request) bool {
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// agentHash 縮短瀏覽器名稱，供綁定使用。
func agentHash(ua string) string {
	h := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(h[:8])
}

// hostOnly 去掉連接埠並轉成小寫。
func hostOnly(host string) string {
	host = strings.ToLower(host)
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	return strings.TrimSuffix(host, ".")
}

// cookieName 依位址種類使用不同名稱；同一台裝置常在 IPv4 與 IPv6 之間切換，分開存放才不會互相覆蓋。
func cookieName(src netip.Addr) string {
	if src.Unmap().Is4() {
		return passCookie + "4"
	}
	return passCookie + "6"
}

// stripPass 移除通行憑證，不讓後端網站看到，也避免 WAF 誤判它的內容。
func stripPass(r *http.Request) {
	lines := r.Header["Cookie"]
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, passCookie) }) {
		return
	}
	var keep []string
	for _, l := range lines {
		var parts []string
		for c := range strings.SplitSeq(l, ";") {
			if c = strings.TrimSpace(c); c != "" && !strings.HasPrefix(c, passCookie) {
				parts = append(parts, c)
			}
		}
		if len(parts) > 0 {
			keep = append(keep, strings.Join(parts, "; "))
		}
	}
	if keep == nil {
		r.Header.Del("Cookie")
		return
	}
	r.Header["Cookie"] = keep
}

// screen 檢查請求是否需要機器人驗證；回傳 false 時已寫入回應。
func (f *Filter) screen(w http.ResponseWriter, r *http.Request, i *reqInfo) bool {
	x := i.site
	if x.Bot.Mode == BotOff {
		return true
	}
	enforce := x.Bot.Mode != BotObserve
	if enforce && strings.HasPrefix(r.URL.Path, botPrefix) {
		switch {
		case r.URL.Path == botPrefix+"bot.js" && r.Method == http.MethodGet:
			serveBotJS(w)
			return false
		case r.URL.Path == botPrefix+"verify" && r.Method == http.MethodPost:
			f.verify(w, r, i)
			return false
		}
	}
	now := time.Now()
	from := platform.SourceOf(i.src).String()
	held := f.checkPass(r, i, from, now)
	stripPass(r)
	if x.Bot.exempt(r, i.src) {
		return true
	}
	ua := r.UserAgent()
	if x.Bot.BlockAI && aiRE.MatchString(ua) {
		f.denyBot(w, r, i, "自報身分的 AI 爬蟲", enforce)
		return !enforce
	}
	if held {
		return true
	}
	var reasons []reason
	if domains := crawlerDomains(ua); domains != nil && x.Bot.AllowCrawlers {
		switch f.bots.crawlers.check(r.Context(), i.src, domains) {
		case genuine:
			return true
		case unknown:
			if enforce { // 503 會讓搜尋引擎稍後再試，不影響收錄
				w.Header().Set("Retry-After", "60")
				http.Error(w, "暫時無法確認搜尋引擎的身分，請稍後再試", http.StatusServiceUnavailable)
			}
			return !enforce
		}
		reasons = append(reasons, reason{100, "冒充搜尋引擎"})
	}
	direct := false
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		direct = ap.Addr().Unmap().WithZone("") == i.src
	}
	reasons = append(reasons, requestSignals(r, direct)...)
	nav, key := isNavigation(r), x.Name+"\x00"+from
	if nav && f.bots.navs.add(key, 1, now) > navPerMinute || f.bots.reqs.add(key, 1, now) > reqPerMinute {
		reasons = append(reasons, reason{suspicious, "短時間開啟大量頁面"})
	}
	if f.guard.Score(i.src) >= suspicious {
		reasons = append(reasons, reason{suspicious, "這個來源近期有其他可疑行為"})
	}
	busy, started := x.surge.add(x.Bot.SurgeRPS, now)
	if started {
		if enforce {
			f.events.Add("alert", "web", "「%s」流量突增，未來 %d 分鐘內所有訪客都要先通過機器人驗證", x.Name, int(surgeHold.Minutes()))
		} else {
			f.events.Add("warn", "web", "「%s」流量突增；機器人驗證目前為觀察，沒有採取動作", x.Name)
		}
	}
	bad := total(reasons) >= suspicious
	if !bad && !busy && x.Bot.Mode != BotAlways {
		return true
	}
	f.bots.challenged.Add(1)
	x.bots.challenged.Add(1)
	if !enforce {
		return true
	}
	if n := f.bots.unsolved.add(from, 1, now); n > unsolvedLimit {
		// 反覆索取頁面卻從不作答；交給跨模組計分，達到門檻後在防火牆擋下，不再耗用網站的資源。
		f.guard.Report(r.Context(), scrub.Signal{Source: i.src, Origin: "web", Kind: core.KindBot, Weight: 2, Detail: "反覆要求頁面但沒有完成機器人驗證"})
		if n == unsolvedLimit+1 {
			f.noteBot(r, i, cmp.Or(texts(reasons), "沒有完成驗證"), true)
		}
	}
	f.challenge(w, r, i, bad, nav)
	return false
}

// exempt 判斷請求是否不需驗證。
func (b *Bot) exempt(r *http.Request, src netip.Addr) bool {
	// 跨網域請求的預先詢問不會附上 Cookie，擋下會讓正常網頁失效；它也不會執行實際動作。
	if r.Method == http.MethodOptions && r.Header.Get("Origin") != "" && r.Header.Get("Access-Control-Request-Method") != "" {
		return true
	}
	if slices.ContainsFunc(b.ExemptSources, func(p netip.Prefix) bool { return p.Contains(src) }) {
		return true
	}
	// 必須所有寫法都符合才算例外，否則 /api/../ 之類的寫法可以借用例外進入其他頁面。
	forms := pathForms(r.URL.EscapedPath())
	return slices.ContainsFunc(append([]string{"/robots.txt", "/favicon.ico", "/.well-known/"}, b.ExemptPaths...), func(p string) bool {
		return !slices.ContainsFunc(forms, func(f string) bool { return !underPath([]string{f}, p) })
	})
}

// checkPass 檢查通行憑證。到期或用完後，開啟新頁面時會重新驗證；
// 其餘請求（例如送出表單）有一倍的寬限，訪客才不會遺失填到一半的內容。
func (f *Filter) checkPass(r *http.Request, i *reqInfo, from string, now time.Time) bool {
	c, err := r.Cookie(cookieName(i.src))
	if err != nil {
		return false
	}
	var p pass
	if !f.bots.open("pass", c.Value, &p) || p.Host != hostOnly(r.Host) || p.Agent != agentHash(r.UserAgent()) || !i.site.Bot.Roaming && p.Source != from {
		return false
	}
	ttl, budget := int64(i.site.Bot.TTLMinutes)*60, i.site.Bot.Budget
	left := p.Expire - now.Unix()
	if left > ttl { // 有效時間調短後，先前發出的憑證也要跟著縮短
		return false
	}
	n := f.bots.spent.add(p.ID, 1, now)
	if left > 0 && n <= budget {
		return true
	}
	fresh := (r.Method == http.MethodGet || r.Method == http.MethodHead) && isNavigation(r)
	return !fresh && left > -ttl && n <= 2*budget
}

// newChallenge 出一道題目。
func (f *Filter) newChallenge(r *http.Request, i *reqInfo, from string, factor int, click bool) (token string, work int) {
	work = powLevels[i.site.Bot.Level] * factor << min(3, f.bots.solves.add(from, 0, time.Now())/solvesPerStep)
	work = min(work, maxWork)
	return f.bots.seal("challenge", challenge{ID: rand.Text(), Host: hostOnly(r.Host), Source: from, Agent: agentHash(r.UserAgent()),
		Work: work, Click: click, Expire: time.Now().Add(challengeTTL).Unix()}), work
}

// challenge 要求訪客驗證：開啟頁面時顯示驗證頁，其他請求只回報原因。
func (f *Filter) challenge(w http.ResponseWriter, r *http.Request, i *reqInfo, bad, nav bool) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Scrubd-Mitigated", "challenge") // 讓網站自己的程式知道要重新整理頁面
	if !nav {
		http.Error(w, "需要先在瀏覽器完成驗證，請重新整理頁面", http.StatusForbidden)
		return
	}
	factor := 1
	if bad {
		factor = 2
	}
	token, work := f.newChallenge(r, i, platform.SourceOf(i.src).String(), factor, bad)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'")
	// 不可限制 form-action，否則訪客驗證後無法重新送出先前的表單。
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(http.StatusForbidden)
	strings.NewReplacer("{{token}}", html.EscapeString(token), "{{work}}", strconv.Itoa(work), "{{click}}", strconv.FormatBool(bad),
		"{{post}}", strconv.FormatBool(r.Method != http.MethodGet && r.Method != http.MethodHead), "{{version}}", botVersion, "{{id}}", html.EscapeString(i.id)).WriteString(w, botPage)
}

// serveBotJS 送出驗證程式；網址含版本，因此可以長期快取。
func serveBotJS(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/javascript; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'") // 背景執行緒使用這份政策，不需要任何連線
	w.Write(botJS)
}

// verify 檢查答案，依成本由低到高：簽章、綁定、SHA-256，最後才重算 scrypt。
func (f *Filter) verify(w http.ResponseWriter, r *http.Request, i *reqInfo) {
	now, from := time.Now(), platform.SourceOf(i.src).String()
	w.Header().Set("Cache-Control", "no-store")
	reply := func(code int, v map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(why string) { // 瀏覽器收到後會重新載入，取得新的題目
		f.bots.failed.Add(1)
		i.site.bots.failed.Add(1)
		reply(http.StatusForbidden, map[string]any{"error": why})
	}
	var a answer
	var c challenge
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
	if err != nil || json.Unmarshal(b, &a) != nil {
		fail("invalid")
		return
	}
	if !f.bots.open("challenge", a.Token, &c) || c.Host != hostOnly(r.Host) || c.Source != from || c.Agent != agentHash(r.UserAgent()) || now.Unix() > c.Expire {
		fail("stale")
		return
	}
	seed := powSeed(a.Token)
	if f.bots.used.add(c.ID, 0, now) > 0 || !a.checkStamp(seed) {
		fail("invalid")
		return
	}
	wait, cancel := context.WithTimeout(r.Context(), verifyWait)
	defer cancel()
	select {
	case f.bots.slots <- struct{}{}:
	case <-wait.Done(): // 題目還沒有作廢，瀏覽器稍後會用同一份答案重試
		reply(http.StatusServiceUnavailable, map[string]any{"error": "busy"})
		return
	}
	good := f.bots.used.add(c.ID, 1, now) == 1 && a.checkWork(seed, c.Work)
	<-f.bots.slots
	if !good {
		fail("invalid")
		return
	}
	if why := a.Probe.automated(); why != "" {
		f.guard.Report(r.Context(), scrub.Signal{Source: i.src, Origin: "web", Kind: core.KindBot, Weight: 10, Detail: why})
		f.countBlocked(i)
		f.noteBot(r, i, why, true)
		reply(http.StatusForbidden, map[string]any{"error": "automated"})
		return
	}
	if !c.Click && total(a.Probe.signals(r.UserAgent())) >= suspicious || c.Click && !a.Probe.Click {
		token, work := f.newChallenge(r, i, from, 2, true)
		reply(http.StatusOK, map[string]any{"token": token, "work": work})
		return
	}
	f.bots.solves.add(from, 1, now)
	f.bots.unsolved.reset(from)
	f.bots.passed.Add(1)
	i.site.bots.passed.Add(1)
	ttl := time.Duration(i.site.Bot.TTLMinutes) * time.Minute
	ck := &http.Cookie{Name: cookieName(i.src), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(2 * ttl.Seconds()), // 含寬限期
		Value: f.bots.seal("pass", pass{rand.Text(), c.Host, from, c.Agent, now.Add(ttl).Unix()})}
	if r.TLS != nil {
		// 金流等外部網站會以 POST 帶訪客回來，Lax 不會附上憑證。這張憑證不代表登入身分，允許跨站附帶沒有風險。
		ck.Secure, ck.SameSite = true, http.SameSiteNoneMode
	}
	http.SetCookie(w, ck)
	reply(http.StatusOK, map[string]any{"ok": true})
}

// countBlocked 累計擋下的機器人。
func (f *Filter) countBlocked(i *reqInfo) {
	f.bots.blocked.Add(1)
	i.site.bots.blocked.Add(1)
}

// denyBot 直接拒絕機器人；觀察模式只計數與記錄。
func (f *Filter) denyBot(w http.ResponseWriter, r *http.Request, i *reqInfo, why string, enforce bool) {
	f.countBlocked(i)
	f.noteBot(r, i, why, enforce)
	if enforce {
		http.Error(w, "這個網站不允許自動化存取", http.StatusForbidden)
	}
}

// noteBot 寫入攻擊紀錄與事件；同一來源每分鐘最多一筆，避免大量請求洗掉其他紀錄。
func (f *Filter) noteBot(r *http.Request, i *reqInfo, why string, blocked bool) {
	if f.bots.noted.add(i.site.Name+"\x00"+platform.SourceOf(i.src).String(), 1, time.Now()) > 1 {
		return
	}
	f.record(i, r, blocked, core.KindBot, []Hit{{Msg: why}})
	f.incident(i, core.Incident{Kind: core.KindBot, Blocked: blocked, RuleName: why, Text: why})
}
