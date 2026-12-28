package webfilter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/scrypt"

	"scrubd/internal/config"
)

const (
	chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
	visitor  = "203.0.113.5"
)

// botFilter 建立啟用機器人驗證的測試網站；測試使用很低的難度。
func botFilter(t *testing.T, change func(*Site)) *Filter {
	t.Helper()
	old := powLevels[1]
	powLevels[1] = 4
	t.Cleanup(func() { powLevels[1] = old })
	f, _, up := newFilter(t, t.TempDir(), config.WebFilter{}, nil)
	s := Site{Name: "測試", Enabled: true, Hosts: []string{"a.test"}, Upstream: up, Mode: ModeOff, Paranoia: 1, Bot: botDefaults}
	s.Bot.Mode, s.Bot.Level = BotAlways, 1
	if change != nil {
		change(&s)
	}
	if err := f.SetSites(0, []Site{s}); err != nil {
		t.Fatal(err)
	}
	return f
}

// visit 以瀏覽器的樣子送出請求；kv 是額外的標頭，值為空白時移除。
func visit(f *Filter, method, target, src, body string, cookies []*http.Cookie, kv ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host, r.RemoteAddr = "a.test", net.JoinHostPort(src, "1000")
	for k, v := range map[string]string{"User-Agent": chromeUA, "Accept": "text/html,*/*", "Accept-Language": "zh-TW", "Accept-Encoding": "gzip"} {
		r.Header.Set(k, v)
	}
	for i := 0; i < len(kv); i += 2 {
		if r.Header.Set(kv[i], kv[i+1]); kv[i+1] == "" {
			r.Header.Del(kv[i])
		}
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	return w
}

var tokenRE = regexp.MustCompile(`data-token="([^"]+)" data-work="(\d+)" data-click="(\w+)"`)

// solveToken 計算出正確的答案。
func solveToken(t *testing.T, f *Filter, token string) answer {
	t.Helper()
	var c challenge
	if !f.bots.open("challenge", token, &c) {
		t.Fatal("題目無法驗證")
	}
	a := answer{Token: token, Probe: probe{Agent: chromeUA, Langs: 1, Click: true}}
	seed := powSeed(token)
	for i := range a.Nonces {
		for ; ; a.Nonces[i]++ {
			k, _ := scrypt.Key(fmt.Appendf(nil, "%s:%d:%d", seed, i, a.Nonces[i]), []byte(seed), powN, powR, 1, 32)
			if below(k, c.Work/powParts) {
				break
			}
		}
	}
	for !a.checkStamp(seed) {
		a.Stamp++
	}
	return a
}

// pageToken 取出驗證頁上的題目。
func pageToken(t *testing.T, w *httptest.ResponseRecorder) (token, click string) {
	t.Helper()
	m := tokenRE.FindStringSubmatch(w.Body.String())
	if w.Code != 403 || m == nil {
		t.Fatal("應顯示驗證頁", w.Code, w.Body)
	}
	return m[1], m[3]
}

// hand 交出答案。
func hand(f *Filter, a answer, src string, kv ...string) (*httptest.ResponseRecorder, map[string]any) {
	b, _ := json.Marshal(a)
	w := visit(f, "POST", "/.scrubd/verify", src, string(b), nil, kv...)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

// TestBotFlow 確認出題、作答、通行，以及各種冒用方式都會失敗。
func TestBotFlow(t *testing.T) {
	f := botFilter(t, nil)
	first := visit(f, "GET", "/", visitor, "", nil)
	token, _ := pageToken(t, first)
	if w := visit(f, "GET", "/api", visitor, "", nil, "Accept", "application/json"); w.Code != 403 || w.Header().Get("Scrubd-Mitigated") != "challenge" || strings.Contains(w.Body.String(), "html") {
		t.Error("非頁面的請求應得到簡短的說明", w.Code, w.Body)
	}
	a := solveToken(t, f, token)

	bad := a
	bad.Stamp++
	for bad.checkStamp(powSeed(token)) {
		bad.Stamp++
	}
	if w, _ := hand(f, bad, visitor); w.Code != 403 {
		t.Error("SHA-256 不符應拒絕")
	}
	if w, _ := hand(f, a, "203.0.113.6"); w.Code != 403 {
		t.Error("其他來源不可使用這道題目")
	}
	if w, _ := hand(f, a, visitor, "User-Agent", chromeUA+"x"); w.Code != 403 {
		t.Error("其他瀏覽器不可使用這道題目")
	}
	forged := a
	forged.Token = "x" + token
	if w, _ := hand(f, forged, visitor); w.Code != 403 {
		t.Error("竄改的題目應拒絕")
	}
	w, out := hand(f, a, visitor)
	if out["ok"] != true {
		t.Fatal("正確的答案應通過", w.Code, w.Body)
	}
	if w, _ := hand(f, a, visitor); w.Code != 403 {
		t.Error("同一份答案不可重複使用")
	}
	ck := w.Result().Cookies()
	if w := visit(f, "GET", "/", visitor, "", ck); w.Code != 200 {
		t.Error("持有憑證應放行", w.Code)
	}
	if w := visit(f, "GET", "/", "203.0.113.9", "", ck); w.Code != 403 {
		t.Error("憑證不可搬到其他來源")
	}
	if w := visit(f, "GET", "/", visitor, "", ck, "User-Agent", "Mozilla/5.0 other"); w.Code != 403 {
		t.Error("憑證不可搬到其他瀏覽器")
	}
	// 把題目冒充成憑證不可通過。
	if w := visit(f, "GET", "/", visitor, "", []*http.Cookie{{Name: "scrubd_pass4", Value: token}}); w.Code != 403 {
		t.Error("題目不可當成憑證")
	}
	if s := f.Stats().Bot; s.Passed != 1 || s.Failed != 5 || s.Challenged == 0 {
		t.Errorf("%+v", s)
	}
}

// TestBotWrongWork 確認只完成 SHA-256、沒有完成 scrypt 的答案會失敗，而且題目隨即作廢。
func TestBotWrongWork(t *testing.T) {
	f := botFilter(t, nil)
	token, _ := pageToken(t, visit(f, "GET", "/", visitor, "", nil))
	good := solveToken(t, f, token)
	seed, a := powSeed(token), good
	for a.checkWork(seed, 4) {
		a.Nonces[1]++
	}
	for a.Stamp = 0; !a.checkStamp(seed); a.Stamp++ {
	}
	if w, _ := hand(f, a, visitor); w.Code != 403 {
		t.Error("沒有完成運算應拒絕")
	}
	if w, _ := hand(f, good, visitor); w.Code != 403 {
		t.Error("答錯後題目應作廢")
	}
}

// TestBotBudget 確認憑證用完或到期後要重新驗證，但送出表單有寬限。
func TestBotBudget(t *testing.T) {
	f := botFilter(t, func(s *Site) { s.Bot.Budget = 100 })
	mint := func(left int64) []*http.Cookie {
		return []*http.Cookie{{Name: "scrubd_pass4", Value: f.bots.seal("pass", pass{fmt.Sprint(left), "a.test", visitor + "/32", agentHash(chromeUA), time.Now().Unix() + left})}}
	}
	ck := mint(3600)
	for n := 1; n <= 201; n++ {
		method, want := "GET", 200
		if n > 100 {
			method = "POST"
		}
		if n > 200 {
			want = 403
		}
		if w := visit(f, method, "/", visitor, "", ck); w.Code != want {
			t.Fatalf("第 %d 次為 %d，應為 %d", n, w.Code, want)
		}
	}
	for _, c := range []struct {
		left   int64
		method string
		want   int
	}{{10, "GET", 200}, {-10, "GET", 403}, {-10, "POST", 200}, {-3700, "POST", 403}, {3700, "GET", 403}} {
		if w := visit(f, c.method, "/", visitor, "", mint(c.left)); w.Code != c.want {
			t.Errorf("剩餘 %d 秒的 %s 為 %d，應為 %d", c.left, c.method, w.Code, c.want)
		}
	}
	if visit(f, "GET", "/", visitor, "", ck).Code != 403 || visit(f, "GET", "/", visitor, "", nil).Code != 403 {
		t.Error("用完後應重新驗證")
	}
}

// TestBotProbe 確認自動化瀏覽器會被擋下，可疑的瀏覽器需要按鈕確認。
func TestBotProbe(t *testing.T) {
	f := botFilter(t, nil)
	next := func() answer {
		token, _ := pageToken(t, visit(f, "GET", "/", visitor, "", nil))
		return solveToken(t, f, token)
	}
	a := next()
	a.Probe.Webdriver = true
	if w, out := hand(f, a, visitor); w.Code != 403 || out["error"] != "automated" || len(w.Result().Cookies()) != 0 {
		t.Error("自動化瀏覽器應擋下", w.Body)
	}
	a = next()
	a.Probe.Worker, a.Probe.Click = true, false
	_, out := hand(f, a, visitor)
	token, _ := out["token"].(string)
	if token == "" {
		t.Fatal("可疑的瀏覽器應再確認一次", out)
	}
	a = solveToken(t, f, token)
	a.Probe.Worker = true
	if _, out := hand(f, a, visitor); out["ok"] != true {
		t.Error("按下按鈕並完成運算後應放行", out)
	}
}

// TestBotAuto 確認自動模式只驗證可疑的請求。
func TestBotAuto(t *testing.T) {
	f := botFilter(t, func(s *Site) {
		s.Bot.Mode, s.Bot.SurgeRPS, s.Bot.BlockAI = BotAuto, 0, true
		s.Bot.ExemptPaths, s.Bot.ExemptSources = []string{"/hook/"}, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	})
	n := 0
	for _, c := range []struct {
		name, method, target string
		kv                   []string
		want                 int
	}{
		{"一般瀏覽器", "GET", "/", nil, 200},
		{"iPhone", "GET", "/", []string{"User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"}, 200},
		{"CUBOT 手機", "GET", "/", []string{"User-Agent", "Mozilla/5.0 (Linux; Android 14; CUBOT X70) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36"}, 200},
		{"單一弱訊號", "GET", "/", []string{"Accept-Language", ""}, 200},
		{"沒有名稱", "GET", "/", []string{"User-Agent", ""}, 403},
		{"curl", "GET", "/", []string{"User-Agent", "curl/8.5.0"}, 403},
		{"其他爬蟲", "GET", "/", []string{"User-Agent", "Mozilla/5.0 (compatible; AhrefsBot/7.0)"}, 403},
		{"AI 爬蟲", "GET", "/", []string{"User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.3)"}, 403},
		{"例外路徑", "POST", "/hook/pay", []string{"User-Agent", "curl/8.5.0"}, 200},
		{"robots.txt", "GET", "/robots.txt", []string{"User-Agent", "curl/8.5.0"}, 200},
		{"借用例外路徑", "GET", "/hook/%2e%2e/admin", []string{"User-Agent", "curl/8.5.0"}, 403},
		{"借用例外路徑二", "GET", "/hook/..;/admin", []string{"User-Agent", "curl/8.5.0"}, 403},
		{"跨網域預先詢問", "OPTIONS", "/api", []string{"User-Agent", "", "Origin", "https://b.test", "Access-Control-Request-Method", "PUT"}, 200},
	} {
		n++
		if w := visit(f, c.method, c.target, fmt.Sprint("203.0.113.", n), "", nil, c.kv...); w.Code != c.want {
			t.Errorf("%s → %d，應為 %d", c.name, w.Code, c.want)
		}
	}
	if w := visit(f, "GET", "/", "198.51.100.7", "", nil, "User-Agent", "curl/8.5.0"); w.Code != 200 {
		t.Error("例外來源應放行", w.Code)
	}
	for n := range navPerMinute + 1 {
		want := 200
		if n == navPerMinute {
			want = 403
		}
		if w := visit(f, "GET", "/", "203.0.113.200", "", nil); w.Code != want {
			t.Fatalf("第 %d 頁為 %d，應為 %d", n+1, w.Code, want)
		}
	}
}

// TestBotObserve 確認觀察模式不影響任何請求。
func TestBotObserve(t *testing.T) {
	f := botFilter(t, func(s *Site) { s.Bot.Mode, s.Bot.BlockAI = BotObserve, true })
	for _, ua := range []string{"curl/8", "GPTBot/1.3"} {
		if w := visit(f, "GET", "/", visitor, "", nil, "User-Agent", ua); w.Code != 200 {
			t.Error(ua, w.Code)
		}
	}
	if s := f.Stats().Bot; s.Challenged != 1 || s.Blocked != 1 || len(f.guard.Suspects(1)) != 0 {
		t.Errorf("%+v", s)
	}
}

// TestBotSurge 確認流量突增時會自動驗證所有訪客，而且已通過的訪客不受影響。
func TestBotSurge(t *testing.T) {
	f := botFilter(t, func(s *Site) { s.Bot.Mode, s.Bot.SurgeRPS = BotAuto, 20 })
	got := 0
	for n := range 60 { // 每秒重新計算，因此可能跨越兩秒
		if visit(f, "GET", "/", fmt.Sprint("198.18.0.", n), "", nil).Code == 403 {
			got++
		}
	}
	if got == 0 || !f.SiteStats()[0].Surge {
		t.Fatal("突增時應驗證所有訪客", got)
	}
	token, click := pageToken(t, visit(f, "GET", "/", visitor, "", nil))
	if click != "false" {
		t.Error("沒有可疑之處的訪客不需要按按鈕")
	}
	w, _ := hand(f, solveToken(t, f, token), visitor)
	if visit(f, "GET", "/", visitor, "", w.Result().Cookies()).Code != 200 {
		t.Error("通過後應放行")
	}
}

// TestBotUnsolved 確認反覆索取頁面卻不作答的來源會累積封鎖分數，正常的次數不會。
func TestBotUnsolved(t *testing.T) {
	f := botFilter(t, nil)
	for range unsolvedLimit {
		visit(f, "GET", "/", visitor, "", nil)
	}
	if len(f.guard.Suspects(1)) != 0 {
		t.Error("還沒超過次數不應計分")
	}
	for range 10 {
		visit(f, "GET", "/", visitor, "", nil)
	}
	if s := f.guard.Suspects(1); len(s) != 1 || s[0].Signals["bot"] != 10 {
		t.Errorf("%+v", s)
	}
}

// TestCrawlerVerify 確認搜尋引擎以 DNS 查證，冒充的不放行。
func TestCrawlerVerify(t *testing.T) {
	f := botFilter(t, nil)
	f.bots.crawlers.addr = func(_ context.Context, a string) ([]string, error) {
		switch a {
		case "192.0.2.1", "192.0.2.2": // .2 把自己的反查設成 Google，但正查不符
			return []string{"crawl-1.googlebot.com."}, nil
		case "192.0.2.3":
			return []string{"evilgooglebot.com.", "1.bc.googleusercontent.com."}, nil
		case "192.0.2.4":
			return nil, &net.DNSError{IsNotFound: true}
		}
		return nil, errors.New("逾時")
	}
	f.bots.crawlers.host = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	for src, want := range map[string]int{"192.0.2.1": 200, "192.0.2.2": 403, "192.0.2.3": 403, "192.0.2.4": 403, "192.0.2.5": 503} {
		if w := visit(f, "GET", "/", src, "", nil, "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"); w.Code != want {
			t.Errorf("%s → %d，應為 %d", src, w.Code, want)
		}
	}
}

// TestStripPass 確認後端看不到通行憑證，其他 Cookie 不受影響。
func TestStripPass(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header["Cookie"] = []string{"a=1; scrubd_pass4=x.y; b=2", "scrubd_pass6=z"}
	stripPass(r)
	if got := strings.Join(r.Header["Cookie"], "|"); got != "a=1; b=2" {
		t.Error(got)
	}
}

// TestBotScript 用 Node.js 執行驗證程式，確認瀏覽器端與伺服器端的運算結果相同；沒有 Node.js 時略過。
func TestBotScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("沒有 Node.js")
	}
	const seed = "00112233445566778899aabbccddeeff"
	js := `globalThis.navigator===undefined&&(globalThis.navigator={});globalThis.postMessage=x=>console.log(x);` + string(botJS) +
		`;onmessage({data:{kind:'work',seed:'` + seed + `:1',salt:'` + seed + `',limit:Math.floor(4294967296/8),from:0,step:1,count:1000}});` +
		`onmessage({data:{kind:'stamp',seed:'` + seed + `:5:4294967295',limit:Math.floor(4294967296/32768),from:0,step:1,count:5000000}});`
	cmd := exec.Command(node, "-")
	cmd.Stdin = bytes.NewReader([]byte(js))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	work := 0
	for ; ; work++ {
		k, _ := scrypt.Key(fmt.Appendf(nil, "%s:1:%d", seed, work), []byte(seed), powN, powR, 1, 32)
		if below(k, 8) {
			break
		}
	}
	a := answer{Nonces: [powParts]uint32{5, 4294967295}}
	for !a.checkStamp(seed) {
		a.Stamp++
	}
	if want := fmt.Sprintf("%d\n%d\n", work, a.Stamp); string(out) != want {
		t.Errorf("瀏覽器端為 %q，伺服器端為 %q", out, want)
	}
}

// BenchmarkBotPass 量測已通過驗證的請求所增加的成本。
func BenchmarkBotPass(b *testing.B) {
	g, err := newBotGuard(b.TempDir() + "/k")
	if err != nil {
		b.Fatal(err)
	}
	f := &Filter{bots: g}
	i := &reqInfo{src: netip.MustParseAddr(visitor), site: &site{Site: Site{Bot: botDefaults}}}
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "a.test"
	r.Header.Set("User-Agent", chromeUA)
	i.site.Bot.Budget = 1 << 60
	r.AddCookie(&http.Cookie{Name: "scrubd_pass4", Value: g.seal("pass", pass{"x", "a.test", visitor + "/32", agentHash(chromeUA), time.Now().Unix() + 3000})})
	now := time.Now()
	for b.Loop() {
		if !f.checkPass(r, i, visitor+"/32", now) {
			b.Fatal("應通過")
		}
	}
}

// BenchmarkBotRefuse 量測拒絕一個未驗證的請求，以及一份亂填的答案各需要多少時間。
func BenchmarkBotRefuse(b *testing.B) {
	g, err := newBotGuard(b.TempDir() + "/k")
	if err != nil {
		b.Fatal(err)
	}
	f := &Filter{bots: g}
	i := &reqInfo{src: netip.MustParseAddr(visitor), site: &site{Site: Site{Bot: botDefaults}}}
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "a.test"
	b.Run("題目", func(b *testing.B) {
		for b.Loop() {
			f.challenge(httptest.NewRecorder(), r, i, false, true)
		}
	})
	b.Run("亂填的答案", func(b *testing.B) {
		token, _ := f.newChallenge(r, i, visitor+"/32", 1, false)
		body, _ := json.Marshal(answer{Token: token})
		for b.Loop() {
			q := httptest.NewRequest("POST", "/.scrubd/verify", bytes.NewReader(body))
			q.Host = "a.test"
			f.verify(httptest.NewRecorder(), q, i)
		}
	})
}
