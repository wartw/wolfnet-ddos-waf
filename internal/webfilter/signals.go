package webfilter

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// suspicious 是判定為可疑的分數。單一弱訊號不會達到，避免把少見的瀏覽器當成機器人。
const suspicious = 50

var (
	// toolRE 是一般程式與自動化工具自報的名稱。CUBOT 是手機品牌，不可當成機器人。
	toolRE = regexp.MustCompile(`(?i)curl/|wget|python|scrapy|aiohttp|httpx|go-http-client|java/|okhttp|libwww|node-fetch|axios|undici|headless|phantomjs|selenium|playwright|puppeteer|(?:^|[^u])bot\b|crawler|spider`)
	// aiRE 是 AI 業者公開的爬蟲與代理名稱，用來訓練、搜尋或代替使用者瀏覽。
	aiRE = regexp.MustCompile(`(?i)gptbot|chatgpt-user|oai-searchbot|claudebot|claude-user|claude-searchbot|claude-web|anthropic-ai|perplexitybot|perplexity-user|ccbot|bytespider|amazonbot|meta-externalagent|meta-externalfetcher|cohere-ai|mistralai-|diffbot|youbot|duckassistbot|deepseekbot`)
	// chromeRE 取出 Chrome 核心瀏覽器的版本；iPhone 上的 Chrome 使用 CriOS，不會符合。
	chromeRE = regexp.MustCompile(`\bChrome/(\d{1,4})\.`)
)

// reason 是一項可疑之處與它的分數。
type reason struct {
	score int
	text  string
}

// total 加總分數。
func total(rs []reason) (n int) {
	for _, r := range rs {
		n += r.score
	}
	return n
}

// texts 把原因整理成一句話。
func texts(rs []reason) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.text
	}
	return strings.Join(out, "、")
}

// requestSignals 由請求本身找出不像瀏覽器的地方。direct 代表訪客直接連到本機；
// 經過 CDN 時看到的是 CDN 的加密連線，因此不檢查連線特徵。
func requestSignals(r *http.Request, direct bool) (out []reason) {
	ua := r.UserAgent()
	switch {
	case ua == "":
		return []reason{{100, "沒有瀏覽器名稱"}}
	case aiRE.MatchString(ua):
		return []reason{{100, "自稱 AI 爬蟲"}}
	case toolRE.MatchString(ua):
		return []reason{{100, "自動化工具"}}
	case !strings.HasPrefix(ua, "Mozilla/"):
		return []reason{{suspicious, "不是常見的瀏覽器"}}
	}
	if r.Header.Get("Accept-Language") == "" {
		out = append(out, reason{40, "沒有語言設定"})
	}
	if r.Header.Get("Accept-Encoding") == "" {
		out = append(out, reason{20, "不支援壓縮"})
	}
	m := chromeRE.FindStringSubmatch(ua)
	if m == nil {
		return out
	}
	v, _ := strconv.Atoi(m[1])
	if v < 90 {
		out = append(out, reason{30, "過舊的瀏覽器版本"})
	}
	// Chrome 只在 HTTPS 送出下列標頭；內嵌於 App 的 WebView 不一定會送 Sec-CH-UA。
	if r.TLS == nil || v < 90 {
		return out
	}
	if r.Header.Get("Sec-Fetch-Mode") == "" {
		out = append(out, reason{40, "缺少 Chrome 必有的標頭"})
	}
	if r.Header.Get("Sec-Ch-Ua") == "" && !strings.Contains(ua, "; wv)") {
		out = append(out, reason{20, "缺少 Chrome 的版本標頭"})
	}
	if !direct {
		return out
	}
	if r.ProtoMajor < 2 {
		out = append(out, reason{20, "Chrome 卻沒有使用 HTTP/2"})
	}
	if c, _ := r.Context().Value(helloKey{}).(*helloConn); c != nil && c.seen && !c.grease {
		out = append(out, reason{60, "加密連線的特徵與 Chrome 不符"})
	}
	return out
}

// probe 是驗證頁在瀏覽器內觀察到的內容。這些都由訪客端回報，可以偽造，
// 只能抓出沒有刻意隱藏的自動化工具，因此不能取代運算題。
type probe struct {
	Webdriver bool     `json:"webdriver"` // 瀏覽器自己承認由程式控制
	Globals   []string `json:"globals"`   // 自動化工具留下的物件
	Agent     string   `json:"agent"`
	Worker    bool     `json:"worker"`   // 背景執行緒看到的瀏覽器資訊與頁面不同
	Patched   bool     `json:"patched"`  // 瀏覽器內建資訊被改寫
	Langs     int      `json:"langs"`    // 語言數量
	Outer     bool     `json:"outer"`    // 視窗大小為零
	Software  bool     `json:"software"` // 以軟體模擬繪圖，常見於伺服器上的瀏覽器
	Click     bool     `json:"click"`    // 按鈕由真實的輸入觸發
}

// automated 判斷是否確定為自動化瀏覽器；只採用一般訪客不可能出現的訊號。
func (p *probe) automated() string {
	switch {
	case p.Webdriver:
		return "瀏覽器由程式控制"
	case len(p.Globals) > 0:
		return "發現自動化工具 " + clip(p.Globals[0], 40)
	}
	return ""
}

// signals 找出其他可疑之處。
func (p *probe) signals(ua string) (out []reason) {
	if p.Agent != clip(ua, 512) {
		out = append(out, reason{50, "瀏覽器名稱前後不同"})
	}
	if p.Worker {
		out = append(out, reason{50, "背景執行緒的資訊不同"})
	}
	if p.Patched {
		out = append(out, reason{50, "瀏覽器資訊被改寫"})
	}
	if p.Langs == 0 {
		out = append(out, reason{40, "沒有語言設定"})
	}
	if p.Outer {
		out = append(out, reason{40, "沒有視窗"})
	}
	if p.Software {
		out = append(out, reason{30, "沒有顯示卡"})
	}
	return out
}

// helloKey 用來在請求中取得連線特徵。
type helloKey struct{}

// helloConn 記住加密連線開頭的特徵。seen 與 grease 只在握手時寫入，請求在握手之後才開始。
type helloConn struct {
	net.Conn
	seen, grease bool
}

// helloListener 讓每條連線都能記錄特徵。
type helloListener struct{ net.Listener }

// Accept 接受連線並包上紀錄。
func (l helloListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &helloConn{Conn: c}, nil
}

// noteHello 在握手開始時記錄是否有 GREASE。Chrome 一定會隨機加入這種保留值，多數程式不會。
func noteHello(h *tls.ClientHelloInfo) (*tls.Config, error) {
	if c, ok := h.Conn.(*helloConn); ok {
		c.seen, c.grease = true, slices.ContainsFunc(h.CipherSuites, isGREASE)
	}
	return nil, nil // 沿用原本的設定
}

// isGREASE 判斷是否為 RFC 8701 的保留值：0x0A0A、0x1A1A 到 0xFAFA。
func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// withHello 把連線特徵放進請求。
func withHello(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(*tls.Conn); ok {
		if h, ok := t.NetConn().(*helloConn); ok {
			return context.WithValue(ctx, helloKey{}, h)
		}
	}
	return ctx
}

// crawlers 是搜尋引擎爬蟲的名稱，以及業者公布的反查網域。
// googleusercontent.com 不可列入，因為任何人租用 Google 雲端主機都會得到這個網域。
var crawlers = []struct {
	name    *regexp.Regexp
	domains []string
}{
	{regexp.MustCompile(`(?i)googlebot|google-inspectiontool|adsbot-google|storebot-google|mediapartners-google`), []string{".googlebot.com", ".google.com"}},
	{regexp.MustCompile(`(?i)bingbot|adidxbot|bingpreview`), []string{".search.msn.com"}},
	{regexp.MustCompile(`(?i)applebot`), []string{".applebot.apple.com"}},
	{regexp.MustCompile(`(?i)yandex[a-z]*/|yandexbot`), []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{regexp.MustCompile(`(?i)baiduspider`), []string{".baidu.com", ".baidu.jp"}},
	{regexp.MustCompile(`(?i)\byeti/`), []string{".naver.com"}},
}

// crawlerDomains 回傳自稱的搜尋引擎應有的網域；不是搜尋引擎時為 nil。
func crawlerDomains(ua string) []string {
	for _, c := range crawlers {
		if c.name.MatchString(ua) {
			return c.domains
		}
	}
	return nil
}

// verdict 是搜尋引擎身分的查證結果。
type verdict int

const (
	unknown verdict = iota // 暫時查不到
	genuine
	fake
)

const (
	maxVerdicts = 10000
	maxLookups  = 16 // 同時查詢的數量；冒充的請求再多，也不會變成大量 DNS 查詢
)

// verifier 以反查再正查的方式確認搜尋引擎，這是 Google、Bing 等業者公布的做法。
type verifier struct {
	addr  func(context.Context, string) ([]string, error)
	host  func(context.Context, string) ([]netip.Addr, error)
	slots chan struct{}

	mu    sync.Mutex
	cache map[netip.Addr]cached
}

// cached 是保存一段時間的查證結果。
type cached struct {
	v       verdict
	domains []string // 查證時使用的網域；同一位址換了自稱的名稱就要重查
	end     time.Time
}

// newVerifier 使用系統的 DNS 查證。
func newVerifier() *verifier {
	return &verifier{addr: net.DefaultResolver.LookupAddr, slots: make(chan struct{}, maxLookups), cache: map[netip.Addr]cached{},
		host: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}}
}

// check 查證某個位址，最多等待兩秒。
func (v *verifier) check(ctx context.Context, a netip.Addr, domains []string) verdict {
	now := time.Now()
	v.mu.Lock()
	c, ok := v.cache[a]
	v.mu.Unlock()
	if ok && now.Before(c.end) && slices.Equal(c.domains, domains) {
		return c.v
	}
	select {
	case v.slots <- struct{}{}:
		defer func() { <-v.slots }()
	default:
		return unknown
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res := v.lookup(ctx, a, domains)
	keep := map[verdict]time.Duration{unknown: 30 * time.Second, genuine: 24 * time.Hour, fake: time.Hour}[res]
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= maxVerdicts {
		clear(v.cache) // 重查的成本很低，不需要複雜的淘汰方式
	}
	v.cache[a] = cached{res, domains, now.Add(keep)}
	return res
}

// lookup 反查位址的名稱，網域符合時再正查，確認名稱真的指回同一個位址。
func (v *verifier) lookup(ctx context.Context, a netip.Addr, domains []string) verdict {
	names, err := v.addr(ctx, a.String())
	if err != nil {
		return dnsVerdict(err)
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if !slices.ContainsFunc(domains, func(d string) bool { return strings.HasSuffix(n, d) }) {
			continue
		}
		ips, err := v.host(ctx, n)
		if err != nil {
			return dnsVerdict(err)
		}
		if slices.ContainsFunc(ips, func(x netip.Addr) bool { return x.Unmap() == a.Unmap() }) {
			return genuine
		}
	}
	return fake
}

// dnsVerdict 區分「確定沒有這筆資料」與「暫時查不到」；後者不可當成冒充。
func dnsVerdict(err error) verdict {
	var d *net.DNSError
	if errors.As(err, &d) && d.IsNotFound {
		return fake
	}
	return unknown
}
