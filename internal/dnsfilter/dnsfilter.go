// Package dnsfilter 整合 AdGuard Home：監看它是否正常、提供統計與查詢紀錄，並管理封鎖網域。
// DNS 解析與名單比對都由 AdGuard Home 執行，本系統停止時不影響 DNS 服務。
package dnsfilter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/adguard"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/httpx"
)

const (
	maxReply   = 16 << 20 // 單次回應上限，避免異常內容耗盡記憶體
	maxQueries = 200
)

// Client 是 AdGuard Home 的用戶端，同時是定期監看它的模組。
type Client struct {
	cfg      config.DNSFilter
	password string
	http     *http.Client
	events   *core.Events
	rules    sync.Mutex // 自訂規則只能整份取代，讀改寫必須排隊

	managed *managed // 由本系統管理的 AdGuard Home；nil 代表使用者自行安裝

	want  sync.Mutex // 保護以下兩個欄位
	force bool       // 是否啟用強制 DNS
	hosts []string   // 下載名單中的外部加密 DNS 網域
	kick  chan struct{}
}

// New 建立用戶端並讀取密碼。
func New(cfg config.DNSFilter, ev *core.Events) (*Client, error) {
	if err := config.CheckSecretFile(cfg.PasswordFile); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(cfg.PasswordFile)
	if err != nil {
		return nil, err
	}
	c := newClient(cfg, ev)
	c.password = strings.TrimRight(string(b), "\r\n")
	return c, nil
}

// newClient 建立還沒有帳號密碼的用戶端。
func newClient(cfg config.DNSFilter, ev *core.Events) *Client {
	return &Client{cfg: cfg, events: ev, kick: make(chan struct{}, 1),
		http: &http.Client{Timeout: slow,
			Transport: &http.Transport{Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: time.Minute}, // 帳密不可經過代理
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("AdGuard Home 不應重新導向，請先完成它的初始設定")
			}}}
}

// Name 回傳模組名稱。
func (c *Client) Name() string { return "DNS 過濾" }

// do 呼叫 AdGuard Home 的 API。in 為 nil 時使用 GET；out 為 nil 時忽略內容。
func (c *Client) do(ctx context.Context, path string, in, out any) error {
	method := http.MethodGet
	if in != nil {
		method = http.MethodPost
	}
	return c.call(ctx, method, path, in, out)
}

// call 以指定的方法呼叫 API。
func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	base, user, password, err := c.target()
	if err != nil {
		return err
	}
	limit := 10 * time.Second
	if slices.Contains([]string{"filtering/add_url", "filtering/set_url", "filtering/refresh", "test_upstream_dns", "dns_config"}, path) {
		limit = slow
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	body := io.Reader(nil)
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+"/control/"+path, body)
	if err != nil {
		return err
	}
	r.SetBasicAuth(user, password)
	if in != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(r)
	if err != nil {
		return fmt.Errorf("無法連線到 AdGuard Home：%w", err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return errors.New("AdGuard Home 拒絕登入，請檢查帳號與密碼檔")
	case res.StatusCode == http.StatusBadRequest: // 內容不被接受時，說明原因
		m, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return httpx.APIError{Code: http.StatusBadRequest, Msg: "AdGuard Home 不接受這個設定：" + strings.ToValidUTF8(strings.TrimSpace(string(m)), "")}
	case res.StatusCode != http.StatusOK:
		return fmt.Errorf("AdGuard Home 回應 %d", res.StatusCode)
	case out == nil:
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxReply)).Decode(out)
}

// status 是 AdGuard Home 的執行狀態。
type status struct {
	Version    string `json:"version"`
	Running    bool   `json:"running"`
	Protection bool   `json:"protection_enabled"`

	Port  int      `json:"dns_port"`
	Addrs []string `json:"dns_addresses"`
}

// Run 定期確認 AdGuard Home 運作正常，只在狀態改變時發出事件。
func (c *Client) Run(ctx context.Context) error {
	last := "" // 上次的問題；空白代表正常
	first, missed := true, false
	var synced time.Time // 上次成功核對強制 DNS 規則的時間
	syncErr := ""
	t := time.NewTicker(c.cfg.Interval)
	defer t.Stop()
	for {
		if c.managed != nil && !c.follow(ctx) { // 停用中，或服務還沒準備好
			last, first, synced = "", true, time.Time{}
			select {
			case <-ctx.Done():
				return nil
			case <-c.kick:
			case <-t.C:
			}
			continue
		}
		var s status
		problem := ""
		if err := c.do(ctx, "status", nil, &s); err != nil {
			problem = err.Error()
		} else if !s.Running {
			problem = "AdGuard Home 的 DNS 服務沒有執行"
		} else if !s.Protection {
			problem = "DNS 過濾目前暫停中，查詢不會被過濾"
		}
		if ctx.Err() != nil {
			return nil
		}
		// 修改上游或更新名單時，AdGuard Home 會短暫沒有回應；連續兩次才算有問題。
		if problem != "" && problem != last && !missed {
			missed = true
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
			continue
		}
		missed = false
		if problem != "" && problem != last {
			c.events.Add("alert", "dns", "%s", problem)
		} else if problem == "" && (first || last != "") {
			c.events.Add("info", "dns", "DNS 過濾運作正常（AdGuard Home %s）", s.Version)
			c.checkExposure(ctx)
		}
		last, first = problem, false
		if problem == "" || s.Running {
			if time.Since(synced) > recheck {
				msg := ""
				if err := c.syncForced(ctx); err == nil {
					synced = time.Now()
				} else if msg = err.Error(); msg != syncErr && ctx.Err() == nil {
					c.events.Add("alert", "dns", "無法更新 AdGuard Home 的強制 DNS 規則，將自動重試：%v", err)
				}
				syncErr = msg
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-c.kick:
			synced = time.Time{}
		case <-t.C:
		}
	}
}

// checkExposure 提醒容易被當成放大攻擊跳板的設定。
func (c *Client) checkExposure(ctx context.Context) {
	var access struct {
		Allowed []string `json:"allowed_clients"`
	}
	var dns struct {
		RateLimit int `json:"ratelimit"`
	}
	if c.do(ctx, "access/list", nil, &access) == nil && len(access.Allowed) == 0 {
		c.events.Add("warn", "dns", "AdGuard Home 沒有限制可查詢的用戶端；若 53 埠對外開放，可能被利用來放大攻擊他人")
	}
	if c.do(ctx, "dns_info", nil, &dns) == nil && dns.RateLimit == 0 {
		c.events.Add("warn", "dns", "AdGuard Home 沒有設定查詢速率上限（ratelimit）")
	}
}

// Count 是排行中的一項。
type Count struct {
	Name  string  `json:"name"`
	Count float64 `json:"count"`
}

// Filter 是 AdGuard Home 使用中的一份過濾名單。
type Filter struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Rules   int    `json:"rules_count"`
	Enabled bool   `json:"enabled"`
	Updated string `json:"last_updated"`
}

// Overview 是 DNS 過濾頁的內容。
type Overview struct {
	Version    string   `json:"version"`
	Running    bool     `json:"running"`
	Protection bool     `json:"protection"`
	Queries    int64    `json:"queries"`
	Blocked    int64    `json:"blocked"`
	Malicious  int64    `json:"malicious"`
	AvgMS      float64  `json:"avg_ms"`
	TopBlocked []Count  `json:"top_blocked"`
	TopClients []Count  `json:"top_clients"`
	Filters    []Filter `json:"filters"`
	Domains    []string `json:"domains"`     // 由本系統管理的封鎖網域
	Allowed    []string `json:"allowed"`     // 由本系統管理的放行網域
	Service    *Service `json:"service"`     // 由本系統管理的 AdGuard Home；使用者自行安裝時為 null
	Forced     int      `json:"forced"`      // 強制 DNS 封鎖的加密 DNS 網域數
	OtherRules int      `json:"other_rules"` // 在 AdGuard Home 直接編寫的其他自訂規則數
}

// top 把 AdGuard Home 的 [{名稱: 數量}] 轉成排行，只保留前 n 名。
func top(in []map[string]float64, n int) []Count {
	out := []Count{}
	for _, m := range in[:min(len(in), n)] {
		for k, v := range m {
			out = append(out, Count{k, v})
		}
	}
	return out
}

// filtering 是名單與自訂規則。
type filtering struct {
	Filters []Filter `json:"filters"`
	Rules   []string `json:"user_rules"`
}

// Overview 彙整狀態、統計與名單。
func (c *Client) Overview(ctx context.Context) (*Overview, error) {
	svc := c.Service(ctx)
	if svc != nil && svc.Phase != adguard.Running { // 停用或啟動中，沒有統計可以顯示
		return &Overview{Service: svc, TopBlocked: []Count{}, TopClients: []Count{}, Filters: []Filter{}, Domains: []string{}, Allowed: []string{}}, nil
	}
	var (
		s  status
		f  filtering
		st struct {
			Queries    int64                `json:"num_dns_queries"`
			Blocked    int64                `json:"num_blocked_filtering"`
			Malicious  int64                `json:"num_replaced_safebrowsing"`
			Avg        float64              `json:"avg_processing_time"`
			TopBlocked []map[string]float64 `json:"top_blocked_domains"`
			TopClients []map[string]float64 `json:"top_clients"`
		}
	)
	for path, out := range map[string]any{"status": &s, "stats": &st, "filtering/status": &f} {
		if err := c.do(ctx, path, nil, out); err != nil {
			return nil, unavailable(err)
		}
	}
	o := &Overview{Version: s.Version, Running: s.Running, Protection: s.Protection, Queries: st.Queries, Blocked: st.Blocked, Malicious: st.Malicious,
		AvgMS: st.Avg * 1000, TopBlocked: top(st.TopBlocked, 10), TopClients: top(st.TopClients, 10), Filters: f.Filters, Domains: []string{}, Allowed: []string{}, Service: svc}
	user, forced := split(f.Rules)
	o.Forced = len(forced)
	for _, r := range user {
		if d, ok := blocked(r); ok {
			o.Domains = append(o.Domains, d)
		} else if d, ok := allowed(r); ok {
			o.Allowed = append(o.Allowed, d)
		} else if r = strings.TrimSpace(r); r != "" && r[0] != '!' && r[0] != '#' {
			o.OtherRules++
		}
	}
	slices.Sort(o.Domains)
	slices.Sort(o.Allowed)
	return o, nil
}

// Query 是一筆 DNS 查詢紀錄。
type Query struct {
	Time    time.Time `json:"time"`
	Client  string    `json:"client"`
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	Blocked bool      `json:"blocked"`
	Rule    string    `json:"rule"`
}

// Queries 查詢最近的紀錄。search 比對網域或用戶端位址。
func (c *Client) Queries(ctx context.Context, search string, blockedOnly bool) ([]Query, error) {
	if len(search) > 253 {
		search = search[:253]
	}
	q := url.Values{"limit": {fmt.Sprint(maxQueries)}, "search": {search}}
	if blockedOnly {
		q.Set("response_status", "filtered")
	}
	var in struct {
		Data []struct {
			Time     time.Time `json:"time"`
			Client   string    `json:"client"`
			Reason   string    `json:"reason"`
			Question struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"question"`
			Rules []struct {
				Text string `json:"text"`
			} `json:"rules"`
		} `json:"data"`
	}
	if err := c.do(ctx, "querylog?"+q.Encode(), nil, &in); err != nil {
		return nil, unavailable(err)
	}
	out := []Query{}
	for _, d := range in.Data {
		x := Query{Time: d.Time, Client: d.Client, Name: d.Question.Name, Type: d.Question.Type, Blocked: strings.HasPrefix(d.Reason, "Filtered")}
		if len(d.Rules) > 0 {
			x.Rule = d.Rules[0].Text
		}
		if x.Blocked || !blockedOnly {
			out = append(out, x)
		}
	}
	return out, nil
}

// SetProtection 開啟過濾，或暫停 pause 這段時間後由 AdGuard Home 自動恢復。
func (c *Client) SetProtection(ctx context.Context, on bool, pause time.Duration) error {
	in := map[string]any{"enabled": on}
	if !on {
		in["duration"] = pause.Milliseconds()
	}
	return unavailable(c.do(ctx, "protection", in, nil))
}

// domainRE 是一般網域格式；嚴格限制字元，避免輸入被解讀成其他過濾語法。
var domainRE = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$`)

// NormalizeDomain 整理並檢查網域。國際化網域請使用 xn-- 開頭的形式。
func NormalizeDomain(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if len(s) > 253 || !domainRE.MatchString(s) {
		return "", errors.New("請輸入正確的網域，例如 bad.example.com")
	}
	return s, nil
}

// blocked 判斷規則是否為本系統的格式「||網域^」。
func blocked(rule string) (string, bool) {
	d, ok := strings.CutPrefix(strings.TrimSpace(rule), "||")
	if !ok {
		return "", false
	}
	if d, ok = strings.CutSuffix(d, "^"); !ok {
		return "", false
	}
	n, err := NormalizeDomain(d)
	return d, err == nil && n == d
}

// allowed 判斷規則是否為本系統的放行格式「@@||網域^」。
func allowed(rule string) (string, bool) {
	r, ok := strings.CutPrefix(strings.TrimSpace(rule), "@@")
	if !ok {
		return "", false
	}
	return blocked(r)
}

// SetDomain 設定一個網域（含所有子網域）：block 封鎖、allow 放行、空白則移除兩者。其他自訂規則保留。
func (c *Client) SetDomain(ctx context.Context, domain, action string) error {
	c.rules.Lock()
	defer c.rules.Unlock()
	var f filtering
	if err := c.do(ctx, "filtering/status", nil, &f); err != nil {
		return unavailable(err)
	}
	rule := "||" + domain + "^"
	pass := "@@" + rule
	user, forced := split(f.Rules)
	user = slices.DeleteFunc(slices.Clone(user), func(r string) bool { r = strings.TrimSpace(r); return r == rule || r == pass })
	switch action {
	case "block":
		user = append(user, rule)
	case "allow":
		user = append(user, pass)
	}
	return unavailable(c.do(ctx, "filtering/set_rules", map[string]any{"rules": join(user, forced)}, nil))
}

// unavailable 把 AdGuard Home 的錯誤轉成可以顯示給使用者的回應，nil 維持 nil。
func unavailable(err error) error {
	if err == nil {
		return nil
	}
	if e := (httpx.APIError{}); errors.As(err, &e) {
		return e
	}
	return httpx.APIError{Code: http.StatusBadGateway, Msg: err.Error()}
}
