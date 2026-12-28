package dnsfilter

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// 本檔把 AdGuard Home 的各項設定提供給管理介面，使用者不必開啟它自己的網頁。
// 每個動作都先檢查輸入；更新時先讀出原本的內容，只改需要的欄位。

// Upstream 是上游 DNS 與快取設定。
type Upstream struct {
	Upstream  []string `json:"upstream_dns"`
	Fallback  []string `json:"fallback_dns"`
	Bootstrap []string `json:"bootstrap_dns"`
	Mode      string   `json:"upstream_mode"`
	DNSSEC    bool     `json:"dnssec_enabled"`
	NoIPv6    bool     `json:"disable_ipv6"`
	Cache     bool     `json:"cache_enabled"`
	Optimist  bool     `json:"cache_optimistic"`
	RateLimit int      `json:"ratelimit"`
}

// Rewrite 是一筆自訂解析：網域固定回答指定的位址或另一個網域。
type Rewrite struct {
	Domain string `json:"domain"`
	Answer string `json:"answer"`
}

// Named 是有代號與名稱的項目。
type Named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Device 是一台有個別設定的裝置。
type Device struct {
	Name     string   `json:"name"`
	IDs      []string `json:"ids"`
	Own      bool     `json:"own"` // 使用以下設定，而不是整體設定
	Filter   bool     `json:"filter"`
	Safe     bool     `json:"safebrowsing"`
	Parental bool     `json:"parental"`
	Search   bool     `json:"safesearch"`
	OwnBlock bool     `json:"own_services"` // 使用自己的封鎖服務清單
	Services []string `json:"services"`
}

// Protect 是整體的保護開關。
type Protect struct {
	Safe     bool `json:"safebrowsing"`
	Parental bool `json:"parental"`
	Search   bool `json:"safesearch"`
}

// History 是查詢紀錄的保存設定。
type History struct {
	Enabled   bool `json:"enabled"`
	Days      int  `json:"days"`
	Anonymize bool `json:"anonymize"` // 不記錄完整的裝置位址
}

// Settings 是 DNS 設定頁的全部內容。
type Settings struct {
	DNS      Upstream  `json:"dns"`
	Block    []Filter  `json:"block"`
	Allow    []Filter  `json:"allow"`
	Hours    int       `json:"hours"` // 名單更新間隔
	Rules    []string  `json:"rules"`
	Rewrites []Rewrite `json:"rewrites"`
	Services []string  `json:"services"`
	Catalog  []Named   `json:"catalog"`
	Protect  Protect   `json:"protect"`
	Devices  []Device  `json:"devices"`
	History  History   `json:"history"`
}

// flag 是只有開關的設定。
type flag struct {
	Enabled bool `json:"enabled"`
}

// services 是封鎖中的服務與排程；排程原樣保留。
type services struct {
	Schedule map[string]any `json:"schedule"`
	IDs      []string       `json:"ids"`
}

// dayMS 是一天的毫秒數。
const dayMS = 24 * 60 * 60 * 1000

// Settings 讀取全部設定。各項同時查詢，任何一項失敗就回報錯誤。
func (c *Client) Settings(ctx context.Context) (*Settings, error) {
	s := &Settings{Rules: []string{}, Rewrites: []Rewrite{}, Catalog: []Named{}, Devices: []Device{}}
	var (
		f struct {
			Interval int      `json:"interval"`
			Block    []Filter `json:"filters"`
			Allow    []Filter `json:"whitelist_filters"`
			Rules    []string `json:"user_rules"`
		}
		sv  services
		all struct {
			Services []Named `json:"blocked_services"`
		}
		safe, par, search flag
		cl                struct {
			Clients []map[string]any `json:"clients"`
		}
		lg struct {
			Enabled   bool    `json:"enabled"`
			Interval  float64 `json:"interval"`
			Anonymize bool    `json:"anonymize_client_ip"`
		}
	)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	for path, out := range map[string]any{"dns_info": &s.DNS, "filtering/status": &f, "rewrite/list": &s.Rewrites, "blocked_services/get": &sv, "blocked_services/all": &all,
		"safebrowsing/status": &safe, "parental/status": &par, "safesearch/status": &search, "clients": &cl, "querylog/config": &lg} {
		wg.Go(func() {
			if err := c.do(ctx, path, nil, out); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(errs) > 0 {
		return nil, unavailable(errs[0])
	}
	s.Block, s.Allow, s.Hours = f.Block, f.Allow, f.Interval
	user, _ := split(f.Rules)
	for _, r := range user {
		if !simple(r) {
			s.Rules = append(s.Rules, r)
		}
	}
	s.Services, s.Protect = nonNil(sv.IDs), Protect{safe.Enabled, par.Enabled, search.Enabled}
	s.Catalog = append(s.Catalog, all.Services...)
	slices.SortFunc(s.Catalog, func(a, b Named) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	for _, m := range cl.Clients {
		s.Devices = append(s.Devices, device(m))
	}
	s.History = History{Enabled: lg.Enabled, Days: max(1, int(lg.Interval/dayMS)), Anonymize: lg.Anonymize}
	return s, nil
}

// simple 判斷規則是否為封鎖或放行網域的格式，這些在 DNS 過濾頁管理。
func simple(r string) bool {
	_, a := blocked(r)
	_, b := allowed(r)
	return a || b
}

// lines 整理多行輸入：去除空白行，並限制數量、長度與控制字元。
func lines(in []string, limit int) ([]string, error) {
	out := []string{}
	for _, l := range in {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if len(l) > 1024 || strings.ContainsFunc(l, unicode.IsControl) {
			return nil, errors.New("內容過長，或含有無法使用的字元")
		}
		out = append(out, l)
	}
	if len(out) > limit {
		return nil, fmt.Errorf("最多 %d 行", limit)
	}
	return out, nil
}

// Check 檢查並整理上游設定。
func (u *Upstream) Check() error {
	var err error
	for _, l := range []*[]string{&u.Upstream, &u.Fallback, &u.Bootstrap} {
		if *l, err = lines(*l, 50); err != nil {
			return err
		}
	}
	if len(u.Upstream) == 0 {
		return errors.New("請至少填一個上游 DNS")
	}
	for _, b := range u.Bootstrap {
		if _, err := netip.ParseAddr(b); err != nil {
			if _, err := netip.ParseAddrPort(b); err != nil {
				return fmt.Errorf("啟動用 DNS 只能填 IP：%s", b)
			}
		}
	}
	if u.RateLimit < 20 || u.RateLimit > 100000 {
		return errors.New("每台裝置的查詢上限必須介於 20 與 100000")
	}
	if !slices.Contains([]string{"load_balance", "parallel", "fastest_addr"}, u.Mode) {
		return errors.New("上游的選用方式不正確")
	}
	return nil
}

// TestUpstream 實際查詢每個上游，回傳各自的錯誤；空白代表正常。
func (c *Client) TestUpstream(ctx context.Context, u Upstream) (map[string]string, error) {
	out := map[string]string{}
	err := c.do(ctx, "test_upstream_dns", map[string]any{"upstream_dns": u.Upstream, "fallback_dns": u.Fallback, "bootstrap_dns": u.Bootstrap, "private_upstream": []string{}}, &out)
	for k, v := range out {
		switch {
		case v == "OK":
			out[k] = ""
		case strings.Contains(v, "wrong response"): // 測試用的網域得到不同答案；內部 DNS 或會過濾的上游屬於正常情況
			out[k] = answered
		}
	}
	return out, unavailable(err)
}

// answered 是上游有回應、但答案與公開 DNS 不同時的說明。
const answered = "有回應，但答案與公開 DNS 不同"

// SetUpstream 儲存上游設定。所有上游都連不上時拒絕儲存，避免整個網路無法解析。
func (c *Client) SetUpstream(ctx context.Context, u Upstream) error {
	res, err := c.TestUpstream(ctx, u)
	if err != nil {
		return err
	}
	good, why := false, ""
	for _, k := range u.Upstream {
		if v, ok := res[k]; ok && (v == "" || v == answered) {
			good = true
		} else if v != "" {
			why = k + "：" + v
		}
	}
	if !good && why != "" {
		return errors.New("所有上游 DNS 都沒有回應，沒有儲存。" + why)
	}
	return unavailable(c.do(ctx, "dns_config", u, nil))
}

// ListURL 檢查名單網址。只接受網址，不接受檔案路徑，也不能指向本機的服務。
func ListURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || len(s) > 1024 {
		return "", errors.New("請輸入 https:// 開頭的名單網址")
	}
	a, err := netip.ParseAddr(u.Hostname())
	if a = a.Unmap(); strings.EqualFold(u.Hostname(), "localhost") || (err == nil && (a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast())) {
		return "", errors.New("名單網址不能指向本機")
	}
	return s, nil
}

// AddList 新增過濾名單；allow 代表放行名單。AdGuard Home 會立即下載並檢查內容。
func (c *Client) AddList(ctx context.Context, name, url string, allow bool) error {
	return unavailable(c.do(ctx, "filtering/add_url", map[string]any{"name": name, "url": url, "whitelist": allow}, nil))
}

// SetList 啟用或停用一份名單。
func (c *Client) SetList(ctx context.Context, name, url string, allow, on bool) error {
	return unavailable(c.do(ctx, "filtering/set_url", map[string]any{"url": url, "whitelist": allow, "data": map[string]any{"name": name, "url": url, "enabled": on}}, nil))
}

// RemoveList 移除一份名單。
func (c *Client) RemoveList(ctx context.Context, url string, allow bool) error {
	return unavailable(c.do(ctx, "filtering/remove_url", map[string]any{"url": url, "whitelist": allow}, nil))
}

// Hours 是可以選擇的名單更新間隔。
var Hours = []int{1, 12, 24, 72, 168}

// SetListHours 設定名單的更新間隔。
func (c *Client) SetListHours(ctx context.Context, hours int) error {
	return unavailable(c.do(ctx, "filtering/config", map[string]any{"enabled": true, "interval": hours}, nil))
}

// RefreshLists 立即更新所有名單。
func (c *Client) RefreshLists(ctx context.Context) error {
	return unavailable(errors.Join(c.do(ctx, "filtering/refresh", map[string]any{"whitelist": false}, nil), c.do(ctx, "filtering/refresh", map[string]any{"whitelist": true}, nil)))
}

// CheckRules 檢查並整理進階規則。
func CheckRules(in []string) ([]string, error) {
	out, err := lines(in, 5000)
	if err == nil && (slices.Contains(out, markBegin) || slices.Contains(out, markEnd)) {
		err = errors.New("不能使用強制 DNS 的標記")
	}
	return out, err
}

// SetRules 取代進階規則；封鎖與放行網域、強制 DNS 的規則保留。
func (c *Client) SetRules(ctx context.Context, rules []string) error {
	c.rules.Lock()
	defer c.rules.Unlock()
	var f filtering
	if err := c.do(ctx, "filtering/status", nil, &f); err != nil {
		return unavailable(err)
	}
	user, forced := split(f.Rules)
	keep := slices.DeleteFunc(slices.Clone(user), func(r string) bool { return !simple(r) })
	return unavailable(c.do(ctx, "filtering/set_rules", map[string]any{"rules": join(slices.Concat(rules, keep), forced)}, nil))
}

// Check 檢查並整理自訂解析。網域可用 *. 開頭涵蓋所有子網域。
func (r *Rewrite) Check() error {
	base, wild := strings.CutPrefix(strings.TrimSpace(r.Domain), "*.")
	d, err := NormalizeDomain(base)
	if err != nil {
		return err
	}
	if wild {
		d = "*." + d
	}
	r.Domain, r.Answer = d, strings.TrimSpace(r.Answer)
	if a, err := netip.ParseAddr(r.Answer); err == nil && a.Zone() == "" {
		return nil
	}
	if r.Answer, err = NormalizeDomain(r.Answer); err != nil {
		return errors.New("回答必須是 IP 或網域")
	}
	return nil
}

// SetRewrite 新增或移除自訂解析。
func (c *Client) SetRewrite(ctx context.Context, r Rewrite, add bool) error {
	path := "rewrite/delete"
	if add {
		path = "rewrite/add"
	}
	return unavailable(c.do(ctx, path, map[string]any{"domain": r.Domain, "answer": r.Answer, "enabled": true}, nil))
}

// checkServices 確認服務代號都存在；不存在的代號會被 AdGuard Home 默默忽略。
func (c *Client) checkServices(ctx context.Context, ids []string) error {
	var all struct {
		Services []Named `json:"blocked_services"`
	}
	if err := c.do(ctx, "blocked_services/all", nil, &all); err != nil {
		return err
	}
	for _, id := range ids {
		if !slices.ContainsFunc(all.Services, func(n Named) bool { return n.ID == id }) {
			return fmt.Errorf("沒有這個服務：%.40q", id)
		}
	}
	return nil
}

// SetServices 設定封鎖的服務，例如社群網站；原有的排程保留。
func (c *Client) SetServices(ctx context.Context, ids []string) error {
	var s services
	if err := errors.Join(c.checkServices(ctx, ids), c.do(ctx, "blocked_services/get", nil, &s)); err != nil {
		return unavailable(err)
	}
	s.IDs = nonNil(ids)
	return unavailable(c.call(ctx, http.MethodPut, "blocked_services/update", s, nil))
}

// SetProtect 設定惡意網站防護、成人內容過濾與安全搜尋。
func (c *Client) SetProtect(ctx context.Context, p Protect) error {
	search := map[string]any{}
	if err := c.do(ctx, "safesearch/status", nil, &search); err != nil {
		return unavailable(err)
	}
	search["enabled"] = p.Search
	return unavailable(errors.Join(c.call(ctx, http.MethodPut, "safebrowsing", flag{p.Safe}, nil), c.call(ctx, http.MethodPut, "parental", flag{p.Parental}, nil),
		c.call(ctx, http.MethodPut, "safesearch/settings", search, nil)))
}

// SetHistory 設定查詢紀錄的保存方式；統計使用相同的保存天數。
func (c *Client) SetHistory(ctx context.Context, h History) error {
	for _, k := range []string{"querylog", "stats"} {
		m := map[string]any{}
		if err := c.do(ctx, k+"/config", nil, &m); err != nil {
			return unavailable(err)
		}
		m["interval"] = h.Days * dayMS
		if m["ignored"] == nil {
			m["ignored"] = []string{}
		}
		if k == "querylog" {
			m["enabled"], m["anonymize_client_ip"] = h.Enabled, h.Anonymize
		}
		if err := c.call(ctx, http.MethodPut, k+"/config/update", m, nil); err != nil {
			return unavailable(err)
		}
	}
	return nil
}

// ClearHistory 刪除所有查詢紀錄。
func (c *Client) ClearHistory(ctx context.Context) error {
	return unavailable(c.call(ctx, http.MethodPost, "querylog_clear", nil, nil))
}

// device 把 API 的內容轉成介面使用的欄位。
func device(m map[string]any) Device {
	on := func(k string) bool { b, _ := m[k].(bool); return b }
	list := func(k string) []string {
		out := []string{}
		vs, _ := m[k].([]any)
		for _, v := range vs {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	name, _ := m["name"].(string)
	search, _ := m["safe_search"].(map[string]any)
	s, _ := search["enabled"].(bool)
	return Device{Name: name, IDs: list("ids"), Own: !on("use_global_settings"), Filter: on("filtering_enabled"), Safe: on("safebrowsing_enabled"), Parental: on("parental_enabled"),
		Search: s, OwnBlock: !on("use_global_blocked_services"), Services: list("blocked_services")}
}

// Check 檢查並整理裝置設定。
func (d *Device) Check() error {
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" || len(d.Name) > 100 || strings.ContainsFunc(d.Name, unicode.IsControl) {
		return errors.New("請填寫裝置名稱（最多 100 個位元組）")
	}
	ids, err := lines(d.IDs, 100)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return errors.New("請至少填一個 IP、網段或 MAC")
	}
	d.IDs = ids
	return nil
}

// SetDevice 新增或修改裝置。old 是原本的名稱；空白代表新增。介面沒有列出的設定保留。
func (c *Client) SetDevice(ctx context.Context, old string, d Device) error {
	if err := c.checkServices(ctx, d.Services); err != nil {
		return unavailable(err)
	}
	m := map[string]any{"tags": []string{}, "upstreams": []string{}}
	if old != "" {
		var cl struct {
			Clients []map[string]any `json:"clients"`
		}
		if err := c.do(ctx, "clients", nil, &cl); err != nil {
			return unavailable(err)
		}
		i := slices.IndexFunc(cl.Clients, func(x map[string]any) bool { return x["name"] == old })
		if i < 0 {
			return errors.New("找不到這台裝置，可能已被其他人移除")
		}
		m = cl.Clients[i]
	}
	search, ok := m["safe_search"].(map[string]any)
	if !ok {
		search = map[string]any{"bing": true, "duckduckgo": true, "ecosia": true, "google": true, "pixabay": true, "yandex": true, "youtube": true}
		m["safe_search"] = search
	}
	search["enabled"] = d.Search
	m["name"], m["ids"], m["use_global_settings"], m["use_global_blocked_services"], m["blocked_services"] = d.Name, d.IDs, !d.Own, !d.OwnBlock, nonNil(d.Services)
	m["filtering_enabled"], m["safebrowsing_enabled"], m["parental_enabled"] = d.Filter, d.Safe, d.Parental
	if old == "" {
		return unavailable(c.do(ctx, "clients/add", m, nil))
	}
	return unavailable(c.do(ctx, "clients/update", map[string]any{"name": old, "data": m}, nil))
}

// RemoveDevice 移除一台裝置的個別設定。
func (c *Client) RemoveDevice(ctx context.Context, name string) error {
	return unavailable(c.do(ctx, "clients/delete", map[string]any{"name": name}, nil))
}

// slow 是需要下載資料的操作可以使用的時間。
const slow = 90 * time.Second
