package admin

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"scrubd/internal/adguard"
	"scrubd/internal/dnsfilter"
	"scrubd/internal/httpx"
)

// 本檔是 DNS 過濾的操作：開關、更新、上游、名單、規則、裝置與紀錄。全部只開放給管理員，並寫入稽核。

// dnsRoutes 登記 DNS 的操作。add 會要求管理員身分。
func (s *Server) dnsRoutes(add func(string, handlerFunc)) {
	add("GET /api/dns/settings", s.dnsSettings)
	add("GET /api/dns/update", s.dnsUpdateState)
	add("POST /api/dns/service", dnsDo(s, "dns.service", s.setDNSService))
	add("POST /api/dns/update", dnsDo(s, "dns.update", func(c call, _ struct{}) (string, func(context.Context) error, error) {
		return "", func(ctx context.Context) error { return s.d.DNS.Control(ctx, adguard.Change{Update: true}) }, nil
	}))
	add("POST /api/dns/block", dnsDo(s, "dns.domain", s.setDNSDomain))
	add("POST /api/dns/upstream", dnsDo(s, "dns.upstream", func(c call, u dnsfilter.Upstream) (string, func(context.Context) error, error) {
		return strings.Join(u.Upstream, "、"), func(ctx context.Context) error { return s.d.DNS.SetUpstream(ctx, u) }, u.Check()
	}, (*dnsfilter.Upstream).Check))
	add("POST /api/dns/upstream/test", s.testDNSUpstream)
	add("POST /api/dns/lists", dnsDo(s, "dns.list", s.setDNSList))
	add("POST /api/dns/rules", dnsDo(s, "dns.rules", s.setDNSRules))
	add("POST /api/dns/rewrites", dnsDo(s, "dns.rewrite", s.setDNSRewrite))
	add("POST /api/dns/services", dnsDo(s, "dns.services", func(c call, in struct {
		IDs []string `json:"ids"`
	}) (string, func(context.Context) error, error) {
		return strings.Join(in.IDs, "、"), func(ctx context.Context) error { return s.d.DNS.SetServices(ctx, in.IDs) }, nil
	}))
	add("POST /api/dns/protect", dnsDo(s, "dns.protect", func(c call, p dnsfilter.Protect) (string, func(context.Context) error, error) {
		return "", func(ctx context.Context) error { return s.d.DNS.SetProtect(ctx, p) }, nil
	}))
	add("POST /api/dns/devices", dnsDo(s, "dns.device", s.setDNSDevice))
	add("POST /api/dns/history", dnsDo(s, "dns.history", s.setDNSHistory))
}

// dnsDo 包裝一項變更：解析輸入、檢查內容、寫入稽核後執行。
//
// plan 回傳對象與實際動作；內容不正確時回傳錯誤，不會執行也不會寫入稽核。fix 會在 plan 之前整理輸入。
func dnsDo[T any](s *Server, action string, plan func(call, T) (string, func(context.Context) error, error), fix ...func(*T) error) handlerFunc {
	return func(c call) (any, error) {
		if s.d.DNS == nil {
			return nil, errOff
		}
		var in T
		if err := httpx.Decode(c.r, &in); err != nil {
			return nil, err
		}
		for _, f := range fix {
			if err := f(&in); err != nil {
				return nil, httpx.Bad(err)
			}
		}
		object, run, err := plan(c, in)
		if err != nil {
			return nil, httpx.Bad(err)
		}
		detail, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		text := string(detail)
		if len(text) > 2000 {
			text = strings.ToValidUTF8(text[:2000], "") + "…"
		}
		// 不隨瀏覽器斷線而中止，避免只做一半。
		ctx := context.WithoutCancel(c.r.Context())
		if err := s.audited(c, action, object, text, func() error { return run(ctx) }); err != nil {
			if e := (httpx.APIError{}); errors.As(err, &e) {
				return nil, e
			}
			return nil, httpx.Bad(err)
		}
		return ok, nil
	}
}

// dnsSettings 回傳 DNS 設定頁的內容。
func (s *Server) dnsSettings(c call) (any, error) {
	if s.d.DNS == nil {
		return nil, errOff
	}
	out := struct {
		*dnsfilter.Settings
		Service *dnsfilter.Service `json:"service"`
	}{Service: s.d.DNS.Service(c.r.Context())}
	if out.Service != nil && out.Service.Phase != adguard.Running {
		return out, nil // 沒有執行時只有開關可以操作
	}
	var err error
	out.Settings, err = s.d.DNS.Settings(c.r.Context())
	return out, err
}

// dnsUpdateState 回傳 AdGuard Home 的版本與更新狀態。
func (s *Server) dnsUpdateState(c call) (any, error) {
	if s.d.DNS == nil {
		return nil, errOff
	}
	if v := s.d.DNS.Service(c.r.Context()); v != nil {
		return v, nil
	}
	return nil, errOff
}

// setDNSService 開關 DNS 過濾或自動更新。
func (s *Server) setDNSService(_ call, in struct {
	Enabled    *bool `json:"enabled"`
	AutoUpdate *bool `json:"auto_update"`
}) (string, func(context.Context) error, error) {
	if in.Enabled != nil && !*in.Enabled && s.d.Policy != nil && s.d.Policy.Get().Policy.DNS.Enabled {
		return "", nil, errors.New("強制 DNS 啟用中，停用 DNS 過濾會讓內部裝置無法上網。請先停用強制 DNS")
	}
	return "", func(ctx context.Context) error {
		return s.d.DNS.Control(ctx, adguard.Change{Enabled: in.Enabled, AutoUpdate: in.AutoUpdate})
	}, nil
}

// setDNSDomain 封鎖、放行一個網域，或取消兩者。
func (s *Server) setDNSDomain(_ call, in struct {
	Domain string `json:"domain"`
	Action string `json:"action"`
}) (string, func(context.Context) error, error) {
	d, err := dnsfilter.NormalizeDomain(in.Domain)
	if err == nil && !slices.Contains([]string{"block", "allow", ""}, in.Action) {
		err = errors.New("動作不正確")
	}
	return d, func(ctx context.Context) error { return s.d.DNS.SetDomain(ctx, d, in.Action) }, err
}

// testDNSUpstream 測試上游 DNS，不儲存。
func (s *Server) testDNSUpstream(c call) (any, error) {
	if s.d.DNS == nil {
		return nil, errOff
	}
	var u dnsfilter.Upstream
	if err := httpx.Decode(c.r, &u); err != nil {
		return nil, err
	}
	if err := u.Check(); err != nil {
		return nil, httpx.Bad(err)
	}
	return s.d.DNS.TestUpstream(c.r.Context(), u)
}

// setDNSList 新增、啟停、移除或更新過濾名單。
func (s *Server) setDNSList(_ call, in struct {
	Action  string `json:"action"` // add、set、remove、refresh、hours
	Name    string `json:"name"`
	URL     string `json:"url"`
	Allow   bool   `json:"allow"`
	Enabled bool   `json:"enabled"`
	Hours   int    `json:"hours"`
}) (string, func(context.Context) error, error) {
	d := s.d.DNS
	switch in.Action {
	case "refresh":
		return "全部", d.RefreshLists, nil
	case "hours":
		if !slices.Contains(dnsfilter.Hours, in.Hours) {
			return "", nil, errors.New("更新間隔不正確")
		}
		return "", func(ctx context.Context) error { return d.SetListHours(ctx, in.Hours) }, nil
	case "remove":
		return in.URL, func(ctx context.Context) error { return d.RemoveList(ctx, in.URL, in.Allow) }, nil
	case "set":
		return in.URL, func(ctx context.Context) error { return d.SetList(ctx, in.Name, in.URL, in.Allow, in.Enabled) }, nil
	case "add":
		u, err := dnsfilter.ListURL(in.URL)
		name := strings.TrimSpace(in.Name)
		if err == nil && (name == "" || len(name) > 200) {
			err = errors.New("請填寫名單名稱")
		}
		return u, func(ctx context.Context) error { return d.AddList(ctx, name, u, in.Allow) }, err
	}
	return "", nil, errors.New("動作不正確")
}

// setDNSRules 儲存進階規則。
func (s *Server) setDNSRules(_ call, in struct {
	Rules []string `json:"rules"`
}) (string, func(context.Context) error, error) {
	rules, err := dnsfilter.CheckRules(in.Rules)
	return "", func(ctx context.Context) error { return s.d.DNS.SetRules(ctx, rules) }, err
}

// setDNSRewrite 新增或移除自訂解析。
func (s *Server) setDNSRewrite(_ call, in struct {
	dnsfilter.Rewrite
	Remove bool `json:"remove"`
}) (string, func(context.Context) error, error) {
	r := in.Rewrite
	var err error
	if !in.Remove { // 移除時照原樣送出，格式較特殊的既有項目才刪得掉
		err = r.Check()
	}
	return r.Domain, func(ctx context.Context) error { return s.d.DNS.SetRewrite(ctx, r, !in.Remove) }, err
}

// setDNSDevice 新增、修改或移除裝置的個別設定。
func (s *Server) setDNSDevice(_ call, in struct {
	Old    string           `json:"old"`
	Remove bool             `json:"remove"`
	Device dnsfilter.Device `json:"device"`
}) (string, func(context.Context) error, error) {
	if in.Remove {
		return in.Old, func(ctx context.Context) error { return s.d.DNS.RemoveDevice(ctx, in.Old) }, nil
	}
	d := in.Device
	err := d.Check()
	return d.Name, func(ctx context.Context) error { return s.d.DNS.SetDevice(ctx, in.Old, d) }, err
}

// setDNSHistory 設定查詢紀錄，或刪除全部紀錄。
func (s *Server) setDNSHistory(_ call, in struct {
	dnsfilter.History
	Clear bool `json:"clear"`
}) (string, func(context.Context) error, error) {
	if in.Clear {
		return "刪除全部", s.d.DNS.ClearHistory, nil
	}
	if in.Days < 1 || in.Days > 90 {
		return "", nil, errors.New("保存天數必須介於 1 與 90")
	}
	return "", func(ctx context.Context) error { return s.d.DNS.SetHistory(ctx, in.History) }, nil
}
