package admin

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"scrubd/internal/httpx"
	"scrubd/internal/vulnscan"
)

// getVulns 回傳弱點掃描的狀態與結果。
func (s *Server) getVulns(call) (any, error) {
	if s.d.Vulns.Get() == nil {
		return nil, errOff
	}
	return s.d.Vulns.Get().View(), nil
}

// getVuln 回傳一項弱點的完整內容。
func (s *Server) getVuln(c call) (any, error) {
	if s.d.Vulns.Get() == nil {
		return nil, errOff
	}
	r, err := s.d.Vulns.Get().Detail(c.r.URL.Query().Get("key"))
	if err != nil {
		return nil, httpx.APIError{Code: http.StatusNotFound, Msg: err.Error()}
	}
	return r, nil
}

// exportVulns 以 CSV 下載弱點清單；下載行為會留下稽核。
func (s *Server) exportVulns(c call) (any, error) {
	if s.d.Vulns.Get() == nil {
		return nil, errOff
	}
	b, err := s.d.Vulns.Get().CSV()
	if err != nil {
		return nil, err
	}
	if err := s.audited(c, "vuln.export", "", "", func() error { return nil }); err != nil {
		return nil, err
	}
	h := c.w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="scrubd-vulnerabilities.csv"`)
	c.w.Write(b)
	return nil, nil
}

// vulnAction 解析要求、寫入稽核並執行；模組回傳的錯誤都是可以直接顯示給使用者的說明。
func vulnAction[T any](s *Server, c call, action string, object func(T) string, fn func(T) error) (any, error) {
	if s.d.Vulns.Get() == nil {
		return nil, errOff
	}
	var in T
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.audited(c, action, object(in), "", func() error { return fn(in) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// startVulnScan 開始掃描；範圍必須在設定檔登記的網段內。
func (s *Server) startVulnScan(c call) (any, error) {
	type input struct {
		Targets []netip.Prefix `json:"targets"`
		Full    bool           `json:"full"`
	}
	return vulnAction(s, c, "vuln.scan", func(in input) string {
		out := make([]string, 0, len(in.Targets))
		for _, p := range in.Targets[:min(len(in.Targets), 20)] {
			out = append(out, p.String())
		}
		return strings.Join(out, " ")
	}, func(in input) error { return s.d.Vulns.Get().Start(in.Targets, in.Full, c.sess.User.Name) })
}

// none 是沒有內容的要求。
type none struct{}

// nothing 是沒有對象的操作。
func nothing(none) string { return "" }

// cancelVulnScan 中止掃描。
func (s *Server) cancelVulnScan(c call) (any, error) {
	return vulnAction(s, c, "vuln.cancel", nothing, func(none) error { return s.d.Vulns.Get().Cancel() })
}

// refreshVulnDB 要求立即更新漏洞資料。
func (s *Server) refreshVulnDB(c call) (any, error) {
	return vulnAction(s, c, "vuln.refresh", nothing, func(none) error { return s.d.Vulns.Get().Refresh() })
}

// setVulnSchedule 修改定期掃描。
func (s *Server) setVulnSchedule(c call) (any, error) {
	return vulnAction(s, c, "vuln.schedule", func(in vulnscan.Schedule) string { return fmt.Sprintf("%+v", in) }, s.d.Vulns.Get().SetSchedule)
}

// acceptVuln 接受或重新提醒一項弱點。
func (s *Server) acceptVuln(c call) (any, error) {
	type input struct {
		Key    string `json:"key"`
		Reason string `json:"reason"`
		Days   int    `json:"days"` // 0 代表取消接受
	}
	return vulnAction(s, c, "vuln.accept", func(in input) string { return fmt.Sprintf("%.200s（%d 天）%.200s", in.Key, in.Days, in.Reason) },
		func(in input) error { return s.d.Vulns.Get().SetAccept(in.Key, in.Reason, c.sess.User.Name, in.Days) })
}

// forgetVulnHost 移除已經不存在的設備。
func (s *Server) forgetVulnHost(c call) (any, error) {
	type input struct {
		Addr netip.Addr `json:"addr"`
	}
	return vulnAction(s, c, "vuln.forget", func(in input) string { return in.Addr.String() }, func(in input) error { return s.d.Vulns.Get().Forget(in.Addr) })
}
