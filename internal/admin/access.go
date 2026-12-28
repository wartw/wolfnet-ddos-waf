package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/core"
	"scrubd/internal/httpx"
	"scrubd/internal/loginguard"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
	"scrubd/internal/scrub"
)

// loginOrigin 標記由管理介面登入失敗造成的防火牆封鎖，解除時才能和手動封鎖分開。
const loginOrigin = "admin-login"

// admitted 對每個請求檢查來源。連線建立時已經檢查過一次，這裡讓設定變更與新的封鎖
// 立刻對既有的連線與登入狀態生效。
func (s *Server) admitted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.gate.Admit(httpx.Source(r), httpx.Local(r)) {
			// 封鎖後要中斷連線，之後的重試會在交握之前就被拒絕。
			w.Header().Set("Connection", "close")
			httpx.WriteError(w, httpx.APIError{Code: http.StatusForbidden, Msg: "這個來源不可使用管理介面"})
			return
		}
		if proxied(r) && s.gate.Restricted() {
			httpx.WriteError(w, httpx.APIError{Code: http.StatusForbidden, Msg: "已限制登入來源，不可經由本機的代理連入，因為無法確認真正的來源"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// proxied 判斷請求是否經由本機的反向代理轉來。這種連線的來源看起來是本機，
// 若照樣放行，外部的人就能藉由代理繞過來源限制。
func proxied(r *http.Request) bool {
	if !loginguard.Local(httpx.Source(r), httpx.Local(r)) {
		return false
	}
	for _, k := range []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip", "Via"} {
		if r.Header.Get(k) != "" {
			return true
		}
	}
	return false
}

// loginFailed 記錄一次登入失敗並視情況封鎖來源，回傳要顯示的錯誤。
func (s *Server) loginFailed(r *http.Request) error {
	src := httpx.Source(r)
	res, err := s.gate.Fail(src, httpx.Local(r))
	if err != nil {
		slog.Error("登入封鎖無法存檔，重新啟動後會失效", "err", err)
	}
	s.d.Events.Add("warn", "admin", "%s 登入管理介面失敗", src)
	s.d.Events.Incident(core.Incident{Source: platform.SourceOf(src), Kind: core.KindAdminLogin, Module: "admin", Target: "管理介面", Blocked: res.Ban != nil})
	if !res.Exempt { // 信任的來源不可被關聯引擎封鎖，否則仍會被擋在外面
		s.d.Guard.Report(r.Context(), scrub.Signal{Source: src, Origin: loginOrigin, Kind: "admin_login", Weight: res.Weight, Detail: "管理介面登入失敗"})
	}
	if res.Ban == nil {
		return httpx.APIError{Code: http.StatusUnauthorized, Msg: "帳號、密碼或動態碼不正確"}
	}
	d := res.Ban.Until.Sub(res.Ban.Since)
	s.d.Events.Add("warn", "admin", "%s 登入失敗次數過多，封鎖管理介面 %s（第 %d 次）", res.Ban.Prefix, spell(d), res.Ban.Count)
	if err := s.d.Log.Write(audit.Record{Actor: "system", Action: "access.ban", Object: res.Ban.Prefix.String(), Detail: spell(d)}); err != nil {
		slog.Error("稽核寫入失敗", "err", err) // 封鎖屬於防護動作，稽核失敗時仍要生效
	}
	return httpx.APIError{Code: http.StatusTooManyRequests, Msg: "失敗次數過多，已封鎖 " + spell(d)}
}

// spell 把時間寫成容易閱讀的中文。
func spell(d time.Duration) string {
	m := int(d / time.Minute)
	var out []string
	for _, u := range []struct {
		size int
		name string
	}{{1440, "天"}, {60, "小時"}, {1, "分鐘"}} {
		if n := m / u.size; n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, u.name))
			m %= u.size
		}
	}
	return strings.Join(out, " ")
}

// getAccess 回傳登入來源限制、封鎖中的來源與目前操作者的位址。
func (s *Server) getAccess(c call) (any, error) {
	st, src := s.gate.Status(), httpx.Source(c.r)
	var from []netip.Addr
	for _, b := range st.Bans {
		from = append(from, b.Prefix.Addr())
	}
	for _, d := range st.Denied {
		from = append(from, d.Addr)
	}
	return struct {
		loginguard.Status
		You     netip.Addr `json:"you"`
		Local   bool       `json:"local"` // 從本機（SSH 轉送）連入，不受限制
		Proxied bool       `json:"proxied"`
		Listen  string     `json:"listen"`
		Origins any        `json:"origins"`
	}{st, src, loginguard.Local(src, httpx.Local(c.r)), proxied(c.r), s.cfg.Listen, s.origins(from)}, nil
}

// accessEntry 是介面送來的一筆名單，可以是單一 IP 或網段。
type accessEntry struct {
	Prefix string `json:"prefix"`
	Note   string `json:"note"`
}

// parseEntries 解析名單，並指出是哪一筆不正確。
func parseEntries(in []accessEntry) ([]loginguard.Entry, error) {
	var out []loginguard.Entry
	for _, e := range in {
		p, err := netip.ParsePrefix(e.Prefix)
		if err != nil {
			a, aerr := netip.ParseAddr(e.Prefix)
			if aerr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("「%s」不是正確的 IP 或網段", e.Prefix)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, loginguard.Entry{Prefix: p, Note: e.Note})
	}
	return out, nil
}

// setAccess 儲存並立即套用登入限制。會擋住操作者自己的設定一律拒絕。
func (s *Server) setAccess(c call) (any, error) {
	var in struct {
		Allow       []accessEntry `json:"allow"`
		Trusted     []accessEntry `json:"trusted"`
		MaxFailures int           `json:"max_failures"`
		Window      int           `json:"window"`
		Ban         int           `json:"ban"`
		BanMax      int           `json:"ban_max"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	set := loginguard.Settings{MaxFailures: in.MaxFailures, Window: in.Window, Ban: in.Ban, BanMax: in.BanMax}
	var err error
	if set.Allow, err = parseEntries(in.Allow); err != nil {
		return nil, httpx.Bad(err)
	}
	if set.Trusted, err = parseEntries(in.Trusted); err != nil {
		return nil, httpx.Bad(err)
	}
	if err := set.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	if len(set.Allow) > 0 && proxied(c.r) {
		return nil, httpx.Bad(errors.New("你正經由本機的代理連入，限制來源後會立刻被擋在外面；請改用直接連線或 SSH 轉送"))
	}
	detail := fmt.Sprintf("允許 %s；信任 %s；%d 分鐘內失敗 %d 次封鎖 %d 分鐘，上限 %d 分鐘",
		names(set.Allow, "不限"), names(set.Trusted, "無"), set.Window, set.MaxFailures, set.Ban, set.BanMax)
	err = s.audited(c, "access.set", "", detail, func() error {
		return s.gate.Set(set, httpx.Source(c.r), httpx.Local(c.r))
	})
	if errors.Is(err, loginguard.ErrSelf) {
		return nil, httpx.Bad(loginguard.ErrSelf)
	}
	if err != nil {
		return nil, err
	}
	if s.d.Ports != nil {
		s.d.Ports.Kick() // 主機防火牆只對名單內的來源放行，名單改變時要跟著更新
	}
	return ok, nil
}

// names 把名單寫成稽核說明。
func names(list []loginguard.Entry, empty string) string {
	if len(list) == 0 {
		return empty
	}
	out := make([]string, len(list))
	for i, e := range list {
		out[i] = e.Prefix.String()
	}
	return strings.Join(out, "、")
}

// unbanLogin 解除登入封鎖；同一原因造成的防火牆封鎖也一併解除，手動封鎖則保留。
func (s *Server) unbanLogin(c call) (any, error) {
	var in struct {
		Prefix netip.Prefix `json:"prefix"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	p := policy.NormalizePrefix(in.Prefix)
	err := s.audited(c, "access.unban", p.String(), "", func() error {
		if err := s.gate.Unban(p); err != nil {
			return err
		}
		for _, e := range s.d.Guard.List() {
			if e.Prefix == p && e.Origin == loginOrigin {
				return s.d.Guard.Unblock(context.WithoutCancel(c.r.Context()), p, c.sess.User.Name)
			}
		}
		return nil
	})
	if errors.Is(err, loginguard.ErrNotBanned) {
		return nil, httpx.Bad(loginguard.ErrNotBanned)
	}
	if err != nil {
		return nil, err
	}
	return ok, nil
}
