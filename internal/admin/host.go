package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"scrubd/internal/hostctl"
	"scrubd/internal/httpx"
	"scrubd/internal/loginguard"
)

// hostRoutes 登記主機維護的 API。內容會透露系統版本與帳號，因此連檢視都只開放給管理員。
func (s *Server) hostRoutes(admin func(string, handlerFunc)) {
	admin("GET /api/host", s.getHostStatus)
	admin("GET /api/host/log", s.getHostLog)
	admin("POST /api/host/settings", s.setHost)
	admin("POST /api/host/update", s.updateHost)
	admin("POST /api/host/reboot", s.approveReboot)
	admin("POST /api/host/reboot/cancel", s.cancelReboot)
	admin("POST /api/host/lock", s.lockHost)
	admin("POST /api/host/code", s.renewCode)
	admin("GET /api/host/identity", s.getIdentity)
	admin("POST /api/host/identity", s.setIdentity)
	admin("GET /api/host/network", s.getNetwork)
	admin("GET /api/host/network/state", s.getNetworkState)
	admin("POST /api/host/network", s.setNetwork)
	admin("POST /api/host/network/confirm", s.answerNetwork("confirm"))
	admin("POST /api/host/network/revert", s.answerNetwork("revert"))
	admin("POST /api/host/network/dismiss", s.answerNetwork("dismiss"))
}

// hostCall 呼叫主機維護服務，並把錯誤轉成可以顯示的訊息。
func (s *Server) hostCall(c call, path string, in, out any) error {
	// 動作開始後不隨瀏覽器斷線而中止。
	if err := s.d.Host.Call(context.WithoutCancel(c.r.Context()), path, in, out); err != nil {
		return httpx.Bad(err)
	}
	return nil
}

// stepUp 要求再輸入一次動態碼，避免有人利用沒有登出的瀏覽器執行影響整台主機的動作。
func (s *Server) stepUp(c call, code string) error {
	u, tk := c.sess.User, "totp:"+c.sess.User.Name
	if s.fails.Locked(tk) {
		return httpx.APIError{Code: http.StatusTooManyRequests, Msg: "動態碼錯誤次數過多，請稍後再試"}
	}
	if !s.totp.Verify(u.Name, u.TOTPSecret, code) {
		if s.fails.Add(tk) {
			s.d.Events.Add("alert", "admin", "管理帳號 %s 動態碼連續錯誤，暫時鎖定", u.Name)
		}
		return httpx.Bad(errors.New("動態碼不正確；每個動態碼只能使用一次，剛用過請等下一個"))
	}
	s.fails.Reset(tk)
	return nil
}

// lockCheck 是一項關閉登入前的檢查。
type lockCheck struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

// lockChecks 確認關閉主機登入之後，管理者仍然能連到這個介面。
func (s *Server) lockChecks(c call) []lockCheck {
	direct := !loginguard.Local(httpx.Source(c.r), httpx.Local(c.r)) && !proxied(c.r)
	host, _, _ := net.SplitHostPort(s.cfg.Listen)
	a, err := netip.ParseAddr(host)
	open := host != "localhost" && (err != nil || !a.IsLoopback())
	return []lockCheck{
		{open, "管理介面可以從網路連入，不需要先用 SSH 轉送"},
		{direct, "你目前是直接連到管理介面，不是經由 SSH 轉送或本機的代理"},
	}
}

// getHostStatus 回傳主機狀態與關閉登入前的檢查。
func (s *Server) getHostStatus(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var st hostctl.Status
	if err := s.hostCall(c, "status", nil, &st); err != nil {
		return nil, err
	}
	return struct {
		hostctl.Status
		Checks []lockCheck `json:"checks"`
	}{st, s.lockChecks(c)}, nil
}

// getHostLog 回傳最近一次更新的完整過程。
func (s *Server) getHostLog(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var out struct {
		Text string `json:"text"`
	}
	err := s.hostCall(c, "log", nil, &out)
	return out, err
}

// setHost 修改自動更新與定時重新開機。
func (s *Server) setHost(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var in hostctl.Settings
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, s.audited(c, "host.schedule", "", fmt.Sprintf("%+v", in), func() error { return s.hostCall(c, "settings", in, nil) })
}

// updateHost 立即更新套件，或升級本系統。升級會更換防護程式，因此需要動態碼。
func (s *Server) updateHost(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var in struct {
		Self bool   `json:"self"`
		Code string `json:"code"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	kind := "packages"
	if in.Self {
		kind = "self"
		if err := s.stepUp(c, in.Code); err != nil {
			return nil, err
		}
	}
	return ok, s.audited(c, "host.update.start", kind, "", func() error { return s.hostCall(c, "update/"+kind, struct{}{}, nil) })
}

// approveReboot 確認重新開機。kernel 是管理者在畫面上看到的新核心，與實際不同時會被拒絕。
func (s *Server) approveReboot(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var in struct {
		Code   string    `json:"code"`
		Kernel string    `json:"kernel"`
		At     time.Time `json:"at"` // 零值代表立刻
		Force  bool      `json:"force"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.stepUp(c, in.Code); err != nil {
		return nil, err
	}
	when := "立刻"
	if !in.At.IsZero() {
		when = in.At.Local().Format("2006-01-02 15:04")
	}
	return ok, s.audited(c, "host.reboot.approve", in.Kernel, when, func() error {
		return s.hostCall(c, "reboot", map[string]any{"at": in.At, "kernel": in.Kernel, "by": c.sess.User.Name, "force": in.Force}, nil)
	})
}

// cancelReboot 取消已確認、還沒執行的重新開機。
func (s *Server) cancelReboot(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	return ok, s.audited(c, "host.reboot.cancel", "", "", func() error { return s.hostCall(c, "reboot/cancel", struct{}{}, nil) })
}

// lockHost 關閉主機的所有登入，並回傳只顯示一次的救援碼。
func (s *Server) lockHost(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var in struct {
		Code     string `json:"code"`
		Hostname string `json:"hostname"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	for _, x := range s.lockChecks(c) {
		if !x.OK {
			return nil, httpx.Bad(errors.New("還不能關閉主機登入，否則你會無法管理這台主機。需要：" + x.Text))
		}
	}
	// 名稱剛改完、主程式還沒重新啟動時，兩者會短暫不同；以重新啟動後的為準。
	if name, err := os.Hostname(); err != nil || in.Hostname != name {
		return nil, httpx.Bad(errors.New("主機名稱不符"))
	}
	if err := s.stepUp(c, in.Code); err != nil {
		return nil, err
	}
	out := map[string]string{}
	err := s.audited(c, "host.lock.request", "", "", func() error { return s.hostCall(c, "lock", map[string]string{"by": c.sess.User.Name}, &out) })
	return out, err
}

// renewCode 產生新的救援碼，舊的立刻失效。
func (s *Server) renewCode(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.stepUp(c, in.Code); err != nil {
		return nil, err
	}
	out := map[string]string{}
	return out, s.audited(c, "host.code", "", "", func() error { return s.hostCall(c, "code", struct{}{}, &out) })
}
