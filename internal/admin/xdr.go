package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"scrubd/internal/cases"
	"scrubd/internal/edr"
	"scrubd/internal/httpx"
	"scrubd/internal/notify"
	"scrubd/internal/policy"
	"scrubd/internal/scrub"
)

// 角色由低到高。值班人員（analyst）可以處理案件、封鎖案件中的來源與隔離主機，
// 但不能修改防火牆、通知或帳號等設定。
const (
	roleViewer = iota
	roleAnalyst
	roleAdmin
)

// roleLevel 把角色名稱轉成等級；不認得的名稱只有最低權限。
func roleLevel(role string) int {
	switch role {
	case "admin":
		return roleAdmin
	case "analyst":
		return roleAnalyst
	}
	return roleViewer
}

// xdrRoutes 掛上案件、主機與通知的 API。
// 案件與主機的內容包含命令列與帳號，因此連查看都需要值班人員以上的角色。
func (s *Server) xdrRoutes(mux *http.ServeMux) {
	duty := func(pattern string, h handlerFunc) { mux.Handle(pattern, s.guarded(roleAnalyst, h)) }
	admin := func(pattern string, h handlerFunc) { mux.Handle(pattern, s.guarded(roleAdmin, h)) }

	duty("GET /api/cases", s.listCases)
	duty("GET /api/cases/{id}", s.getCase)
	duty("POST /api/cases/update", s.updateCase)
	duty("POST /api/cases/block", s.blockFromCase)
	duty("GET /api/cases/settings", func(call) (any, error) { return s.d.Cases.Settings(), nil })
	admin("POST /api/cases/settings", s.setCaseFlow)
	duty("POST /api/cases/mutes", s.addMute)
	duty("POST /api/cases/mutes/delete", s.deleteMute)

	duty("GET /api/hosts", s.listHosts)
	duty("GET /api/hosts/{id}", s.getHost)
	duty("POST /api/hosts/isolate", s.isolateHost)
	duty("POST /api/hosts/kill", s.killHostProcess)
	admin("POST /api/hosts/token", s.newHostToken)
	admin("POST /api/hosts/remove", s.removeHost)
	admin("POST /api/hosts/settings", s.setHostSettings)

	// 通道設定包含聊天室與信箱等聯絡資訊，只開放給管理員。
	admin("GET /api/notify", func(call) (any, error) { return s.d.Notify.List(), nil })
	admin("POST /api/notify", s.saveChannel)
	admin("GET /api/notify/limits", func(call) (any, error) { return s.d.Notify.Limits(), nil })
	admin("POST /api/notify/limits", s.setNotifyLimits)
	admin("GET /api/notify/history", func(call) (any, error) { return s.d.Notify.History(), nil })
	admin("POST /api/notify/delete", s.deleteChannel)
	admin("POST /api/notify/test", s.testChannel)
}

// bad 把模組回報的輸入錯誤轉成 400；nil 維持 nil。
func bad(err error) error {
	if err == nil {
		return nil
	}
	return httpx.Bad(err)
}

// listCases 列出案件與統計。
func (s *Server) listCases(c call) (any, error) {
	list, stats := s.d.Cases.List(c.r.URL.Query().Get("closed") == "1", 200)
	return map[string]any{"cases": list, "stats": stats}, nil
}

// getCase 回傳案件內容，以及相關主機與來源目前的狀態。
func (s *Server) getCase(c call) (any, error) {
	x, err := s.d.Cases.Get(c.r.PathValue("id"))
	if err != nil {
		return nil, httpx.APIError{Code: http.StatusNotFound, Msg: err.Error()}
	}
	type host struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Isolated bool   `json:"isolated"`
	}
	hosts := []host{}
	if s.d.EDR != nil {
		for _, n := range x.Hosts {
			if id, on, ok := s.d.EDR.Find(n); ok {
				hosts = append(hosts, host{id, n, on})
			}
		}
	}
	blocked := map[string]bool{}
	var from []netip.Addr
	for _, p := range x.Sources {
		blocked[p.String()] = s.d.Guard.Denied(p.Addr())
		from = append(from, p.Addr())
	}
	return map[string]any{"case": x, "agents": hosts, "blocked": blocked, "origins": s.origins(from)}, nil
}

// updateCase 變更狀態、指派、嚴重度或加入備註。
func (s *Server) updateCase(c call) (any, error) {
	var in struct {
		ID string `json:"id"`
		cases.Update
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	err := s.audited(c, "case.update", in.ID, in.Status+" "+in.Resolution, func() error { return s.d.Cases.Change(in.ID, c.sess.User.Name, in.Update) })
	return ok, bad(err)
}

// blockFromCase 封鎖案件中的來源。值班人員只能封鎖案件列出的位址。
func (s *Server) blockFromCase(c call) (any, error) {
	var in struct {
		ID      string       `json:"id"`
		Source  netip.Prefix `json:"source"`
		Minutes int          `json:"minutes"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if in.Minutes < 1 || in.Minutes > 525600 {
		return nil, httpx.Bad(errors.New("時間不合法"))
	}
	if err := s.d.Cases.HasSource(in.ID, in.Source); err != nil {
		return nil, httpx.Bad(err)
	}
	if policy.NormalizePrefix(in.Source).Contains(httpx.Source(c.r)) {
		return nil, httpx.Bad(errors.New("這會封鎖你自己目前的連線"))
	}
	err := s.audited(c, "admin.block", in.Source.String(), "案件 "+in.ID, func() error {
		return s.d.Guard.Block(c.r.Context(), in.Source, time.Duration(in.Minutes)*time.Minute, "admin", "案件 "+in.ID)
	})
	if errors.Is(err, scrub.ErrAllowlisted) || errors.Is(err, scrub.ErrTooWide) || errors.Is(err, scrub.ErrFull) {
		return nil, httpx.Bad(err)
	}
	if err != nil {
		return nil, err
	}
	s.d.Cases.Record(in.ID, c.sess.User.Name, "封鎖來源 "+in.Source.String())
	return ok, nil
}

// setCaseFlow 修改接手期限與自動隔離。
func (s *Server) setCaseFlow(c call) (any, error) {
	var in struct {
		AckMinutes  [5]int `json:"ack_minutes"`
		AutoIsolate bool   `json:"auto_isolate"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	detail := "自動隔離：關閉"
	if in.AutoIsolate {
		detail = "自動隔離：開啟"
	}
	return ok, bad(s.audited(c, "case.settings", "", detail, func() error { return s.d.Cases.SetFlow(in.AckMinutes, in.AutoIsolate) }))
}

// addMute 新增忽略規則。
func (s *Server) addMute(c call) (any, error) {
	var in struct {
		Host   string `json:"host"`
		Rule   string `json:"rule"`
		Target string `json:"target"`
		Reason string `json:"reason"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	x := cases.Mute{Host: in.Host, Rule: in.Rule, Target: in.Target, Reason: in.Reason}
	return ok, bad(s.audited(c, "case.mute", in.Rule, in.Host+" "+in.Target+" "+in.Reason, func() error { return s.d.Cases.AddMute(x, c.sess.User.Name) }))
}

// decodeID 解析只有編號的請求。
func decodeID(c call) (string, error) {
	var in struct {
		ID string `json:"id"`
	}
	err := httpx.Decode(c.r, &in)
	return in.ID, err
}

// deleteMute 刪除忽略規則。
func (s *Server) deleteMute(c call) (any, error) {
	id, err := decodeID(c)
	if err != nil {
		return nil, err
	}
	return ok, bad(s.audited(c, "case.unmute", id, "", func() error { return s.d.Cases.DeleteMute(id) }))
}

// listHosts 列出主機、設定與可下載的代理程式。
func (s *Server) listHosts(call) (any, error) {
	if s.d.EDR == nil {
		return nil, errOff
	}
	return map[string]any{"hosts": s.d.EDR.Hosts(), "settings": s.d.EDR.Settings(), "packages": s.d.EDR.Packages(), "port": s.d.EDR.Port()}, nil
}

// getHost 回傳單一主機與最近的發現。
func (s *Server) getHost(c call) (any, error) {
	if s.d.EDR == nil {
		return nil, errOff
	}
	v, err := s.d.EDR.Host(c.r.PathValue("id"))
	if err != nil {
		return nil, httpx.APIError{Code: http.StatusNotFound, Msg: err.Error()}
	}
	return v, nil
}

// isolateHost 隔離主機或解除隔離；從案件操作時一併寫進案件。
func (s *Server) isolateHost(c call) (any, error) {
	if s.d.EDR == nil {
		return nil, errOff
	}
	var in struct {
		ID     string `json:"id"`
		On     bool   `json:"on"`
		Reason string `json:"reason"`
		Case   string `json:"case"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	h, err := s.d.EDR.Host(in.ID)
	if err != nil {
		return nil, httpx.Bad(err)
	}
	action, text := "host.release", "解除隔離主機 "+h.Name
	if in.On {
		action, text = "host.isolate", "隔離主機 "+h.Name
	}
	if err := s.audited(c, action, h.Name, in.Case+" "+in.Reason, func() error { return s.d.EDR.SetIsolated(in.ID, in.On, in.Reason) }); err != nil {
		return nil, httpx.Bad(err)
	}
	s.d.Cases.Record(in.Case, c.sess.User.Name, text)
	return ok, nil
}

// killHostProcess 要求代理結束它回報過的程序。
func (s *Server) killHostProcess(c call) (any, error) {
	if s.d.EDR == nil {
		return nil, errOff
	}
	var in struct {
		ID    string `json:"id"`
		PID   int    `json:"pid"`
		Start uint64 `json:"pid_start,string"` // 超過 JavaScript 整數精度，以文字傳送
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	h, err := s.d.EDR.Host(in.ID)
	if err != nil {
		return nil, httpx.Bad(err)
	}
	detail := ""
	for _, f := range h.Findings {
		if f.PID == in.PID && f.Start == in.Start {
			detail = f.Target
		}
	}
	return ok, bad(s.audited(c, "host.kill", h.Name, detail, func() error { return s.d.EDR.Kill(in.ID, in.PID, in.Start) }))
}

// newHostToken 產生註冊碼；原文只回傳這一次，也不寫入稽核。
func (s *Server) newHostToken(c call) (any, error) {
	if s.d.EDR == nil {
		return nil, errOff
	}
	var in struct {
		Hours int `json:"hours"`
		Uses  int `json:"uses"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	var token string
	var expires time.Time
	err := s.audited(c, "host.token", "", "", func() (err error) {
		token, expires, err = s.d.EDR.NewToken(time.Duration(in.Hours)*time.Hour, in.Uses)
		return err
	})
	if err != nil {
		return nil, httpx.Bad(err)
	}
	return map[string]any{"token": token, "expires": expires}, nil
}

// removeHost 移除主機。
func (s *Server) removeHost(c call) (any, error) {
	if s.d.EDR == nil {
		return nil, errOff
	}
	id, err := decodeID(c)
	if err != nil {
		return nil, err
	}
	h, err := s.d.EDR.Host(id)
	if err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, bad(s.audited(c, "host.remove", h.Name, id, func() error { return s.d.EDR.Remove(id) }))
}

// setHostSettings 修改監看路徑與隔離期間允許的網段。
func (s *Server) setHostSettings(c call) (any, error) {
	if s.d.EDR == nil {
		return nil, errOff
	}
	var in edr.Settings
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	return ok, bad(s.audited(c, "host.settings", "", "", func() error { return s.d.EDR.SetSettings(in) }))
}

// saveChannel 新增或修改通知通道。稽核不記錄密碼與金鑰。
func (s *Server) saveChannel(c call) (any, error) {
	var in notify.Channel
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	return ok, bad(s.audited(c, "notify.save", in.Name, in.Kind, func() error { return s.d.Notify.Save(in) }))
}

// setNotifyLimits 修改所有通道共用的通知閥值。
func (s *Server) setNotifyLimits(c call) (any, error) {
	var in notify.Limits
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("同類合併 %d 分鐘、累積 %d 件、等級 %d 以上不受上限", in.RepeatMinutes, in.MinEvents, in.Urgent)
	return ok, bad(s.audited(c, "notify.limits", "", detail, func() error { return s.d.Notify.SetLimits(in) }))
}

// deleteChannel 刪除通知通道。
func (s *Server) deleteChannel(c call) (any, error) {
	id, err := decodeID(c)
	if err != nil {
		return nil, err
	}
	return ok, bad(s.audited(c, "notify.delete", id, "", func() error { return s.d.Notify.Delete(id) }))
}

// testChannel 送出一則測試訊息並回報結果。
func (s *Server) testChannel(c call) (any, error) {
	var in notify.Channel
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	return ok, bad(s.audited(c, "notify.test", in.Name, in.Kind, func() error { return s.d.Notify.Test(c.r.Context(), in) }))
}
