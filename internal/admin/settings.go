package admin

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"rsc.io/qr"

	"scrubd/internal/authn"
	"scrubd/internal/bastion"
	"scrubd/internal/config"
	"scrubd/internal/httpx"
	"scrubd/internal/settings"
)

// settingsRoutes 登記系統設定與帳號的 API；除了修改自己的密碼，一律只開放給管理員。
func (s *Server) settingsRoutes(view, admin func(string, handlerFunc)) {
	view("POST /api/me/password", s.changeOwnPassword)
	if s.d.Settings == nil {
		return
	}
	admin("GET /api/settings", s.getSettings)
	admin("GET /api/settings/state", func(call) (any, error) { return s.d.Settings.State(), nil })
	admin("POST /api/settings/preview", s.previewSettings)
	admin("POST /api/settings/apply", s.applySettings)
	admin("POST /api/settings/confirm", s.settingsAction("settings.confirm", s.d.Settings.Confirm))
	admin("POST /api/settings/revert", s.settingsAction("settings.revert", s.d.Settings.Revert))
	admin("POST /api/settings/dismiss", s.settingsAction("settings.dismiss", s.d.Settings.Dismiss))
	admin("POST /api/settings/peer", s.readPeer)
	admin("GET /api/users", s.listUsers)
	admin("POST /api/users", s.saveUser)
	admin("POST /api/users/delete", s.deleteUser)
}

// getSettings 回傳所有欄位的說明與目前的值；機密只說明有沒有設定。
func (s *Server) getSettings(call) (any, error) {
	rev, vals, err := s.d.Settings.Values()
	if err != nil {
		return nil, httpx.Bad(err)
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 {
			names = append(names, i.Name)
		}
	}
	return map[string]any{"rev": rev, "values": vals, "sections": settings.Schema, "interfaces": names,
		"state": s.d.Settings.State(), "writable": s.d.Settings.Writable()}, nil
}

// settingsInput 是一次修改；只包含有改變的欄位。
type settingsInput struct {
	Rev      string                     `json:"rev"`
	Values   map[string]json.RawMessage `json:"values"`
	Password string                     `json:"password"` // 修改敏感設定時，登入者自己的密碼
}

// previewSettings 檢查修改內容並說明影響，不會套用。
func (s *Server) previewSettings(c call) (any, error) {
	var in settingsInput
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	p, err := s.d.Settings.Preview(in.Rev, in.Values)
	if err != nil {
		return nil, httpx.Bad(err)
	}
	return map[string]any{"plan": p, "password": p.NeedPassword()}, nil
}

// applySettings 套用修改。稽核記錄每一項改變前後的內容，機密只記錄已更換。
func (s *Server) applySettings(c call) (any, error) {
	var in settingsInput
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	var detail string
	p, err := s.d.Settings.Apply(c.sess.User.Name, in.Rev, in.Values, func(p settings.Plan) error {
		if p.NeedPassword() {
			if err := s.reauth(c, in.Password); err != nil {
				return err
			}
		}
		var b strings.Builder
		for i, x := range p.Changes {
			if i > 0 {
				b.WriteString("；")
			}
			fmt.Fprintf(&b, "%s：%s → %s", x.Label, x.From, x.To)
		}
		detail = b.String()
		return s.audited(c, "settings.apply", "", detail, func() error { return nil })
	})
	if err != nil {
		if detail != "" { // 已寫入稽核但套用失敗
			err = errors.Join(err, s.audited(c, "settings.apply.failed", "", err.Error(), func() error { return nil }))
		}
		var e httpx.APIError
		if errors.As(err, &e) {
			return nil, e
		}
		return nil, httpx.Bad(err)
	}
	return map[string]any{"plan": p, "totp": withQR(p.TOTP)}, nil
}

// totpView 是只顯示一次的動態碼密鑰與可以掃描的圖片。
type totpView struct {
	settings.NewTOTP
	QR string `json:"qr"`
}

// withQR 替每組動態碼密鑰產生 QR 圖片。圖片在本機產生，密鑰不會送到任何外部服務。
func withQR(in []settings.NewTOTP) []totpView {
	out := []totpView{}
	for _, t := range in {
		v := totpView{NewTOTP: t}
		if c, err := qr.Encode(t.URI, qr.M); err == nil {
			v.QR = "data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG())
		}
		out = append(out, v)
	}
	return out
}

// settingsAction 產生沒有輸入內容的操作。
func (s *Server) settingsAction(action string, fn func() error) handlerFunc {
	return func(c call) (any, error) {
		if err := s.audited(c, action, "", "", fn); err != nil {
			return nil, httpx.Bad(err)
		}
		return s.d.Settings.State(), nil
	}
}

// readPeer 讀取堡壘機目標目前出示的主機公鑰或憑證指紋，省去在主機上執行指令。
// 結果沒有經過驗證，介面會要求管理員到目標主機核對。
func (s *Server) readPeer(c call) (any, error) {
	var in struct {
		Kind    string `json:"kind"`
		Address string `json:"address"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if host, port, err := net.SplitHostPort(in.Address); err != nil || host == "" || port == "" {
		return nil, httpx.Bad(errors.New("請先填寫位址與連接埠，例如 10.0.0.11:22"))
	}
	out := map[string]string{}
	err := s.audited(c, "settings.peer", in.Address, in.Kind, func() error {
		switch in.Kind {
		case "ssh":
			key, finger, err := bastion.SSHHostKey(in.Address)
			out["value"], out["check"] = key, finger
			return err
		case "rdp":
			s256, s1, err := bastion.RDPFingerprint(in.Address)
			out["value"], out["check"] = s256, s1
			return err
		}
		return errors.New("只支援 SSH 與 RDP")
	})
	if err != nil {
		return nil, httpx.Bad(fmt.Errorf("無法讀取：%w", err))
	}
	return out, nil
}

// reauth 在修改敏感設定之前，再確認一次登入者的密碼。
// 登入狀態遭到冒用時，對方仍無法更換帳號或擴大掃描範圍；連續錯誤會暫停一段時間。
func (s *Server) reauth(c call, password string) error {
	key := "pw:" + c.sess.User.Name
	if s.fails.Locked(key) {
		return httpx.APIError{Code: http.StatusTooManyRequests, Msg: "密碼錯誤次數過多，請稍後再試"}
	}
	if password == "" {
		return httpx.Bad(settings.ErrReauth)
	}
	select {
	case s.logins <- struct{}{}:
		defer func() { <-s.logins }()
	default:
		return httpx.APIError{Code: http.StatusTooManyRequests, Msg: "系統忙碌，請稍後再試"}
	}
	if !authn.VerifyPassword(c.sess.User.PasswordHash, password) {
		if s.fails.Add(key) {
			s.d.Events.Add("alert", "admin", "管理帳號 %s 修改敏感設定時連續輸入錯誤密碼，登入狀態可能遭到冒用", c.sess.User.Name)
		}
		return httpx.APIError{Code: http.StatusForbidden, Msg: "密碼不正確"}
	}
	s.fails.Reset(key)
	return nil
}

// userView 是介面上的帳號，不含任何機密。
type userView struct {
	Name string `json:"name"`
	Role string `json:"role"`
	You  bool   `json:"you"`
}

// listUsers 列出管理帳號。
func (s *Server) listUsers(c call) (any, error) {
	out := []userView{}
	for _, u := range s.accounts.Load().list {
		out = append(out, userView{u.Name, u.Role, u.Name == c.sess.User.Name})
	}
	return out, nil
}

// changeUsers 修改管理帳號並立即生效；被修改的帳號原本的登入狀態會失效。
func (s *Server) changeUsers(c call, action, object, detail string, change func([]config.AdminUser) ([]config.AdminUser, error)) error {
	if s.d.Settings == nil {
		return errOff
	}
	err := s.audited(c, action, object, detail, func() error {
		return s.d.Settings.Update(func(cfg *config.Config) (map[string]any, error) {
			users, err := change(cfg.Admin.Users)
			if err != nil {
				return nil, err
			}
			rows := []any{}
			for _, u := range users {
				rows = append(rows, map[string]any{"name": u.Name, "role": u.Role, "password_hash": u.PasswordHash, "totp_secret": u.TOTPSecret})
			}
			return map[string]any{"admin.users": rows}, nil
		}, func(cfg *config.Config) error { s.setUsers(cfg.Admin.Users); return nil })
	})
	if err != nil {
		return httpx.Bad(err)
	}
	return nil
}

// saveUser 新增帳號，或修改角色、密碼與動態碼。
func (s *Server) saveUser(c call) (any, error) {
	var in struct {
		New      bool   `json:"new"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		Password string `json:"password"` // 空白代表不變
		TOTP     bool   `json:"totp"`     // 產生新的動態碼密鑰
		Yours    string `json:"yours"`    // 登入者自己的密碼
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if in.Name == c.sess.User.Name && in.Role != c.sess.User.Role {
		return nil, httpx.Bad(errors.New("不可以改變自己的角色，請由其他管理員修改"))
	}
	if in.New && in.Password == "" {
		return nil, httpx.Bad(errors.New("請填寫密碼"))
	}
	if err := s.reauth(c, in.Yours); err != nil {
		return nil, err
	}
	var hash string
	if in.Password != "" {
		var err error
		if hash, err = authn.HashPassword(in.Password); err != nil {
			return nil, httpx.Bad(err)
		}
	}
	detail := []string{"角色 " + in.Role}
	if hash != "" {
		detail = append(detail, "設定密碼")
	}
	var fresh []settings.NewTOTP
	if in.New || in.TOTP {
		detail = append(detail, "產生動態碼")
		secret := authn.NewTOTPSecret()
		fresh = append(fresh, settings.NewTOTP{User: in.Name, Secret: secret, URI: authn.TOTPURI("scrubd", in.Name, secret)})
	}
	action := "user.update"
	if in.New {
		action = "user.add"
	}
	err := s.changeUsers(c, action, in.Name, strings.Join(detail, "、"), func(users []config.AdminUser) ([]config.AdminUser, error) {
		at := -1
		for i, u := range users {
			if u.Name == in.Name {
				at = i
			}
		}
		if in.New == (at >= 0) {
			if in.New {
				return nil, errors.New("這個帳號已經存在")
			}
			return nil, errors.New("找不到這個帳號，可能已被刪除")
		}
		if in.New {
			users = append(users, config.AdminUser{Name: in.Name})
			at = len(users) - 1
		}
		u := &users[at]
		u.Role = in.Role
		if hash != "" {
			u.PasswordHash = hash
		}
		if len(fresh) > 0 {
			u.TOTPSecret = fresh[0].Secret
		}
		return users, nil
	})
	if err != nil {
		return nil, err
	}
	if in.Name == c.sess.User.Name {
		s.renew(c)
	}
	return map[string]any{"totp": withQR(fresh)}, nil
}

// deleteUser 刪除帳號。不能刪除自己，因此一定會留下至少一位管理員。
func (s *Server) deleteUser(c call) (any, error) {
	var in struct {
		Name  string `json:"name"`
		Yours string `json:"yours"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if in.Name == c.sess.User.Name {
		return nil, httpx.Bad(errors.New("不可以刪除自己，請由其他管理員刪除"))
	}
	if err := s.reauth(c, in.Yours); err != nil {
		return nil, err
	}
	return ok, s.changeUsers(c, "user.delete", in.Name, "", func(users []config.AdminUser) ([]config.AdminUser, error) {
		var out []config.AdminUser
		for _, u := range users {
			if u.Name != in.Name {
				out = append(out, u)
			}
		}
		if len(out) == len(users) {
			return nil, errors.New("找不到這個帳號，可能已被刪除")
		}
		return out, nil
	})
}

// changeOwnPassword 讓每個人修改自己的密碼；其他裝置上的登入狀態會失效。
func (s *Server) changeOwnPassword(c call) (any, error) {
	var in struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.reauth(c, in.Old); err != nil {
		return nil, err
	}
	if in.New == in.Old {
		return nil, httpx.Bad(errors.New("新密碼不可與目前的密碼相同"))
	}
	hash, err := authn.HashPassword(in.New)
	if err != nil {
		return nil, httpx.Bad(err)
	}
	name := c.sess.User.Name
	err = s.changeUsers(c, "user.password", name, "", func(users []config.AdminUser) ([]config.AdminUser, error) {
		for i := range users {
			if users[i].Name == name {
				users[i].PasswordHash = hash
				return users, nil
			}
		}
		return nil, errors.New("找不到這個帳號，可能已被刪除")
	})
	if err != nil {
		return nil, err
	}
	s.renew(c)
	return ok, nil
}

// renew 在登入者修改自己的帳號之後，換發新的登入狀態，原本的登入狀態已經失效。
func (s *Server) renew(c call) {
	if u, known := s.accounts.Load().find(c.sess.User.Name); known {
		s.sess.Create(c.w, u, c.sess.Source)
	}
}

// accounts 是一份帳號清單；建立後不再更動，修改時整份換掉。
type accounts struct{ list []config.AdminUser }

// find 依名稱找出帳號。
func (a *accounts) find(name string) (config.AdminUser, bool) {
	for _, u := range a.list {
		if u.Name == name {
			return u, true
		}
	}
	return config.AdminUser{}, false
}

// setUsers 更換生效中的帳號。
func (s *Server) setUsers(users []config.AdminUser) {
	s.accounts.Store(&accounts{append([]config.AdminUser{}, users...)})
}

// valid 判斷登入狀態是否仍符合目前的帳號資料；帳號被刪除或修改後，必須重新登入。
func (s *Server) valid(u config.AdminUser) bool {
	now, known := s.accounts.Load().find(u.Name)
	return known && now == u
}
