package admin

import (
	"context"
	"fmt"
	"strings"

	"scrubd/internal/engine"
	"scrubd/internal/httpx"
	"scrubd/internal/qos"
)

// getQoS 回傳 QoS 的設定與狀態。每台裝置的用量只提供給管理員。
func (s *Server) getQoS(c call) (any, error) {
	if s.d.QoS == nil {
		return nil, errOff
	}
	ifs, err := engine.Interfaces()
	if err != nil {
		return nil, err
	}
	return struct {
		qos.Status
		Interfaces []engine.Interface `json:"interfaces"`
	}{s.d.QoS.Status(c.sess.User.Role == "admin"), ifs}, nil
}

// setQoS 套用並保存 QoS 設定；失敗時維持原本的設定。
func (s *Server) setQoS(c call) (any, error) {
	if s.d.QoS == nil {
		return nil, errOff
	}
	var in qos.Settings
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	detail := "關閉"
	if in.Enabled {
		detail = fmt.Sprintf("內網 %s，%d 人，冗餘 %d%%，每人上限 %g／%g Mbps，自動調整 %t", strings.Join(in.LANs, "、"), in.Users, in.Reserve, in.UserDown, in.UserUp, in.AutoTune)
	}
	// 套用不隨瀏覽器斷線而中止，避免只做一半。
	ctx := context.WithoutCancel(c.r.Context())
	if err := s.audited(c, "qos.set", "", detail, func() error { return s.d.QoS.Set(ctx, in) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}
