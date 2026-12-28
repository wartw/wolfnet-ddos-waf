package admin

import (
	"context"
	"encoding/json"

	"scrubd/internal/httpx"
	"scrubd/internal/netguard"
)

// netguardRoutes 登記網路防護的 API。view 與 admin 分別登記檢視者與管理員可用的路由。
func (s *Server) netguardRoutes(view, admin func(string, handlerFunc)) {
	view("GET /api/netguard", s.getNetguard)
	admin("POST /api/netguard", s.setNetguard)
}

// getNetguard 回傳網路防護的設定與狀態。觸發防護的來源只提供給管理員。
func (s *Server) getNetguard(c call) (any, error) {
	if s.d.Netguard == nil {
		return nil, errOff
	}
	return s.d.Netguard.Status(c.r.Context(), c.sess.User.Role == "admin"), nil
}

// setNetguard 套用並保存網路防護的設定；失敗時維持原本的設定。
func (s *Server) setNetguard(c call) (any, error) {
	if s.d.Netguard == nil {
		return nil, errOff
	}
	var in netguard.Settings
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	detail, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	// 套用不隨瀏覽器斷線而中止，避免只做一半。
	ctx := context.WithoutCancel(c.r.Context())
	if err := s.audited(c, "netguard.set", "", string(detail), func() error { return s.d.Netguard.Set(ctx, in) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}
