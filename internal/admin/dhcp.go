package admin

import (
	"encoding/json"
	"strings"

	"scrubd/internal/audit"
	"scrubd/internal/dhcp"
	"scrubd/internal/httpx"
)

// dhcpRoutes 登記 DHCP 的 API。view 與 admin 分別登記檢視者與管理員可用的路由。
func (s *Server) dhcpRoutes(view, admin func(string, handlerFunc)) {
	view("GET /api/dhcp", s.getDHCP)
	admin("POST /api/dhcp", s.setDHCP)
	admin("POST /api/dhcp/leases/delete", s.deleteLease)
}

// getDHCP 回傳設定、各介面狀態與租約。
func (s *Server) getDHCP(call) (any, error) {
	if s.d.DHCP == nil {
		return nil, errOff
	}
	return s.d.DHCP.Status()
}

// setDHCP 儲存並立即套用設定。有需要確認的風險時只回傳說明，不做任何變更。
func (s *Server) setDHCP(c call) (any, error) {
	if s.d.DHCP == nil {
		return nil, errOff
	}
	var in struct {
		Rev    int         `json:"rev"`
		Config dhcp.Config `json:"config"`
		Force  bool        `json:"force"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	detail, err := json.Marshal(in.Config)
	if err != nil {
		return nil, err
	}
	confirm := []string{}
	action := "dhcp.save"
	if in.Force {
		action = "dhcp.force"
	}
	err = s.audited(c, action, "", string(detail), func() error {
		w, err := s.d.DHCP.Set(in.Rev, in.Config, in.Force)
		confirm = append(confirm, w...)
		return err
	})
	if err != nil {
		return nil, httpx.Bad(err)
	}
	if len(confirm) > 0 {
		rec := audit.Record{Actor: c.sess.User.Name, Action: "dhcp.held", Source: c.sess.Source, Detail: strings.Join(confirm, "；")}
		if err := s.d.Log.Write(rec); err != nil {
			return nil, err
		}
	}
	return map[string]any{"confirm": confirm}, nil
}

// deleteLease 刪除一筆租約紀錄。
func (s *Server) deleteLease(c call) (any, error) {
	if s.d.DHCP == nil {
		return nil, errOff
	}
	var in struct {
		Interface string `json:"interface"`
		MAC       string `json:"mac"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.audited(c, "dhcp.lease.delete", in.MAC, in.Interface, func() error { return s.d.DHCP.Drop(in.Interface, in.MAC) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}
