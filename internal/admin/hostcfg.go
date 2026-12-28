package admin

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"scrubd/internal/hostctl"
	"scrubd/internal/httpx"
	"scrubd/internal/sdwan"
	"scrubd/internal/wan"
)

// getIdentity 回傳主機名稱、時區與校時設定。
func (s *Server) getIdentity(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var out hostctl.IdentityStatus
	err := s.hostCall(c, "identity", nil, &out)
	return out, err
}

// setIdentity 修改主機名稱、時區與校時。校時會影響動態碼是否有效，因此需要動態碼。
func (s *Server) setIdentity(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var in struct {
		hostctl.Identity
		Code string `json:"code"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	if err := s.stepUp(c, in.Code); err != nil {
		return nil, err
	}
	var out struct {
		Restart bool `json:"restart"`
	}
	err := s.audited(c, "host.identity", in.Hostname, fmt.Sprintf("時區 %s，校時伺服器 %s", in.Zone, strings.Join(in.NTP, "、")), func() error {
		return s.hostCall(c, "identity", in.Identity, &out)
	})
	return out, err
}

// netIface 是網路介面與使用它的線路。
type netIface struct {
	hostctl.NetIface
	Lines []string `json:"lines"` // 由「多線路」設定位址的線路名稱
}

// ownedBy 列出由多線路設定位址、使用這個介面的線路。
func ownedBy(lines []sdwan.Line, iface string) []string {
	out := []string{}
	for _, l := range lines {
		if l.Enabled && l.Type != wan.TypeSystem && (l.Iface == iface || l.Parent == iface) {
			out = append(out, l.Name)
		}
	}
	return out
}

// lines 回傳多線路的設定；功能沒有啟用時為空白。
func (s *Server) lines() []sdwan.Line {
	if s.d.SDWAN == nil {
		return nil
	}
	return s.d.SDWAN.Lines()
}

// getNetwork 回傳網路介面的設定與等待確認的狀態。
func (s *Server) getNetwork(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var st hostctl.NetStatus
	if err := s.hostCall(c, "network", nil, &st); err != nil {
		return nil, err
	}
	out := struct {
		hostctl.NetStatus
		Ifaces []netIface `json:"ifaces"`
		Via    string     `json:"via"` // 目前連到管理介面使用的位址
	}{NetStatus: st, Ifaces: []netIface{}, Via: httpx.Local(c.r).String()}
	lines := s.lines()
	for _, i := range st.Ifaces {
		out.Ifaces = append(out.Ifaces, netIface{i, ownedBy(lines, i.Iface)})
	}
	return out, nil
}

// getNetworkState 只回傳等待確認的狀態，供每一頁上方顯示。
func (s *Server) getNetworkState(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var st hostctl.NetStatus
	err := s.hostCall(c, "network/state", nil, &st)
	return st, err
}

// listenKept 確認管理介面綁定的位址在修改後仍然存在，否則服務會無法啟動。
func listenKept(listen string, old []hostctl.NetIface, n hostctl.NetConfig) error {
	host, port, _ := net.SplitHostPort(listen)
	a, err := netip.ParseAddr(host)
	if err != nil || a.IsUnspecified() || a.IsLoopback() {
		return nil
	}
	has := func(ps []netip.Prefix) bool {
		return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Addr() == a.Unmap() })
	}
	for _, i := range old {
		if i.Iface == n.Iface && (has(i.Addrs) || has(i.Auto)) && !has(n.Addrs) {
			return fmt.Errorf("管理介面目前只聽 %s，修改後會無法連線。請先到「系統設定」把管理介面的位址改為 \":%s\"", listen, port)
		}
	}
	return nil
}

// setNetwork 修改一個網路介面的位址。套用後要在期限內確認，否則自動換回。
func (s *Server) setNetwork(c call) (any, error) {
	if s.d.Host == nil {
		return nil, errOff
	}
	var in struct {
		hostctl.NetConfig
		Code string `json:"code"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	if own := ownedBy(s.lines(), in.Iface); len(own) > 0 && in.Mode != hostctl.ModeNone {
		return nil, httpx.Bad(fmt.Errorf("%s 的位址由多線路的「%s」設定，請到「多線路」修改", in.Iface, strings.Join(own, "、")))
	}
	var st hostctl.NetStatus
	if err := s.hostCall(c, "network", nil, &st); err != nil {
		return nil, err
	}
	if err := listenKept(s.cfg.Listen, st.Ifaces, in.NetConfig); err != nil {
		return nil, httpx.Bad(err)
	}
	if err := s.stepUp(c, in.Code); err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("%s %v 閘道 %v DNS %v", in.Mode, in.Addrs, in.Gateways, in.DNS)
	return ok, s.audited(c, "host.net.try", in.Iface, detail, func() error {
		return s.hostCall(c, "network", struct {
			hostctl.NetConfig
			By string `json:"by"`
		}{in.NetConfig, c.sess.User.Name}, nil)
	})
}

// answerNetwork 確認保留、立即換回，或關閉上一次的說明。
func (s *Server) answerNetwork(what string) handlerFunc {
	return func(c call) (any, error) {
		if s.d.Host == nil {
			return nil, errOff
		}
		run := func() error { return s.hostCall(c, "network/"+what, struct{}{}, nil) }
		if what == "dismiss" { // 只影響畫面，不需要稽核
			return ok, run()
		}
		return ok, s.audited(c, "host.net."+what, "", "", run)
	}
}
