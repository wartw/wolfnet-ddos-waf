package admin

import (
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"strings"

	"scrubd/internal/httpx"
	"scrubd/internal/sdwan"
)

// ownIface 是本系統自行建立的介面：PPPoE 連線與 QoS 使用的介面，不可選為線路。
var ownIface = regexp.MustCompile(`^(wan\d+|scrubdqos.*)$`)

// wanState 組合多線路的設定、狀態與可選的網路介面。
func (s *Server) wanState(c call) (any, error) {
	type iface struct {
		Name  string   `json:"name"`
		Addrs []string `json:"addrs"`
	}
	out := struct {
		sdwan.State
		Interfaces []iface `json:"interfaces"`
	}{State: s.d.SDWAN.Get(), Interfaces: []iface{}}
	if c.sess.User.Role != "admin" { // 帳號屬於與電信業者的契約資料，檢視者不需要知道
		for i := range out.Config.Lines {
			out.Config.Lines[i].User = ""
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || ownIface.MatchString(i.Name) {
			continue
		}
		x := iface{Name: i.Name, Addrs: []string{}}
		addrs, _ := i.Addrs() // 介面可能剛好消失，讀不到時只是不顯示位址
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				x.Addrs = append(x.Addrs, n.String())
			}
		}
		out.Interfaces = append(out.Interfaces, x)
	}
	return out, nil
}

// getSDWAN 回傳多線路的設定與目前狀態。
func (s *Server) getSDWAN(c call) (any, error) {
	if s.d.SDWAN == nil {
		return nil, errOff
	}
	return s.wanState(c)
}

// trySDWAN 套用新的多線路設定並開始倒數確認。
func (s *Server) trySDWAN(c call) (any, error) {
	if s.d.SDWAN == nil {
		return nil, errOff
	}
	x := sdwan.Defaults()
	if err := httpx.Decode(c.r, &x); err != nil {
		return nil, err
	}
	detail, err := json.Marshal(x.Redact())
	if err != nil {
		return nil, err
	}
	if err := s.audited(c, "sdwan.try", "", string(detail), func() error { return s.d.SDWAN.Try(x) }); err != nil {
		// 核心回報的錯誤可能有很多行，介面只需要第一行。
		msg, _, _ := strings.Cut(err.Error(), "\n")
		return nil, httpx.APIError{Code: http.StatusBadRequest, Msg: msg}
	}
	return s.wanState(c)
}

// confirmSDWAN 確認保留新的多線路設定。
func (s *Server) confirmSDWAN(c call) (any, error) {
	if s.d.SDWAN == nil {
		return nil, errOff
	}
	if err := s.audited(c, "sdwan.confirm", "", "", s.d.SDWAN.Confirm); err != nil {
		return nil, httpx.Bad(err)
	}
	return s.wanState(c)
}

// revertSDWAN 放棄尚未確認的多線路設定。
func (s *Server) revertSDWAN(c call) (any, error) {
	if s.d.SDWAN == nil {
		return nil, errOff
	}
	if err := s.audited(c, "sdwan.revert", "", "", s.d.SDWAN.Revert); err != nil {
		return nil, httpx.Bad(err)
	}
	return s.wanState(c)
}
