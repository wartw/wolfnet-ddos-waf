package admin

import "net/netip"

// getPorts 回傳自動放行的連接埠與偵測到的防火牆。
func (s *Server) getPorts(call) (any, error) {
	if s.d.Ports == nil {
		return nil, errOff
	}
	return s.d.Ports.Status(), nil
}

// AllowedSources 回傳可以登入管理介面的來源，供自動放行使用。
// 沒有設定名單，或名單損壞而只准本機連入時，回傳空清單。
func (s *Server) AllowedSources() []netip.Prefix {
	st := s.gate.Status()
	if st.LocalOnly {
		return nil
	}
	var out []netip.Prefix
	for _, e := range st.Settings.Allow {
		out = append(out, e.Prefix)
	}
	return out
}
