package policy

import "slices"

// NamesPort 回報使用者是否已替本機的這個連接埠寫過規則。
// 有的話代表使用者想自己決定誰能連入，自動放行不可再介入，否則會把刻意限制的範圍放寬。
func (p *Policy) NamesPort(proto string, port uint16) bool {
	for _, r := range p.Rules {
		if !r.Enabled || (r.Direction != DirAny && r.Direction != DirIn) {
			continue
		}
		x, err := p.Resolve(r)
		if err != nil {
			continue
		}
		for _, s := range x.Services {
			if s.Proto != proto && s.Proto != "tcp+udp" {
				continue
			}
			ports, _ := ParsePorts(s.Ports)
			if slices.ContainsFunc(ports, func(r PortRange) bool { return r.Lo <= port && port <= r.Hi }) {
				return true
			}
		}
	}
	return false
}
