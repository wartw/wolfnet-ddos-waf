package agent

import (
	"fmt"
	"net/netip"
	"time"

	"scrubd/internal/edrproto"
)

// conn 是一筆 TCP 連線或監聽。
type conn struct {
	local, remote netip.AddrPort
	listen        bool
	owner         uint64 // Linux 為 socket inode，Windows 為 PID
}

// Conns 追蹤新出現的監聽埠與連線對象。
type Conns struct {
	ports  map[uint16]bool
	peers  map[netip.Addr]time.Time
	ready  bool
	ignore func(port uint16) bool // 不回報的監聽埠，例如 Windows 的 RPC 動態埠
}

// remoteAgain 是同一個對象再次回報的間隔；伺服器的惡意名單會更新，因此要定期重新比對。
const remoteAgain = time.Hour

// Update 比對目前的連線，回傳新的監聽埠與要送交比對的對象。who 用來查出監聽者。
func (c *Conns) Update(rows []conn, now time.Time, who func(owner uint64) (pid int, exe string)) (finds []edrproto.Finding, peers []netip.Addr) {
	if c.peers == nil {
		c.ports, c.peers = map[uint16]bool{}, map[netip.Addr]time.Time{}
	}
	for a, t := range c.peers {
		if now.Sub(t) > remoteAgain {
			delete(c.peers, a)
		}
	}
	open := map[uint16]bool{}
	for _, r := range rows {
		if r.listen {
			p := r.local.Port()
			if r.local.Addr().Unmap().IsLoopback() || open[p] || (c.ignore != nil && c.ignore(p)) {
				continue
			}
			open[p] = true
			if c.ready && !c.ports[p] {
				pid, exe := who(r.owner)
				finds = append(finds, edrproto.Finding{Time: now, Kind: edrproto.KindNetwork, Rule: "new_listener", Name: "新的監聽連接埠（T1571）", Severity: 3,
					Target: fmt.Sprintf("tcp/%d", p), PID: pid, Count: 1, Text: fmt.Sprintf("%s 開始監聽 TCP %d", cmpOr(exe, "不明程式"), p)})
			}
			continue
		}
		a := r.remote.Addr().Unmap().WithZone("")
		if !a.IsGlobalUnicast() || a.IsPrivate() || len(peers) >= edrproto.MaxRemotes || len(c.peers) >= 50*edrproto.MaxRemotes {
			continue
		}
		if _, ok := c.peers[a]; !ok {
			c.peers[a] = now
			peers = append(peers, a)
		}
	}
	// 關閉後重新開啟的連接埠不再回報，避免服務重新啟動時產生誤報。
	for p := range open {
		c.ports[p] = true
	}
	c.ready = true
	return finds, peers
}
