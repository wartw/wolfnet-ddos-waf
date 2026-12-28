package dhcp

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"sync"
	"time"

	"scrubd/internal/core"
)

const (
	offerTTL    = 30 * time.Second // 用戶端回覆提供之前，位址保留多久
	conflictTTL = 10 * time.Minute // 發現位址被占用後，多久內不再發放
	maxProbes   = 64               // 同時檢查占用的數量
	tries       = 3                // 位址被占用時，最多換幾個

	// 下列上限防止單一裝置或偽造的大量要求耗盡處理器與位址。
	packetRate, packetBurst = 300, 600
	newRate, newBurst       = 20, 100
	perMAC                  = 20 // 每個網卡在 macWindow 內可處理的封包數
	macWindow               = 10 * time.Second
	maxTracked              = 8192
)

// bucket 是簡單的速率限制。
type bucket struct {
	rate, burst, left float64
	last              time.Time
}

// allow 判斷現在是否還有額度。
func (b *bucket) allow(now time.Time) bool {
	b.left = min(b.burst, b.left+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// offer 是已提供、等待用戶端確認的位址。
type offer struct {
	ip      netip.Addr
	until   time.Time
	probing bool // 正在確認位址沒有被占用
}

// server 是一個介面的 DHCP 判斷邏輯。收送封包由外部提供，因此不需要網路就能測試。
type server struct {
	scope  Scope
	mac    hwAddr
	self   netip.Prefix
	db     *leaseDB
	events *core.Events
	send   func([]byte)
	probe  func(netip.Addr) (hwAddr, bool) // 詢問是否有裝置正在使用這個位址
	now    func() time.Time

	fixed   map[hwAddr]Reservation
	fixedIP map[netip.Addr]hwAddr
	exclude map[netip.Addr]bool
	custom  []option
	probes  chan struct{}

	mu      sync.Mutex
	offers  map[hwAddr]offer
	held    map[netip.Addr]hwAddr // offers 的反向索引
	bad     map[netip.Addr]time.Time
	packets bucket
	fresh   bucket
	seen    map[hwAddr]int
	window  time.Time
	warned  map[string]time.Time
}

// newServer 建立判斷邏輯。scope 必須已通過 Validate 與 fit。
func newServer(scope Scope, mac hwAddr, self netip.Prefix, db *leaseDB, ev *core.Events, send func([]byte), probe func(netip.Addr) (hwAddr, bool)) *server {
	s := &server{scope: scope, mac: mac, self: self, db: db, events: ev, send: send, probe: probe, now: time.Now,
		fixed: map[hwAddr]Reservation{}, fixedIP: map[netip.Addr]hwAddr{}, exclude: map[netip.Addr]bool{self.Addr(): true},
		probes: make(chan struct{}, maxProbes), offers: map[hwAddr]offer{}, held: map[netip.Addr]hwAddr{}, bad: map[netip.Addr]time.Time{},
		packets: bucket{rate: packetRate, burst: packetBurst}, fresh: bucket{rate: newRate, burst: newBurst},
		seen: map[hwAddr]int{}, warned: map[string]time.Time{}}
	for _, r := range scope.Reservations {
		s.fixed[r.MAC], s.fixedIP[r.IP] = r, r.MAC
	}
	for _, a := range slices.Concat([]netip.Addr{scope.Router}, scope.DNS, scope.NTP) {
		s.exclude[a] = true
	}
	for _, o := range scope.Options {
		if b, err := o.encode(); err == nil { // Validate 已檢查過
			s.custom = append(s.custom, option{byte(o.Code), b})
		}
	}
	return s
}

// warnOnce 在一小時內對同一件事只提醒一次，避免攻擊者用重複的封包洗版。呼叫者必須持有鎖。
func (s *server) warnOnce(key, level, format string, args ...any) {
	now := s.now()
	if t, ok := s.warned[key]; ok && now.Sub(t) < time.Hour {
		return
	}
	if len(s.warned) >= 1024 {
		clear(s.warned)
	}
	s.warned[key] = now
	s.events.Add(level, "dhcp", "%s：%s", s.scope.Interface, fmt.Sprintf(format, args...))
}

// admit 套用速率限制。
func (s *server) admit(src hwAddr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.window) > macWindow || len(s.seen) >= maxTracked {
		clear(s.seen)
		s.window = now
	}
	s.seen[src]++
	if s.seen[src] > perMAC {
		s.warnOnce("flood "+src.String(), "warn", "裝置 %s 送出大量 DHCP 要求，超過的部分已忽略", src)
		return false
	}
	if !s.packets.allow(now) {
		s.warnOnce("flood", "alert", "收到大量 DHCP 要求，可能有裝置正在攻擊位址發放")
		return false
	}
	return true
}

// handle 處理用戶端送來的封包。
func (s *server) handle(f frame) {
	if f.dport != serverPort || !s.admit(f.src) {
		return
	}
	m, err := parseMessage(f.payload)
	// 不支援轉送代理：回應的對象由 giaddr 決定，任意接受等於讓外部指定封包要送去哪裡。
	if err != nil || m.op != 1 || !zero(m.giaddr) {
		return
	}
	if m.mac != f.src {
		// 正常裝置兩者一定相同；不同代表有人用假的網卡位址索取 IP。
		s.mu.Lock()
		s.warnOnce("spoof "+f.src.String(), "alert", "裝置 %s 用其他網卡位址要求 IP，已拒絕；可能是想耗盡位址的攻擊", f.src)
		s.mu.Unlock()
		return
	}
	if _, known := s.fixed[m.mac]; s.scope.KnownOnly && !known {
		s.mu.Lock()
		s.warnOnce("unknown "+m.mac.String(), "warn", "未登記的裝置 %s（%s）要求 IP，已拒絕", m.mac, cleanName(m.get(optHostname)))
		s.mu.Unlock()
		return
	}
	if !zero(m.ciaddr) && f.from != m.ciaddr {
		return
	}
	switch m.kind() {
	case msgDiscover:
		s.discover(m)
	case msgRequest:
		s.request(m)
	case msgDecline:
		s.decline(m)
	case msgRelease:
		s.release(m)
	case msgInform:
		if s.self.Contains(m.ciaddr) {
			s.reply(m, msgAck, netip.Addr{})
		}
	}
}

// zero 判斷位址是否未填。
func zero(a netip.Addr) bool { return !a.IsValid() || a.IsUnspecified() }

// inPool 判斷位址是否在可以自動發放的範圍內。
func (s *server) inPool(ip netip.Addr) bool {
	_, fixed := s.fixedIP[ip]
	return ip.Is4() && !ip.Less(s.scope.Start) && !s.scope.End.Less(ip) && !fixed && !s.exclude[ip]
}

// suits 判斷設定上是否允許這台裝置使用這個位址。
func (s *server) suits(mac hwAddr, ip netip.Addr) bool {
	if r, ok := s.fixed[mac]; ok {
		return r.IP == ip
	}
	return s.inPool(ip)
}

// free 判斷位址目前沒有被其他裝置占用。呼叫者必須持有鎖。
func (s *server) free(mac hwAddr, ip netip.Addr) bool {
	now := s.now()
	if t, ok := s.bad[ip]; ok {
		if now.Before(t) {
			return false
		}
		delete(s.bad, ip)
	}
	if h, ok := s.held[ip]; ok && h != mac && now.Before(s.offers[h].until) {
		return false
	}
	l, ok := s.db.holder(s.scope.Interface, ip)
	return !ok || l.MAC == mac || !now.Before(l.Expires)
}

// hold 暫時保留位址給一台裝置。呼叫者必須持有鎖。
func (s *server) hold(mac hwAddr, o offer) {
	s.unhold(mac)
	if len(s.offers) >= maxTracked {
		now := s.now()
		for m, x := range s.offers {
			if !now.Before(x.until) {
				s.unhold(m)
			}
		}
	}
	if h, ok := s.held[o.ip]; ok { // 已過期、尚未清除的保留
		delete(s.offers, h)
	}
	s.offers[mac], s.held[o.ip] = o, mac
}

// unhold 取消保留。呼叫者必須持有鎖。
func (s *server) unhold(mac hwAddr) {
	if o, ok := s.offers[mac]; ok {
		delete(s.offers, mac)
		delete(s.held, o.ip)
	}
}

// pick 選出要提供的位址。順序為：固定 IP、上次用過的、用戶端希望的、從未發過的、最久以前到期的。
// 呼叫者必須持有鎖。
func (s *server) pick(mac hwAddr, want netip.Addr) (netip.Addr, bool) {
	if r, ok := s.fixed[mac]; ok {
		return r.IP, s.free(mac, r.IP)
	}
	if l, ok := s.db.find(s.scope.Interface, mac); ok && s.inPool(l.IP) && s.free(mac, l.IP) {
		return l.IP, true
	}
	if s.inPool(want) && s.free(mac, want) {
		return want, true
	}
	// 由網卡位址決定起點：同一台裝置即使紀錄遺失，也很可能拿到同一個 IP。
	first := num(s.scope.Start)
	size := num(s.scope.End) - first + 1
	h := fnv.New32a()
	h.Write(mac[:])
	var oldest netip.Addr
	var when time.Time
	for i := range size {
		ip := addrOf(first + uint32((uint64(h.Sum32())+uint64(i))%uint64(size)))
		if !s.inPool(ip) || !s.free(mac, ip) {
			continue
		}
		l, used := s.db.holder(s.scope.Interface, ip)
		if !used {
			return ip, true
		}
		if !oldest.IsValid() || l.Expires.Before(when) {
			oldest, when = ip, l.Expires
		}
	}
	return oldest, oldest.IsValid()
}

// discover 回應尋找伺服器的要求。使用中的裝置立即回應；新的位址先確認沒有人占用。
func (s *server) discover(m *message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if o, ok := s.offers[m.mac]; ok && now.Before(o.until) {
		if !o.probing { // 用戶端重送；檢查中的不必理會，完成後就會回應
			s.reply(m, msgOffer, o.ip)
		}
		return
	}
	if l, ok := s.db.find(s.scope.Interface, m.mac); ok && now.Before(l.Expires) && s.suits(m.mac, l.IP) && s.free(m.mac, l.IP) {
		s.hold(m.mac, offer{ip: l.IP, until: now.Add(offerTTL)})
		s.reply(m, msgOffer, l.IP)
		return
	}
	if !s.fresh.allow(now) {
		s.warnOnce("new", "alert", "短時間內有大量新裝置要求 IP，可能是想耗盡位址的攻擊；已放慢發放速度")
		return
	}
	select {
	case s.probes <- struct{}{}:
	default:
		return
	}
	ip, ok := s.next(m)
	if !ok {
		<-s.probes
		return
	}
	go s.verify(m, ip)
}

// next 選出位址並標記為檢查中。呼叫者必須持有鎖。
func (s *server) next(m *message) (netip.Addr, bool) {
	ip, ok := s.pick(m.mac, m.addr(optRequested))
	if !ok {
		if r, fixed := s.fixed[m.mac]; fixed {
			s.warnOnce("fixed "+r.IP.String(), "alert", "固定 IP %s 正被其他裝置使用，無法發給 %s", r.IP, m.mac)
		} else {
			s.warnOnce("empty", "alert", "已經沒有可以發放的 IP，新裝置無法連線")
		}
		return ip, false
	}
	s.hold(m.mac, offer{ip: ip, until: s.now().Add(offerTTL), probing: true})
	return ip, true
}

// verify 確認位址沒有被手動設定的裝置占用，再提供給用戶端；被占用就換下一個。
func (s *server) verify(m *message, ip netip.Addr) {
	defer func() { <-s.probes }()
	for i := range tries {
		owner, used := s.probe(ip)
		s.mu.Lock()
		if !used || owner == m.mac {
			s.hold(m.mac, offer{ip: ip, until: s.now().Add(offerTTL)})
			s.reply(m, msgOffer, ip)
			s.mu.Unlock()
			return
		}
		s.conflict(ip, owner)
		s.unhold(m.mac)
		ok := i+1 < tries
		if ok {
			ip, ok = s.next(m)
		}
		s.mu.Unlock()
		if !ok {
			return
		}
	}
}

// conflict 記錄被占用的位址，一段時間內不再發放。呼叫者必須持有鎖。
func (s *server) conflict(ip netip.Addr, owner hwAddr) {
	s.bad[ip] = s.now().Add(conflictTTL)
	s.warnOnce("conflict "+ip.String(), "warn", "%s 已被 %s 使用但沒有發放紀錄，可能是手動設定的 IP；暫時不發放", ip, owner)
}

// request 處理確認、續租與重新開機後的查詢。
func (s *server) request(m *message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	want := m.addr(optRequested)
	if id := m.get(optServerID); id != nil && zero(m.ciaddr) {
		if m.addr(optServerID) != s.self.Addr() { // 用戶端選了別的伺服器
			s.unhold(m.mac)
			return
		}
		if !s.suits(m.mac, want) || !s.free(m.mac, want) || !s.promised(m.mac, want) {
			s.reply(m, msgNak, netip.Addr{})
			return
		}
		s.grant(m, want)
		return
	}
	renew := !zero(m.ciaddr)
	if renew {
		want = m.ciaddr
	}
	if zero(want) {
		return
	}
	if !s.self.Contains(want) || !s.suits(m.mac, want) || !s.free(m.mac, want) {
		// 裝置換了網段、設定改過，或位址已給別人：要求它重新取得。
		s.unhold(m.mac)
		s.reply(m, msgNak, netip.Addr{})
		return
	}
	if !s.promised(m.mac, want) {
		// 沒有紀錄但位址可用。續租時接受（例如紀錄遺失）；
		// 重新開機的查詢保持沉默，用戶端會改走完整流程，由占用檢查把關。
		if !renew || !s.fresh.allow(now) {
			return
		}
	}
	s.grant(m, want)
}

// promised 判斷位址是否提供過或正由這台裝置使用。呼叫者必須持有鎖。
func (s *server) promised(mac hwAddr, ip netip.Addr) bool {
	if o, ok := s.offers[mac]; ok && o.ip == ip && !o.probing && s.now().Before(o.until) {
		return true
	}
	l, ok := s.db.find(s.scope.Interface, mac)
	return ok && l.IP == ip
}

// grant 記錄租約後回覆確認。呼叫者必須持有鎖。
func (s *server) grant(m *message, ip netip.Addr) {
	now := s.now()
	l, known := s.db.find(s.scope.Interface, m.mac)
	if !known {
		l.First = now
	}
	l.Interface, l.MAC, l.IP, l.Last, l.Expires = s.scope.Interface, m.mac, ip, now, now.Add(s.scope.lease())
	if n := cleanName(m.get(optHostname)); n != "" {
		l.Name = n
	}
	s.unhold(m.mac)
	if err := s.db.put(l); err != nil {
		// 寧可繼續服務：紀錄遺失時，占用檢查仍會避免重複發放。
		s.warnOnce("disk", "alert", "租約無法寫入磁碟：%v", err)
	}
	s.reply(m, msgAck, ip)
	if !known {
		s.events.Add("info", "dhcp", "%s：新裝置 %s（%s）取得 %s", s.scope.Interface, m.mac, l.Name, ip)
	}
}

// decline 處理用戶端回報「這個 IP 已被占用」。只接受裝置回報自己的位址。
func (s *server) decline(m *message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ip := m.addr(optRequested)
	if m.addr(optServerID) != s.self.Addr() || !s.promised(m.mac, ip) {
		return
	}
	s.unhold(m.mac)
	if _, err := s.db.drop(s.scope.Interface, m.mac); err != nil {
		s.warnOnce("disk", "alert", "租約無法寫入磁碟：%v", err)
	}
	s.bad[ip] = s.now().Add(conflictTTL)
	s.warnOnce("decline "+ip.String(), "warn", "%s 回報 %s 已被其他裝置使用，暫時不發放", m.mac, ip)
}

// release 處理裝置主動歸還位址。紀錄保留但立即到期，下次仍盡量給同一個 IP。
func (s *server) release(m *message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.db.find(s.scope.Interface, m.mac)
	if !ok || l.IP != m.ciaddr || m.addr(optServerID) != s.self.Addr() {
		return
	}
	l.Expires = s.now()
	if err := s.db.put(l); err != nil {
		s.warnOnce("disk", "alert", "租約無法寫入磁碟：%v", err)
	}
}

// or 在清單為空時改用本機位址。
func (s *server) or(as []netip.Addr) []netip.Addr {
	if len(as) == 0 {
		return []netip.Addr{s.self.Addr()}
	}
	return as
}

// reply 組成回應並送出。ip 為零值時代表不分配位址。
func (s *server) reply(m *message, kind byte, ip netip.Addr) {
	r := &message{op: 2, xid: m.xid, flags: m.flags, mac: m.mac, yiaddr: ip}
	r.add(optType, []byte{kind})
	r.add(optServerID, ip4s(s.self.Addr()))
	if kind != msgNak {
		if ip.IsValid() {
			t := uint32(s.scope.lease().Seconds())
			r.add(optLease, u32(t))
			r.add(optRenew, u32(t/2))
			r.add(optRebind, u32(t/8*7))
		} else {
			r.ciaddr = m.ciaddr
		}
		s.settings(r, m.get(optParams))
	}
	if b := m.get(optRelayInfo); b != nil { // 交換器加入的埠資訊必須原樣送回（RFC 3046）
		r.add(optRelayInfo, b)
	}
	dst, to := broadcastMAC, netip.AddrFrom4([4]byte{255, 255, 255, 255})
	if kind != msgNak {
		switch {
		case !zero(m.ciaddr):
			dst, to = m.mac, m.ciaddr
		case m.flags&flagBroadcast == 0:
			dst, to = m.mac, ip
		}
	}
	s.send(buildFrame(s.mac, dst, netip.AddrPortFrom(s.self.Addr(), serverPort), netip.AddrPortFrom(to, clientPort), r.marshal()))
}

// settings 加入網路設定。遮罩、閘道與 DNS 一律提供，其餘只在用戶端要求時提供。
func (s *server) settings(r *message, params []byte) {
	asked := func(code byte) bool { return params == nil || slices.Contains(params, code) }
	r.add(optMask, u32(^uint32(0)<<(32-s.self.Bits())))
	router := s.scope.Router
	if !router.IsValid() {
		router = s.self.Addr()
	}
	r.add(optRouter, ip4s(router))
	r.add(optDNS, ip4s(s.or(s.scope.DNS)...))
	if s.scope.Domain != "" && asked(optDomain) {
		r.add(optDomain, []byte(s.scope.Domain))
	}
	if len(s.scope.NTP) > 0 && asked(optNTP) {
		r.add(optNTP, ip4s(s.scope.NTP...))
	}
	for _, o := range s.custom {
		if asked(o.code) {
			r.add(o.code, o.data)
		}
	}
}

// usage 計算可發放的位址數與使用中的數量，並在快用完時提出警告。
func (s *server) usage(leases []Lease) (used, total int) {
	now := s.now()
	total = int(num(s.scope.End) - num(s.scope.Start) + 1)
	for ip := range s.fixedIP {
		if !ip.Less(s.scope.Start) && !s.scope.End.Less(ip) {
			total--
		}
	}
	for ip := range s.exclude {
		if _, fixed := s.fixedIP[ip]; !fixed && ip.Is4() && !ip.Less(s.scope.Start) && !s.scope.End.Less(ip) {
			total--
		}
	}
	for _, l := range leases {
		if l.Interface == s.scope.Interface && now.Before(l.Expires) && s.inPool(l.IP) {
			used++
		}
	}
	if !s.scope.KnownOnly && used*10 >= total*9 {
		s.mu.Lock()
		s.warnOnce("full", "alert", "IP 已使用 %d／%d，即將用完；若裝置數量異常，可能是攻擊", used, total)
		s.mu.Unlock()
	}
	return used, total
}
