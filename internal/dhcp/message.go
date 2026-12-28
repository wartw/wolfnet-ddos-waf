package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

// 本檔處理 DHCP 訊息的格式（RFC 2131、2132），不碰網路，因此能直接做模糊測試。

// DHCP 訊息類型。
const (
	msgDiscover = 1
	msgOffer    = 2
	msgRequest  = 3
	msgDecline  = 4
	msgAck      = 5
	msgNak      = 6
	msgRelease  = 7
	msgInform   = 8
)

// 會用到的選項編號。
const (
	optMask      = 1
	optRouter    = 3
	optDNS       = 6
	optHostname  = 12
	optDomain    = 15
	optNTP       = 42
	optRequested = 50
	optLease     = 51
	optType      = 53
	optServerID  = 54
	optParams    = 55
	optRenew     = 58
	optRebind    = 59
	optRelayInfo = 82
	optEnd       = 255
)

const (
	headerLen     = 236 // 固定欄位長度，不含識別碼
	minReply      = 300 // 部分舊設備不接受更短的回應
	maxReply      = 548 // 用戶端保證能接收的長度
	flagBroadcast = 1 << 15
)

var magic = [4]byte{99, 130, 83, 99} // DHCP 識別碼

// hwAddr 是乙太網路位址；使用陣列才能當作 map 的鍵。
type hwAddr [6]byte

// String 回傳冒號分隔的寫法。
func (h hwAddr) String() string { return net.HardwareAddr(h[:]).String() }

// MarshalText 讓位址在 JSON 中以文字表示。
func (h hwAddr) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText 解析文字；只接受可用於單一主機的乙太網路位址。
func (h *hwAddr) UnmarshalText(b []byte) error {
	a, err := net.ParseMAC(string(b))
	if err != nil || len(a) != len(h) {
		return errors.New("MAC 位址格式應為 aa:bb:cc:dd:ee:ff")
	}
	copy(h[:], a)
	if !h.unicast() {
		return errors.New("MAC 位址不可為零、廣播或群播位址")
	}
	return nil
}

// unicast 判斷是否為單一主機的位址。
func (h hwAddr) unicast() bool { return h != hwAddr{} && h[0]&1 == 0 }

// option 是一個選項；回應時依加入的順序輸出。
type option struct {
	code byte
	data []byte
}

// message 是一則 DHCP 訊息。只保留會用到的欄位。
type message struct {
	op     byte // 1 為用戶端送出，2 為伺服器回應
	xid    [4]byte
	flags  uint16
	ciaddr netip.Addr // 用戶端目前使用的位址
	yiaddr netip.Addr // 分配給用戶端的位址
	giaddr netip.Addr // 轉送代理的位址
	mac    hwAddr
	opts   []option
}

// get 回傳選項內容；沒有時為 nil。
func (m *message) get(code byte) []byte {
	for _, o := range m.opts {
		if o.code == code {
			return o.data
		}
	}
	return nil
}

// addr 取得內容為單一 IPv4 位址的選項；沒有或格式不符時回傳零值。
func (m *message) addr(code byte) netip.Addr {
	if b := m.get(code); len(b) == 4 {
		return netip.AddrFrom4([4]byte(b))
	}
	return netip.Addr{}
}

// kind 回傳訊息類型；不是 DHCP 訊息時為 0。
func (m *message) kind() byte {
	if b := m.get(optType); len(b) == 1 {
		return b[0]
	}
	return 0
}

// add 加入一個選項。
func (m *message) add(code byte, data []byte) { m.opts = append(m.opts, option{code, data}) }

var errMessage = errors.New("不是正確的 DHCP 訊息")

// parseMessage 解析訊息。內容來自不受信任的裝置：長度逐一檢查，任何不符都拒絕。
func parseMessage(b []byte) (*message, error) {
	if len(b) < headerLen+len(magic) || !bytes.Equal(b[headerLen:headerLen+4], magic[:]) || b[1] != 1 || b[2] != 6 {
		return nil, errMessage
	}
	ip := func(at int) netip.Addr { return netip.AddrFrom4([4]byte(b[at : at+4])) }
	m := &message{op: b[0], xid: [4]byte(b[4:8]), flags: binary.BigEndian.Uint16(b[10:]),
		ciaddr: ip(12), yiaddr: ip(16), giaddr: ip(24), mac: hwAddr(b[28:34])}
	rest := b[headerLen+4:]
	for len(rest) > 0 {
		code := rest[0]
		rest = rest[1:]
		if code == 0 {
			continue
		}
		if code == optEnd {
			break
		}
		if len(rest) < 1 || len(rest)-1 < int(rest[0]) {
			return nil, errMessage
		}
		n := int(rest[0])
		// 重複的選項只採用第一個（見 get），避免同一則訊息有兩種解讀。
		m.add(code, rest[1:1+n])
		rest = rest[1+n:]
	}
	if !m.mac.unicast() || m.kind() == 0 {
		return nil, errMessage
	}
	return m, nil
}

// put4 寫入 IPv4 位址；零值維持 0.0.0.0。
func put4(b []byte, a netip.Addr) {
	if a.Is4() {
		v := a.As4()
		copy(b, v[:])
	}
}

// marshal 產生訊息內容。放不下的選項會略過，所以重要的選項要先加入。
func (m *message) marshal() []byte {
	b := make([]byte, headerLen, maxReply)
	b[0], b[1], b[2] = m.op, 1, 6
	copy(b[4:], m.xid[:])
	binary.BigEndian.PutUint16(b[10:], m.flags)
	put4(b[12:], m.ciaddr)
	put4(b[16:], m.yiaddr)
	put4(b[24:], m.giaddr)
	copy(b[28:], m.mac[:])
	b = append(b, magic[:]...)
	for _, o := range m.opts {
		if len(o.data) > 255 || len(b)+2+len(o.data)+1 > maxReply {
			continue
		}
		b = append(append(b, o.code, byte(len(o.data))), o.data...)
	}
	b = append(b, optEnd)
	for len(b) < minReply {
		b = append(b, 0)
	}
	return b
}

// ip4s 把位址串接成選項內容。
func ip4s(as ...netip.Addr) []byte {
	b := make([]byte, 0, 4*len(as))
	for _, a := range as {
		v := a.As4()
		b = append(b, v[:]...)
	}
	return b
}

// u32 把秒數等數值轉成選項內容。
func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

// cleanName 整理裝置自報的名稱：只留下主機名稱允許的字元。名稱由裝置決定，不可用來辨識身分。
func cleanName(b []byte) string {
	out := make([]byte, 0, min(len(b), 63))
	for _, c := range b {
		if len(out) == 63 {
			break
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			out = append(out, c)
		}
	}
	return string(out)
}

const (
	ethLen       = 14
	ipLen        = 20
	udpLen       = 8
	etherIPv4    = 0x0800
	etherARP     = 0x0806
	serverPort   = 67
	clientPort   = 68
	maxFrameSize = 1514
)

var broadcastMAC = hwAddr{255, 255, 255, 255, 255, 255}

// frame 是一個收到的 DHCP 封包。
type frame struct {
	src     hwAddr // 實際送出封包的網卡
	from    netip.Addr
	dport   uint16
	payload []byte
}

// parseFrame 解開乙太網路、IPv4 與 UDP 標頭。
// 不檢查 UDP 總和檢查碼：虛擬網卡會把計算留給硬體，收到時常是尚未填好的值。
func parseFrame(b []byte) (frame, bool) {
	if len(b) < ethLen+ipLen+udpLen || binary.BigEndian.Uint16(b[12:]) != etherIPv4 {
		return frame{}, false
	}
	f := frame{src: hwAddr(b[6:12])}
	ip := b[ethLen:]
	hl, total := int(ip[0]&15)*4, int(binary.BigEndian.Uint16(ip[2:]))
	// 分段的封包沒有合法用途，直接拒絕。
	if ip[0]>>4 != 4 || hl < ipLen || total > len(ip) || total < hl+udpLen || ip[9] != 17 || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 {
		return frame{}, false
	}
	udp := ip[hl:total]
	n := int(binary.BigEndian.Uint16(udp[4:]))
	if n < udpLen || n > len(udp) {
		return frame{}, false
	}
	f.from, f.dport, f.payload = netip.AddrFrom4([4]byte(ip[12:16])), binary.BigEndian.Uint16(udp[2:]), udp[udpLen:n]
	return f, true
}

// sum16 累加網際網路總和檢查碼。
func sum16(s uint32, b []byte) uint32 {
	for ; len(b) > 1; b = b[2:] {
		s += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

// fold 完成總和檢查碼。
func fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// buildFrame 組成完整的乙太網路封包。用戶端此時還沒有 IP，無法用一般的 UDP 通訊端送達。
func buildFrame(src, dst hwAddr, from, to netip.AddrPort, payload []byte) []byte {
	b := make([]byte, ethLen+ipLen+udpLen, ethLen+ipLen+udpLen+len(payload))
	copy(b, dst[:])
	copy(b[6:], src[:])
	be := binary.BigEndian
	be.PutUint16(b[12:], etherIPv4)
	ip, udp := b[ethLen:ethLen+ipLen], b[ethLen+ipLen:]
	ip[0], ip[1], ip[8], ip[9] = 0x45, 0x10, 64, 17
	be.PutUint16(ip[2:], uint16(ipLen+udpLen+len(payload)))
	put4(ip[12:], from.Addr())
	put4(ip[16:], to.Addr())
	be.PutUint16(ip[10:], fold(sum16(0, ip)))
	be.PutUint16(udp, from.Port())
	be.PutUint16(udp[2:], to.Port())
	be.PutUint16(udp[4:], uint16(udpLen+len(payload)))
	s := sum16(sum16(sum16(17+uint32(udpLen+len(payload)), ip[12:20]), udp), payload)
	c := fold(s)
	if c == 0 { // UDP 以 0 代表沒有檢查碼
		c = 0xffff
	}
	be.PutUint16(udp[6:], c)
	return append(b, payload...)
}
