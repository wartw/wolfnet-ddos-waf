package dhcp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// 本檔直接在網路介面收送封包。用戶端取得位址前沒有 IP，一般通訊端無法只回給它；
// 直接收送也不受防火牆的預設丟棄影響，使用者不必另外開放 67 埠。

// wire 是掛在單一介面上的封包通訊端。
type wire struct {
	*os.File
}

// htons 轉成網路位元組順序。
func htons(v uint16) uint16 {
	return binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, v))
}

// openWire 開啟封包通訊端。過濾條件在綁定介面之前就裝好，不會收到無關的流量。
func openWire(ifc *net.Interface, proto uint16, filter []bpf.Instruction) (*wire, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EAFNOSUPPORT) {
			return nil, errors.New("權限不足：服務設定需要 CAP_NET_RAW 與 AF_PACKET，請用新版安裝腳本更新服務")
		}
		return nil, err
	}
	if err = attach(fd, filter); err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifc.Index})
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &wire{os.NewFile(uintptr(fd), "packet:"+ifc.Name)}, nil
}

// attach 在通訊端裝上核心過濾條件。
func attach(fd int, prog []bpf.Instruction) error {
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return err
	}
	f := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		f[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]})
}

// dhcpFilter 只收送給本機或廣播、沒有 VLAN 標籤，且目的為 67 或 68 埠的 UDP 封包。
// 帶標籤的封包屬於其他網段，若一併處理，會把位址發給不該在這裡的裝置。
var dhcpFilter = []bpf.Instruction{
	bpf.LoadExtension{Num: bpf.ExtType},
	bpf.JumpIf{Cond: bpf.JumpGreaterOrEqual, Val: 3, SkipTrue: 10}, // 送往別台主機或本機送出
	bpf.LoadExtension{Num: bpf.ExtVLANTagPresent},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0, SkipTrue: 8},
	bpf.LoadAbsolute{Off: ethLen + 9, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 17, SkipTrue: 6},
	bpf.LoadAbsolute{Off: ethLen + 6, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x3fff, SkipTrue: 4}, // 分段
	bpf.LoadMemShift{Off: ethLen},
	bpf.LoadIndirect{Off: ethLen + 2, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: serverPort, SkipTrue: 2},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: clientPort, SkipTrue: 1},
	bpf.RetConstant{Val: 0},
	bpf.RetConstant{Val: maxFrameSize},
}

// reservePort 占住這個介面的 UDP 67 埠：能發現本機已有其他 DHCP 程式，
// 核心也不會對用戶端回應「連接埠無法連線」。內容由封包通訊端處理，這裡全部丟棄。
func reservePort(name string) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = attach(fd, []bpf.Instruction{bpf.RetConstant{Val: 0}}); err == nil {
		if err = unix.BindToDevice(fd, name); err == nil {
			err = unix.Bind(fd, &unix.SockaddrInet4{Port: serverPort})
		}
	}
	if err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EADDRINUSE) {
			return nil, errors.New("本機已有其他 DHCP 伺服器占用 67 埠（例如 dnsmasq 或 AdGuard Home），請先停用它")
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), "dhcp-port"), nil
}

// locate 找出介面目前的網路卡位址，以及包含 inside 的 IPv4 網段。
func locate(name string, inside netip.Addr) (*net.Interface, hwAddr, netip.Prefix, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, hwAddr{}, netip.Prefix{}, fmt.Errorf("找不到網路介面 %s", name)
	}
	if len(ifc.HardwareAddr) != 6 || ifc.Flags&net.FlagLoopback != 0 {
		return nil, hwAddr{}, netip.Prefix{}, fmt.Errorf("%s 不是乙太網路介面，無法提供 DHCP", name)
	}
	if ifc.Flags&net.FlagUp == 0 {
		return nil, hwAddr{}, netip.Prefix{}, fmt.Errorf("網路介面 %s 沒有啟用", name)
	}
	for _, p := range prefixes(ifc) {
		if p.Contains(inside) {
			return ifc, hwAddr(ifc.HardwareAddr), p, nil
		}
	}
	return nil, hwAddr{}, netip.Prefix{}, fmt.Errorf("%s 沒有與位址範圍同網段的 IPv4 位址，請先在系統設定本機 IP", name)
}

// prefixes 列出介面的 IPv4 位址與遮罩。
func prefixes(ifc *net.Interface) []netip.Prefix {
	as, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

const arpWait = 400 * time.Millisecond // 區域網路的裝置通常在數毫秒內回應

// arpProbe 詢問是否有裝置正在使用 ip（RFC 5227）。查不出來時視為沒有人使用。
func arpProbe(ifc *net.Interface, mac hwAddr, ip netip.Addr) (hwAddr, bool) {
	w, err := openWire(ifc, etherARP, []bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtVLANTagPresent},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0, SkipTrue: 2},
		bpf.LoadAbsolute{Off: ethLen + 14, Size: 4}, // 送出者的 IP
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: num(ip), SkipTrue: 1},
		bpf.RetConstant{Val: 0},
		bpf.RetConstant{Val: 64},
	})
	if err != nil {
		return hwAddr{}, false
	}
	defer w.Close()
	q := append([]byte{}, broadcastMAC[:]...)
	q = append(q, mac[:]...)
	q = append(q, etherARP>>8, etherARP&255, 0, 1, etherIPv4>>8, 0, 6, 4, 0, 1)
	q = append(q, mac[:]...)
	q = append(q, make([]byte, 4+6)...) // 送出者 IP 填零，不會污染其他裝置的紀錄
	q = append(q, ip4s(ip)...)
	q = append(q, make([]byte, 60-len(q))...)
	deadline := time.Now().Add(arpWait)
	b := make([]byte, 64)
	for i := range 2 { // 送兩次，避免單一封包遺失
		if _, err := w.Write(q); err != nil {
			return hwAddr{}, false
		}
		w.SetReadDeadline(deadline.Add(-arpWait / 2 * time.Duration(1-i)))
		if n, err := w.Read(b); err == nil && n >= ethLen+14 {
			return hwAddr(b[ethLen+8 : ethLen+14]), true
		}
	}
	return hwAddr{}, false
}

// searchFrame 產生尋找其他 DHCP 伺服器的封包，識別碼為隨機值。
func searchFrame(mac hwAddr) []byte {
	m := &message{op: 1, flags: flagBroadcast, mac: mac}
	rand.Read(m.xid[:])
	m.add(optType, []byte{msgDiscover})
	all := netip.AddrFrom4([4]byte{255, 255, 255, 255})
	return buildFrame(mac, broadcastMAC, netip.AddrPortFrom(netip.IPv4Unspecified(), clientPort), netip.AddrPortFrom(all, serverPort), m.marshal())
}

// rival 判斷封包是否來自另一台 DHCP 伺服器，並回傳它的位址。
func rival(f frame, self netip.Addr) (netip.Addr, bool) {
	if f.dport != clientPort {
		return netip.Addr{}, false
	}
	m, err := parseMessage(f.payload)
	if err != nil || m.op != 2 || (m.kind() != msgOffer && m.kind() != msgAck) {
		return netip.Addr{}, false
	}
	ip := m.addr(optServerID)
	if !ip.IsValid() {
		ip = f.from
	}
	return ip, ip != self
}

// findRivals 主動尋找介面上的其他 DHCP 伺服器。
func findRivals(ifc *net.Interface, mac hwAddr, self netip.Addr, wait time.Duration) ([]Rival, error) {
	w, err := openWire(ifc, etherIPv4, dhcpFilter)
	if err != nil {
		return nil, err
	}
	defer w.Close()
	q := searchFrame(mac)
	if _, err := w.Write(q); err != nil {
		return nil, err
	}
	again := time.AfterFunc(wait/4, func() { w.Write(q) }) // 重送一次，避免單一封包遺失
	defer again.Stop()
	w.SetReadDeadline(time.Now().Add(wait))
	var out []Rival
	seen := map[netip.Addr]bool{}
	b := make([]byte, maxFrameSize)
	for len(out) < 8 {
		n, err := w.Read(b)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			return nil, err
		}
		if f, ok := parseFrame(b[:n]); ok {
			if ip, ok := rival(f, self); ok && !seen[ip] {
				seen[ip] = true
				out = append(out, Rival{ip, f.src, time.Now()})
			}
		}
	}
	return out, nil
}
