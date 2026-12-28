//go:build linux

package platform

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// udpFrame 組出檢查碼正確的 UDP 封包，連接埠 9 為目的地。
func udpFrame(mac net.HardwareAddr, src, dst netip.Addr, sport uint16) []byte {
	sum := func(b []byte, n uint32) uint16 {
		for i := 0; i+1 < len(b); i += 2 {
			n += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		for n > 0xffff {
			n = n>>16 + n&0xffff
		}
		return ^uint16(n)
	}
	udp := make([]byte, 12) // 標頭與 4 位元組內容
	binary.BigEndian.PutUint16(udp, sport)
	binary.BigEndian.PutUint16(udp[2:], 9)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	addrs := append(src.AsSlice(), dst.AsSlice()...)
	binary.BigEndian.PutUint16(udp[6:], sum(append(addrs, udp...), 17+uint32(len(udp))))
	b := append(append([]byte{}, mac...), 2, 0, 0, 0, 0, 1)
	if src.Is4() {
		ip := make([]byte, 12, 20)
		ip[0], ip[3], ip[8], ip[9] = 0x45, byte(20+len(udp)), 64, 17
		ip = append(ip, addrs...)
		binary.BigEndian.PutUint16(ip[10:], sum(ip, 0))
		return append(append(append(b, 8, 0), ip...), udp...)
	}
	ip := []byte{0x60, 0, 0, 0, 0, byte(len(udp)), 17, 64}
	return append(append(append(append(b, 0x86, 0xdd), ip...), addrs...), udp...)
}

// TestConnLimit 以真正的封包確認連線數上限：達到上限前全部放行、總量不超過保證值、
// 既有連線不受影響、不同來源互不影響，而且連線結束後會恢復。
func TestConnLimit(t *testing.T) {
	ctx := context.Background()
	for _, limit := range []int{20, 500} {
		h, _ := testHybrid(t, Options{Scrub: true, Limits: Limits{Conns: limit}})
		ip(t, "addr add 198.51.100.1/24 dev xb")
		for f, v := range map[string]string{"ipv4/conf/all/rp_filter": "0", "ipv4/conf/xb/rp_filter": "0", "netfilter/nf_conntrack_udp_timeout": "8"} {
			if err := os.WriteFile("/proc/sys/net/"+f, []byte(v), 0); err != nil {
				t.Fatal(err)
			}
		}
		pairs := [][3]string{{"192.0.2.1", "192.0.2.2", "198.51.100.1"}}
		if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
			ip(t, "-6 addr add 2001:db8:1::1/64 dev xb nodad")
			ip(t, "-6 route add default dev xb")
			pairs = append(pairs, [3]string{"2001:db8:a::1", "2001:db8:b::1", "2001:db8:1::1"})
		}
		in, out := testDev(t, "xb"), testDev(t, "xa")
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pairs {
			a, b, dst := netip.MustParseAddr(p[0]), netip.MustParseAddr(p[1]), netip.MustParseAddr(p[2])
			sink, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 9)))
			if err != nil {
				t.Fatal(err)
			}
			// 一般的設定會被 rmem_max 限制，新核心只放得下約 440 個封包，會誤判成被擋下。
			raw, err := sink.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			if cerr := raw.Control(func(s uintptr) {
				err = unix.SetsockoptInt(int(s), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20)
			}); cerr != nil || err != nil {
				t.Fatal(cerr, err)
			}
			// send 從 src 送出 n 個不同連接埠的封包，回傳實際收到的連接埠。
			send := func(src netip.Addr, first, n int) map[uint16]bool {
				t.Helper()
				for i := range n {
					if err := unix.Sendto(fd, udpFrame(in.HardwareAddr, src, dst, uint16(first+i)), 0, &unix.SockaddrLinklayer{Ifindex: out.Index, Halen: 6}); err != nil {
						t.Fatal(err)
					}
					if i%50 == 49 { // 避免送太快而在佇列中遺失
						time.Sleep(time.Millisecond)
					}
				}
				got, buf := map[uint16]bool{}, make([]byte, 64)
				for {
					sink.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
					_, from, err := sink.ReadFromUDPAddrPort(buf)
					if err != nil {
						return got
					}
					got[from.Port()] = true
				}
			}
			bins, each := connBins(limit)
			before := send(a, 1000, limit*9/10)
			if len(before) != limit*9/10 {
				t.Errorf("上限 %d、%s：未達上限就被擋下，只收到 %d 個", limit, a, len(before))
			}
			total := len(before) + len(send(a, 5000, 6*limit))
			t.Logf("上限 %d、%s：實際放行 %d 條，保證值 %d", limit, a, total, bins*each)
			if total < limit || total > bins*each {
				t.Errorf("上限 %d、%s：放行 %d 條，應介於 %d 與 %d", limit, a, total, limit, bins*each)
			}
			if got := send(a, 1000, 10); len(got) != 10 {
				t.Errorf("既有連線不應受影響，只收到 %d 個", len(got))
			}
			if got := send(b, 1000, limit/2); len(got) != limit/2 {
				t.Errorf("其他來源不應受影響，只收到 %d 個", len(got))
			}
			s, err := h.Observe(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(s.Over) != 1 || s.Over[0].Metric != "conns" || !s.Over[0].Source.Contains(a) {
				t.Errorf("應只回報超量的來源：%+v", s.Over)
			}
			time.Sleep(9500 * time.Millisecond)
			if got := send(a, 20000, limit/2); len(got) != limit/2 {
				t.Errorf("連線結束後應恢復，只收到 %d 個", len(got))
			}
			sink.Close()
		}
		unix.Close(fd)
		h.Close()
	}
}

// testDev 取得網路介面。
func testDev(t *testing.T, name string) *net.Interface {
	t.Helper()
	i, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// TestConnBins 確認分組後的上限不低於設定值，也不會放寬太多。
func TestConnBins(t *testing.T) {
	for _, limit := range []int{1, 20, 59, 60, 500, 2000, 100000} {
		bins, each := connBins(limit)
		if total := bins * each; total < limit || total > limit*2 || (limit < 60 && total != limit) {
			t.Errorf("上限 %d 分成 %d 組、每組 %d", limit, bins, each)
		}
	}
}
