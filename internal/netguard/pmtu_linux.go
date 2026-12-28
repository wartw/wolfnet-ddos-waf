//go:build linux

package netguard

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// 有些線路的網卡 MTU 是 1500，實際能通過的卻較小，例如由前面的數據機撥號 PPPoE，或經過業者的通道。
// 本檔以不可分段的 ping 找出實際大小，不依賴途中設備回報「封包過大」。

const (
	probeFloor = 1200                   // 連這個大小都不通時，代表量測方式不適用，不調整
	probeWait  = 600 * time.Millisecond // 一般國際線路的往返時間在 300 毫秒以內
	probeEvery = 30 * time.Minute
)

// probeTargets 是量測對象，與多線路的預設健康檢查相同；至少要兩個能回應才採用結果。
var probeTargets = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("9.9.9.9")}

// Line 是一條對外線路。Mark 讓封包固定走這條線路；沒有使用多線路時為 0。
type Line struct {
	Iface string
	Mark  uint32
}

// echo 送出一個指定大小（含 IP 標頭）、不可分段的 ping，回報是否收到回應。
func echo(to netip.Addr, l Line, size int) bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	if l.Mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(l.Mark)); err != nil {
			return false
		}
	}
	// PROBE 模式設定不可分段，並忽略核心記住的路徑大小，每次都實際量測。
	if err := errors.Join(unix.BindToDevice(fd, l.Iface),
		unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE),
		unix.Connect(fd, &unix.SockaddrInet4{Addr: to.As4()})); err != nil {
		return false
	}
	msg, seq := make([]byte, size-20), uint16(rand.Uint32())
	msg[0] = 8
	binary.BigEndian.PutUint16(msg[6:], seq) // 識別碼與檢查碼由核心填入
	if _, err := unix.Write(fd, msg); err != nil {
		return false
	}
	buf, end := make([]byte, 2048), time.Now().Add(probeWait)
	for {
		left := time.Until(end)
		if left <= 0 {
			return false
		}
		tv := unix.NsecToTimeval(max(int64(left), int64(time.Millisecond)))
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return false
		}
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil { // 包含途中設備回報封包過大
			return false
		}
		if n >= 8 && buf[0] == 0 && binary.BigEndian.Uint16(buf[6:]) == seq {
			return true
		}
	}
}

// replies 對每個對象各試兩次，回傳有回應的對象。
func replies(targets []netip.Addr, l Line, size int) []netip.Addr {
	ok := make([]bool, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() { ok[i] = echo(t, l, size) || echo(t, l, size) })
	}
	wg.Wait()
	var out []netip.Addr
	for i, t := range targets {
		if ok[i] {
			out = append(out, t)
		}
	}
	return out
}

// pathMTU 找出一條線路實際能通過的大小；無法判斷時 ok 為 false。
func pathMTU(ctx context.Context, l Line, mtu int) (size int, ok bool) {
	if mtu <= probeFloor {
		return 0, false
	}
	if len(replies(probeTargets, l, mtu)) > 0 {
		return mtu, true
	}
	alive := replies(probeTargets, l, probeFloor)
	if len(alive) < 2 {
		return 0, false
	}
	low, high := probeFloor, mtu                        // low 可以通過，high 不能
	if mtu > 1492 && len(replies(alive, l, 1492)) > 0 { // 最常見的情形：前面的設備撥號 PPPoE
		low = 1492
	}
	for high-low > 1 && ctx.Err() == nil {
		mid := (low + high) / 2
		if len(replies(alive, l, mid)) > 0 {
			low = mid
		} else {
			high = mid
		}
	}
	// 量測途中若剛好斷線，結果會偏小；最後再確認一次。
	if ctx.Err() != nil || len(replies(alive, l, low)) == 0 || len(replies(alive, l, high)) > 0 {
		return 0, false
	}
	return low, true
}
