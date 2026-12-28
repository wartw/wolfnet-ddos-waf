package sdwan

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// bindLine 讓連線固定走指定的線路，不受目前的選路結果影響，才能量測到備援線路。
func bindLine(fd, id int, iface string) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(lineMark(id))); err != nil {
		return err
	}
	// 同時綁定介面更可靠；5.7 以前的核心需要額外權限，失敗時仍可依標記選路。
	_ = unix.BindToDevice(fd, iface)
	return nil
}

// probe 檢查一個目標一次，回傳往返時間。對方明確拒絕連線也代表線路正常。
func probe(ctx context.Context, t Target, id int, iface string, timeout time.Duration) (time.Duration, error) {
	if t.Type == "ping" {
		return ping(t.Addr, id, iface, timeout)
	}
	d := net.Dialer{Timeout: timeout, Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) { err = bindLine(int(fd), id, iface) }); e != nil {
			return e
		}
		return err
	}}
	begin := time.Now()
	c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(t.Addr, t.Port).String())
	rtt := time.Since(begin)
	if errors.Is(err, unix.ECONNREFUSED) {
		return rtt, nil
	}
	if err != nil {
		return 0, err
	}
	c.(*net.TCPConn).SetLinger(0) // 直接結束，不留下 TIME_WAIT
	c.Close()
	return rtt, nil
}

// pingSocket 建立不需要原始封包權限的 ICMP 連線；系統須允許本服務的群組使用。
func pingSocket(v6 bool) (int, error) {
	if v6 {
		return unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	}
	return unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
}

// pingAllowed 回報系統是否允許使用 ping 檢查。
func pingAllowed() bool {
	fd, err := pingSocket(false)
	if err != nil {
		return false
	}
	unix.Close(fd)
	return true
}

// ping 送出一個 ICMP Echo 並等待回應。
func ping(a netip.Addr, id int, iface string, timeout time.Duration) (time.Duration, error) {
	fd, err := pingSocket(a.Is6())
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if err := bindLine(fd, id, iface); err != nil {
		return 0, err
	}
	var to unix.Sockaddr
	req, reply := byte(8), byte(0)
	if a.Is6() {
		to, req, reply = &unix.SockaddrInet6{Addr: a.As16()}, 128, 129
	} else {
		to = &unix.SockaddrInet4{Addr: a.As4()}
	}
	if err := unix.Connect(fd, to); err != nil {
		return 0, err
	}
	seq := uint16(rand.Uint32())
	msg := make([]byte, 40)
	msg[0] = req
	binary.BigEndian.PutUint16(msg[6:], seq) // 識別碼與檢查碼由核心填入
	copy(msg[8:], "scrubd line check")
	begin := time.Now()
	if _, err := unix.Write(fd, msg); err != nil {
		return 0, err
	}
	buf := make([]byte, 256)
	for {
		left := timeout - time.Since(begin)
		if left <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		tv := unix.NsecToTimeval(max(int64(left), int64(time.Millisecond)))
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return 0, err
		}
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n >= 8 && buf[0] == reply && binary.BigEndian.Uint16(buf[6:]) == seq {
			return time.Since(begin), nil
		}
	}
}

// result 是一次檢查中單一目標的結果。
type result struct {
	rtt time.Duration
	ok  bool
}

// probeAll 同時檢查所有目標。
func probeAll(ctx context.Context, ts []Target, id int, iface string, timeout time.Duration) []result {
	out := make([]result, len(ts))
	var wg sync.WaitGroup
	for i, t := range ts {
		wg.Go(func() {
			rtt, err := probe(ctx, t, id, iface, timeout)
			out[i] = result{rtt, err == nil}
		})
	}
	wg.Wait()
	return out
}
