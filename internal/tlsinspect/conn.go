package tlsinspect

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"scrubd/internal/appctl"
)

// clientConn 是用戶端連線；已經預讀的內容會先送出，關閉時一併清理工作階段。
type clientConn struct {
	*net.TCPConn
	pre  []byte
	sess *session
	once sync.Once
}

// Read 先回傳預讀的內容，再讀取網路。
func (c *clientConn) Read(b []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(b, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.TCPConn.Read(b)
}

// Close 關閉連線並清理工作階段。
func (c *clientConn) Close() error {
	err := c.TCPConn.Close()
	c.once.Do(func() {
		if c.sess != nil {
			c.sess.close()
		}
	})
	return err
}

// sniffConn 是已解密、但預讀過開頭內容的連線。
type sniffConn struct {
	net.Conn
	r    io.Reader
	sess *session
}

// Read 先回傳預讀的內容，再讀取後續內容。
func (c *sniffConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// readHello 讀取完整的 ClientHello。回傳的 raw 是已讀取的原始內容，之後必須原封不動交給下一步。
func readHello(c net.Conn) (h appctl.Hello, raw []byte, err error) {
	buf := make([]byte, 0, 4096)
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, make([]byte, cap(buf))...)[:len(buf)]
		}
		n, err := c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if h, done, ok := appctl.Peek(buf); done {
			if !ok {
				return h, buf, errNotTLS
			}
			return h, buf, nil
		}
		if err != nil {
			return h, buf, err
		}
	}
}

// errNotTLS 代表連線不是合法的 TLS。
var errNotTLS = errors.New("不是合法的 TLS 連線")

// originalDst 取得連線被導向之前的目的位址。
func originalDst(c *net.TCPConn) (netip.AddrPort, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	local := c.LocalAddr().(*net.TCPAddr).AddrPort()
	v4 := local.Addr().Unmap().Is4()
	var out netip.AddrPort
	var serr error
	err = rc.Control(func(fd uintptr) {
		// SO_ORIGINAL_DST 與 IP6T_SO_ORIGINAL_DST 的編號都是 80。
		if v4 {
			var sa unix.RawSockaddrInet4
			if serr = getsockopt(fd, unix.SOL_IP, unsafe.Pointer(&sa), unsafe.Sizeof(sa)); serr == nil {
				p := (*[2]byte)(unsafe.Pointer(&sa.Port))
				out = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(p[0])<<8|uint16(p[1]))
			}
			return
		}
		var sa unix.RawSockaddrInet6
		if serr = getsockopt(fd, unix.SOL_IPV6, unsafe.Pointer(&sa), unsafe.Sizeof(sa)); serr == nil {
			p := (*[2]byte)(unsafe.Pointer(&sa.Port))
			out = netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), uint16(p[0])<<8|uint16(p[1]))
		}
	})
	if err = errors.Join(err, serr); err != nil {
		return out, err
	}
	if out == netip.AddrPortFrom(local.Addr().Unmap(), local.Port()) {
		return out, errors.New("連線不是由本系統導向")
	}
	return out, nil
}

// getsockopt 讀取 socket 選項的原始內容。
func getsockopt(fd uintptr, level int, p unsafe.Pointer, size uintptr) error {
	n := uint32(size)
	_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, uintptr(level), 80, uintptr(p), uintptr(unsafe.Pointer(&n)), 0)
	if e != 0 {
		return e
	}
	return nil
}

// relay 在兩條連線之間雙向轉送，直到任一方向發生錯誤或兩邊都結束。
// 兩端都是 TCP 時由核心直接搬移資料，不經過程式的記憶體。
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			cw.CloseWrite()
			// 一端結束後，另一端最多再等一段時間，避免連線永遠停在半開狀態。
			dst.SetReadDeadline(time.Now().Add(5 * time.Minute))
			return
		}
		a.Close()
		b.Close()
	}
	wg.Go(func() { pipe(a, b) })
	wg.Go(func() { pipe(b, a) })
	wg.Wait()
	a.Close()
	b.Close()
}

// looksHTTP 判斷解密後的開頭是否為 HTTP 請求。
func looksHTTP(b []byte) bool {
	i := bytes.IndexByte(b, ' ')
	if i < 3 || i > 10 {
		return false
	}
	for _, c := range b[:i] {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}
