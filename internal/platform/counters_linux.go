//go:build linux

package platform

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// 計數器每個偵測週期都要讀。nft 指令每次執行都會先載入整張動態名單，
// 名單有十萬筆時要花約半秒，因此這裡直接用 netlink 讀取，成本與名單大小無關。

// counter 是一個具名計數器的累計值。
type counter struct{ packets, bytes uint64 }

// eachAttr 逐一取出 netlink 屬性；長度不符就停止。
func eachAttr(b []byte, fn func(typ uint16, data []byte)) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		fn(binary.NativeEndian.Uint16(b[2:])&0x3fff, b[4:n])
		b = b[min((n+3)&^3, len(b)):]
	}
}

// parseCounters 解析一次接收到的計數器清單並加入 out；done 代表核心已送完。
func parseCounters(b []byte, table string, out map[string]counter) (done bool, err error) {
	for len(b) >= 16 {
		n := int(binary.NativeEndian.Uint32(b))
		typ := binary.NativeEndian.Uint16(b[4:])
		if n < 16 || n > len(b) {
			return false, errors.New("netlink 訊息長度不符")
		}
		body := b[16:n]
		b = b[min((n+3)&^3, len(b)):]
		switch typ {
		case unix.NLMSG_DONE:
			return true, nil
		case unix.NLMSG_ERROR:
			if len(body) < 4 {
				return false, errors.New("netlink 錯誤訊息不完整")
			}
			return false, fmt.Errorf("讀取計數器失敗：%w", unix.Errno(-int32(binary.NativeEndian.Uint32(body))))
		case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWOBJ:
		default:
			continue
		}
		if len(body) < 4 {
			continue
		}
		var tab, name string
		var c counter
		eachAttr(body[4:], func(t uint16, d []byte) {
			switch t {
			case unix.NFTA_OBJ_TABLE:
				tab = strings.TrimRight(string(d), "\x00")
			case unix.NFTA_OBJ_NAME:
				name = strings.TrimRight(string(d), "\x00")
			case unix.NFTA_OBJ_DATA:
				eachAttr(d, func(t uint16, d []byte) {
					if len(d) != 8 {
						return
					}
					switch t {
					case unix.NFTA_COUNTER_BYTES:
						c.bytes = binary.BigEndian.Uint64(d)
					case unix.NFTA_COUNTER_PACKETS:
						c.packets = binary.BigEndian.Uint64(d)
					}
				})
			}
		})
		if tab == table && name != "" {
			out[name] = c
		}
	}
	return false, nil
}

// readCounters 讀取指定資料表的所有具名計數器。
func readCounters(table string) (map[string]counter, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		return nil, err
	}
	kind := binary.BigEndian.AppendUint32(nil, unix.NFT_OBJECT_COUNTER)
	body := append([]byte{unix.NFPROTO_INET, 0, 0, 0}, nlAttr(unix.NFTA_OBJ_TABLE, append([]byte(table), 0))...)
	body = append(body, nlAttr(unix.NFTA_OBJ_TYPE, kind)...)
	msg := make([]byte, 16, 16+len(body))
	binary.NativeEndian.PutUint32(msg, uint32(16+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETOBJ)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, append(msg, body...), 0, kernel); err != nil {
		return nil, err
	}
	out, buf := map[string]counter{}, make([]byte, 64<<10)
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("讀取計數器失敗：%w", err)
		}
		if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue // 只接受核心送來的訊息
		}
		if done, err := parseCounters(buf[:n], table, out); done || err != nil {
			return out, err
		}
	}
}
