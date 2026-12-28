//go:build linux

package qos

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"
)

// 每兩秒要讀一次所有類別的用量。tc 與 nft 的文字輸出隨版本不同，執行一次也比較慢，
// 因此讀取一律直接用 netlink；只有變更設定才執行 tc 與 nft。

// attr 組出一個 netlink 屬性。
func attr(typ uint16, data []byte) []byte {
	b := make([]byte, 4, (4+len(data)+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(data)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	b = append(b, data...)
	return b[:cap(b)]
}

// eachAttr 逐一取出屬性；長度不符就停止。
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

// dump 送出一個查詢，並把每一則回應的內容交給 fn。
func dump(proto int, typ uint16, body []byte, fn func(body []byte)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		return err
	}
	msg := make([]byte, 16, 16+len(body))
	binary.NativeEndian.PutUint32(msg, uint32(16+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	if err := unix.Sendto(fd, append(msg, body...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("netlink 讀取失敗：%w", err)
		}
		if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue // 只接受核心送來的訊息
		}
		if done, err := eachMessage(buf[:n], fn); done || err != nil {
			return err
		}
	}
}

// eachMessage 拆開一次接收到的內容；done 代表核心已送完。
func eachMessage(b []byte, fn func(body []byte)) (done bool, err error) {
	for len(b) >= 16 {
		n := int(binary.NativeEndian.Uint32(b))
		if n < 16 || n > len(b) {
			return false, errors.New("netlink 訊息長度不符")
		}
		typ, body := binary.NativeEndian.Uint16(b[4:]), b[16:n]
		b = b[min((n+3)&^3, len(b)):]
		switch typ {
		case unix.NLMSG_DONE:
			return true, nil
		case unix.NLMSG_ERROR:
			if len(body) < 4 {
				return false, errors.New("netlink 錯誤訊息不完整")
			}
			return false, unix.Errno(-int32(binary.NativeEndian.Uint32(body)))
		}
		fn(body)
	}
	return false, nil
}

// tcObj 是一個 qdisc 或類別。
type tcObj struct {
	ifindex        int
	handle, parent uint32
	kind           string
	bytes          uint64
}

// parseTC 解析 tcmsg 與其屬性。
func parseTC(b []byte) (o tcObj, ok bool) {
	if len(b) < 20 {
		return o, false
	}
	o.ifindex = int(int32(binary.NativeEndian.Uint32(b[4:])))
	o.handle, o.parent = binary.NativeEndian.Uint32(b[8:]), binary.NativeEndian.Uint32(b[12:])
	eachAttr(b[20:], func(t uint16, d []byte) {
		switch t {
		case unix.TCA_KIND:
			o.kind = strings.TrimRight(string(d), "\x00")
		case unix.TCA_STATS2:
			eachAttr(d, func(t uint16, d []byte) {
				if t == 1 && len(d) >= 8 { // TCA_STATS_BASIC 的第一個欄位是 64 位元的位元組數
					o.bytes = binary.NativeEndian.Uint64(d)
				}
			})
		}
	})
	return o, true
}

// listTC 讀取一個介面的所有 qdisc 或類別。
func listTC(typ uint16, ifindex int) ([]tcObj, error) {
	body := make([]byte, 20)
	binary.NativeEndian.PutUint32(body[4:], uint32(ifindex))
	var out []tcObj
	err := dump(unix.NETLINK_ROUTE, typ, body, func(b []byte) {
		if o, ok := parseTC(b); ok && o.ifindex == ifindex { // 核心會回傳所有介面的 qdisc
			out = append(out, o)
		}
	})
	return out, err
}

// listAddrs 讀取一個 nft 集合內的所有位址。
func listAddrs(table, set string) ([]netip.Addr, error) {
	body := []byte{unix.NFPROTO_INET, 0, 0, 0}
	body = append(body, attr(unix.NFTA_SET_ELEM_LIST_TABLE, append([]byte(table), 0))...)
	body = append(body, attr(unix.NFTA_SET_ELEM_LIST_SET, append([]byte(set), 0))...)
	var out []netip.Addr
	err := dump(unix.NETLINK_NETFILTER, unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETSETELEM, body, func(b []byte) {
		if len(b) > 4 {
			out = append(out, parseElems(b[4:])...)
		}
	})
	return out, err
}

// parseElems 從集合內容的屬性取出位址。
func parseElems(b []byte) (out []netip.Addr) {
	eachAttr(b, func(t uint16, d []byte) {
		if t != unix.NFTA_SET_ELEM_LIST_ELEMENTS {
			return
		}
		eachAttr(d, func(_ uint16, d []byte) { // 每個元素
			eachAttr(d, func(t uint16, d []byte) {
				if t != unix.NFTA_SET_ELEM_KEY {
					return
				}
				eachAttr(d, func(t uint16, d []byte) {
					if a, ok := netip.AddrFromSlice(d); t == unix.NFTA_DATA_VALUE && ok {
						out = append(out, a)
					}
				})
			})
		})
	})
	return out
}
