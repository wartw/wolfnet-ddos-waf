//go:build linux

package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// 本檔直接使用 netlink 的 NFLOG 協定接收核心送來的封包樣本，不需要額外套件或 libpcap。

const (
	nfulnlMsgPacket = 0
	nfulnlMsgConfig = 1
	nfulaCfgCmd     = 1
	nfulaCfgMode    = 2
	nfulaPayload    = 9
	nfulaPrefix     = 10
	nfulnlCfgBind   = 1
	nfulnlCopyPkt   = 2
	sampleSnapLen   = 256
)

// nlAttr 編碼一個 netlink 屬性，並補齊到 4 位元組邊界。
func nlAttr(typ uint16, data []byte) []byte {
	b := make([]byte, (4+len(data)+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(data)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

// nflogConfig 組出綁定群組並要求複製封包內容的設定訊息。
func nflogConfig() []byte {
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, sampleSnapLen)
	mode[4] = nfulnlCopyPkt
	body := []byte{unix.AF_UNSPEC, 0, 0, 0}
	binary.BigEndian.PutUint16(body[2:], sampleGroup)
	body = append(body, nlAttr(nfulaCfgCmd, []byte{nfulnlCfgBind})...)
	body = append(body, nlAttr(nfulaCfgMode, mode)...)
	msg := make([]byte, 16, 16+len(body))
	binary.NativeEndian.PutUint32(msg, uint32(16+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgConfig)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	return append(msg, body...)
}

// parseNflog 解析一次接收到的資料，對每個封包呼叫 fn。
// 資料雖然來自核心，仍逐一檢查長度，格式不符就停止解析。
func parseNflog(b []byte, now time.Time, fn func(Packet)) error {
	for len(b) >= 16 {
		n := int(binary.NativeEndian.Uint32(b))
		typ := binary.NativeEndian.Uint16(b[4:])
		if n < 16 || n > len(b) {
			return errors.New("netlink 訊息長度不符")
		}
		body := b[16:n]
		b = b[min((n+3)&^3, len(b)):]
		if typ == unix.NLMSG_ERROR {
			if len(body) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(body)); code != 0 {
					return fmt.Errorf("NFLOG 設定失敗：%w", unix.Errno(-code))
				}
			}
			continue
		}
		if typ != unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgPacket || len(body) < 4 {
			continue
		}
		p := Packet{Time: now}
		for a := body[4:]; len(a) >= 4; {
			al := int(binary.NativeEndian.Uint16(a))
			if al < 4 || al > len(a) {
				break
			}
			data := a[4:al]
			switch binary.NativeEndian.Uint16(a[2:]) & 0x3fff {
			case nfulaPayload:
				p.Data = append([]byte(nil), data...)
			case nfulaPrefix:
				for len(data) > 0 && data[len(data)-1] == 0 {
					data = data[:len(data)-1]
				}
				p.Label = string(data)
			}
			a = a[min((al+3)&^3, len(a)):]
		}
		if len(p.Data) > 0 {
			p.OrigLen = ipLength(p.Data)
			fn(p)
		}
	}
	return nil
}

// ipLength 從 IP 標頭取得原始封包長度，供 pcap 標示截短前的大小。
func ipLength(d []byte) int {
	n := len(d)
	if d[0]>>4 == 4 && len(d) >= 4 {
		n = int(binary.BigEndian.Uint16(d[2:]))
	} else if d[0]>>4 == 6 && len(d) >= 6 {
		n = 40 + int(binary.BigEndian.Uint16(d[4:]))
	}
	return max(n, len(d))
}

// Capture 接收留樣封包直到 ctx 結束。
func (n *nftBackend) Capture(ctx context.Context, fn func(Packet)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// 每秒醒來一次檢查是否該結束。
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	if err := unix.Sendto(fd, nflogConfig(), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 256<<10)
	for ctx.Err() == nil {
		size, from, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case err == unix.EAGAIN || err == unix.EINTR:
			continue
		case err == unix.ENOBUFS: // 樣本來得太快被核心捨棄；留樣本來就是抽樣，繼續即可
			continue
		case err != nil:
			return err
		}
		if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue // 只接受核心送來的訊息
		}
		if err := parseNflog(buf[:size], time.Now(), fn); err != nil {
			return err
		}
	}
	return nil
}
