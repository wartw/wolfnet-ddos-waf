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

// 本檔使用 netlink 的 NFQUEUE 協定，讓核心把尚未辨識的連線開頭送到程式判定。
// 判定結果寫回封包標記，再由 nftables 存進連線標記，之後的封包就不再離開核心。

const (
	nfqnlMsgPacket  = 0
	nfqnlMsgVerdict = 1
	nfqnlMsgConfig  = 2

	nfqaCfgCmd      = 1
	nfqaCfgParams   = 2
	nfqaCfgMaxLen   = 3
	nfqaCfgMask     = 4
	nfqaCfgFlags    = 5
	nfqaCfgFailOpen = 1

	nfqaPacketHdr  = 1
	nfqaVerdictHdr = 2
	nfqaMark       = 3
	nfqaPayload    = 10

	queueMaxLen = 4096
	nfAccept    = 1
)

// nfqMsg 組出一則 NFQUEUE 訊息。
func nfqMsg(typ uint16, flags uint16, queue uint16, attrs ...[]byte) []byte {
	msg := make([]byte, 20, 64)
	binary.NativeEndian.PutUint16(msg[4:], unix.NFNL_SUBSYS_QUEUE<<8|typ)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|flags)
	msg[16] = unix.AF_UNSPEC
	binary.BigEndian.PutUint16(msg[18:], queue)
	for _, a := range attrs {
		msg = append(msg, a...)
	}
	binary.NativeEndian.PutUint32(msg, uint32(len(msg)))
	return msg
}

// be32 以網路位元組順序編碼。
func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// queueConfigs 組出綁定佇列與設定參數的訊息。
func queueConfigs(queue uint16, failOpen bool) [][]byte {
	params := append(be32(0xffff), 2) // 複製整個封包
	out := [][]byte{
		nfqMsg(nfqnlMsgConfig, unix.NLM_F_ACK, queue, nlAttr(nfqaCfgCmd, []byte{1, 0, 0, 0})),
		nfqMsg(nfqnlMsgConfig, unix.NLM_F_ACK, queue, nlAttr(nfqaCfgParams, params), nlAttr(nfqaCfgMaxLen, be32(queueMaxLen))),
	}
	if failOpen {
		out = append(out, nfqMsg(nfqnlMsgConfig, unix.NLM_F_ACK, queue, nlAttr(nfqaCfgFlags, be32(nfqaCfgFailOpen)), nlAttr(nfqaCfgMask, be32(nfqaCfgFailOpen))))
	}
	return out
}

// queued 是佇列送來的一個封包與回覆所需的資料。
type queued struct {
	id, mark uint32
	data     []byte
}

// parseQueue 解析一次接收到的資料，對每個封包呼叫 fn。data 只在 fn 執行期間有效。
func parseQueue(b []byte, fn func(queued) error) error {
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
					return unix.Errno(-code)
				}
			}
			continue
		}
		if typ != unix.NFNL_SUBSYS_QUEUE<<8|nfqnlMsgPacket || len(body) < 4 {
			continue
		}
		var q queued
		found := false
		for a := body[4:]; len(a) >= 4; {
			al := int(binary.NativeEndian.Uint16(a))
			if al < 4 || al > len(a) {
				break
			}
			data := a[4:al]
			switch binary.NativeEndian.Uint16(a[2:]) & 0x3fff {
			case nfqaPacketHdr:
				if len(data) >= 4 {
					q.id, found = binary.BigEndian.Uint32(data), true
				}
			case nfqaMark:
				if len(data) >= 4 {
					q.mark = binary.BigEndian.Uint32(data)
				}
			case nfqaPayload:
				q.data = data
			}
			a = a[min((al+3)&^3, len(a)):]
		}
		if !found {
			continue
		}
		if err := fn(q); err != nil {
			return err
		}
	}
	return nil
}

// verdictMsg 組出回覆：封包一律交還核心，由標記決定後續放行或拒絕。
func verdictMsg(queue uint16, q queued, v Verdict) []byte {
	hdr := append(be32(nfAccept), be32(q.id)...)
	mark := q.mark &^ markMask
	switch v {
	case VerdictAllow:
		mark |= markAllow
	case VerdictBlock:
		mark |= markBlock
	}
	return nfqMsg(nfqnlMsgVerdict, 0, queue, nlAttr(nfqaVerdictHdr, hdr), nlAttr(nfqaMark, be32(mark)))
}

// Queue 接收待判定的封包直到 ctx 結束。每個佇列各有一個工作者，
// 核心依兩端位址分配佇列，因此同一條連線固定由同一個工作者處理，不需要上鎖。
func (n *nftBackend) Queue(ctx context.Context, worker func() func(QueuedPacket) Verdict) error {
	n.mu.Lock()
	o := n.opts
	n.mu.Unlock()
	if !o.AppControl {
		<-ctx.Done()
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	total := 2 * o.queueWorkers()
	errc := make(chan error, total)
	for i := range total {
		go func() {
			err := runQueue(ctx, uint16(queueBase+i), o.AppFailOpen, worker())
			if err != nil {
				err = fmt.Errorf("封包佇列 %d：%w", queueBase+i, err)
			}
			errc <- err
			cancel()
		}()
	}
	var errs []error
	for range total {
		errs = append(errs, <-errc)
	}
	return errors.Join(errs...)
}

// runQueue 處理單一佇列。
func runQueue(ctx context.Context, queue uint16, failOpen bool, handle func(QueuedPacket) Verdict) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	// 每秒醒來一次檢查是否該結束。
	err = errors.Join(
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}),
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20),
		unix.Bind(fd, kernel))
	if err != nil {
		return err
	}
	for _, m := range queueConfigs(queue, failOpen) {
		if err := unix.Sendto(fd, m, 0, kernel); err != nil {
			return err
		}
	}
	buf := make([]byte, 128<<10)
	for ctx.Err() == nil {
		size, from, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case err == unix.EAGAIN || err == unix.EINTR || err == unix.ENOBUFS: // 接收過慢時核心會自行依設定捨棄或放行
			continue
		case err != nil:
			return err
		}
		if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue // 只接受核心送來的訊息
		}
		err = parseQueue(buf[:size], func(q queued) error {
			msg := verdictMsg(queue, q, handle(QueuedPacket{Data: q.data}))
			err := unix.Sendto(fd, msg, 0, kernel)
			for err == unix.EINTR || err == unix.ENOBUFS {
				time.Sleep(time.Millisecond)
				err = unix.Sendto(fd, msg, 0, kernel)
			}
			return err
		})
		// 封包在等待判定時可能已被核心清掉（例如網路介面停用），此時回覆會得到找不到的錯誤。
		if err != nil && err != unix.ENOENT {
			return err
		}
	}
	return nil
}
