package appctl

import (
	"encoding/binary"
	"net/netip"
	"time"

	"scrubd/internal/platform"
)

// 每條連線只有開頭幾個封包會送到這裡，判定後由核心直接處理其餘封包。

const (
	maxFlows      = 16384    // 單一工作者同時追蹤的連線數
	maxFlowBytes  = 32 << 20 // 單一工作者暫存內容的總量上限
	flowIdle      = 2 * time.Minute
	maxDataPkts   = 24 // 看過這麼多帶內容的封包仍無法辨識，就視為無法辨識
	maxOutOfOrder = 8
)

// flowKey 識別一條連線，以先發話的一方為來源。
type flowKey struct {
	src, dst netip.AddrPort
	udp      bool
}

// segment 是提早到達的 TCP 區段。
type segment struct {
	seq  uint32
	data []byte
}

// stream 依序號重組單一方向的 TCP 內容。
type stream struct {
	started bool
	next    uint32
	buf     []byte
	early   []segment
}

// flow 是一條尚未判定的連線。
type flow struct {
	client, server stream
	packets        int
	seen           time.Time
}

// tracker 由單一工作者使用，不需要上鎖。
type tracker struct {
	engine *Engine
	flows  map[flowKey]*flow
	bytes  int
	swept  time.Time
}

// newTracker 建立追蹤器。
func newTracker(e *Engine) *tracker { return &tracker{engine: e, flows: map[flowKey]*flow{}} }

// packet 是解析後的封包。
type packet struct {
	src, dst netip.AddrPort
	udp      bool
	syn      bool
	seq      uint32
	payload  []byte
}

// parsePacket 解析 IP 與 TCP、UDP 標頭。分段封包與格式不符時回傳 false。
func parsePacket(b []byte) (packet, bool) {
	var (
		p     packet
		proto byte
		s, d  netip.Addr
	)
	if len(b) < 20 {
		return p, false
	}
	switch b[0] >> 4 {
	case 4:
		hl, total := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:]))
		if hl < 20 || total < hl || total > len(b) || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
			return p, false
		}
		proto, s, d = b[9], netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		b = b[hl:total]
	case 6:
		if len(b) < 40 {
			return p, false
		}
		total := 40 + int(binary.BigEndian.Uint16(b[4:]))
		if total > len(b) {
			return p, false
		}
		proto, s, d = b[6], netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		b = b[40:total]
		for proto == 0 || proto == 43 || proto == 60 { // 逐跳、路由與目的選項標頭
			if len(b) < 8 || len(b) < 8+int(b[1])*8 {
				return p, false
			}
			proto, b = b[0], b[8+int(b[1])*8:]
		}
	default:
		return p, false
	}
	if len(b) < 8 {
		return p, false
	}
	p.src, p.dst = netip.AddrPortFrom(s, binary.BigEndian.Uint16(b)), netip.AddrPortFrom(d, binary.BigEndian.Uint16(b[2:]))
	switch proto {
	case 17:
		p.udp, p.payload = true, b[8:]
	case 6:
		if len(b) < 20 {
			return p, false
		}
		off := int(b[12]>>4) * 4
		if off < 20 || off > len(b) {
			return p, false
		}
		p.seq, p.syn, p.payload = binary.BigEndian.Uint32(b[4:]), b[13]&2 != 0, b[off:]
	default:
		return p, false
	}
	return p, true
}

// add 加入一個區段並盡量往後接；重疊的部分以先到的為準。回傳新增的位元組數。
func (s *stream) add(seq uint32, data []byte) int {
	if !s.started {
		s.started, s.next = true, seq
	}
	before := s.size()
	if int32(seq-s.next) > 0 {
		if len(s.early) < maxOutOfOrder && int32(seq-s.next) < maxInspect && len(data) > 0 {
			s.early = append(s.early, segment{seq, append([]byte(nil), data...)})
		}
		return s.size() - before
	}
	s.join(seq, data)
	for again := true; again; {
		again = false
		for i, e := range s.early {
			if int32(e.seq-s.next) <= 0 {
				s.early = append(s.early[:i], s.early[i+1:]...)
				s.join(e.seq, e.data)
				again = true
				break
			}
		}
	}
	return s.size() - before
}

// join 接上不晚於目前位置的區段，略過已經收到的部分。
func (s *stream) join(seq uint32, data []byte) {
	skip := int(s.next - seq)
	if skip >= len(data) {
		return
	}
	data = data[skip:]
	s.next += uint32(len(data))
	s.buf = append(s.buf, data[:min(len(data), max(0, maxInspect-len(s.buf)))]...)
}

// size 回傳暫存的位元組數。
func (s *stream) size() int {
	n := len(s.buf)
	for _, e := range s.early {
		n += len(e.data)
	}
	return n
}

// drop 移除一條連線的狀態。
func (t *tracker) drop(k flowKey, f *flow) {
	t.bytes -= f.client.size() + f.server.size()
	delete(t.flows, k)
}

// sweep 清除閒置連線；仍然超過上限時任意淘汰，避免大量連線耗盡記憶體。
func (t *tracker) sweep(now time.Time) {
	if now.Sub(t.swept) > 10*time.Second {
		t.swept = now
		for k, f := range t.flows {
			if now.Sub(f.seen) > flowIdle {
				t.drop(k, f)
			}
		}
	}
	for k, f := range t.flows {
		if len(t.flows) < maxFlows && t.bytes < maxFlowBytes {
			break
		}
		t.drop(k, f)
	}
}

// handle 處理一個封包並回傳判定。
func (t *tracker) handle(q platform.QueuedPacket) platform.Verdict {
	p, ok := parsePacket(q.Data)
	if !ok { // 核心在轉送前已重組分段，走到這裡代表封包異常
		return platform.VerdictBlock
	}
	if p.udp {
		return t.finish(p.src.Addr(), p.dst, true, classifyUDP(p.payload, p.dst.Port()))
	}
	now := time.Now()
	k := flowKey{src: p.src, dst: p.dst}
	f, fromClient := t.flows[k], true
	if f == nil {
		if r := t.flows[flowKey{src: p.dst, dst: p.src}]; r != nil {
			k, f, fromClient = flowKey{src: p.dst, dst: p.src}, r, false
		}
	}
	if f == nil {
		t.sweep(now)
		f = &flow{}
		t.flows[k] = f
	}
	f.seen = now
	st := &f.server
	if fromClient {
		st = &f.client
	}
	t.bytes += st.add(p.seq, p.payload)
	if len(p.payload) == 0 {
		return platform.VerdictMore
	}
	f.packets++
	res, state := classifyTCP(f.client.buf, f.server.buf, k.dst.Port())
	stuck := f.packets >= maxDataPkts || len(f.client.buf) >= maxInspect || len(f.server.buf) >= maxInspect ||
		!fromClient && len(f.client.buf) > 0 // 伺服器已經回應，代表用戶端的開頭已經完整
	if state == needMore && !stuck {
		return platform.VerdictMore
	}
	if state != matched {
		res = Result{Proto: appUnknown}
	}
	t.drop(k, f)
	return t.finish(k.src.Addr(), k.dst, false, res)
}

// finish 套用規則並記錄結果。
func (t *tracker) finish(src netip.Addr, dst netip.AddrPort, udp bool, r Result) platform.Verdict {
	d := t.engine.DecideFlow(src, dst.Addr(), r)
	t.engine.Record(src, dst, r, d, false)
	if d.Block {
		return platform.VerdictBlock
	}
	t.engine.notify(dst, udp, r)
	return platform.VerdictAllow
}
