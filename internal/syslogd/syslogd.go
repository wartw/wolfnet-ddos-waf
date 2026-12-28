// Package syslogd 接收其他設備與主機送來的 Syslog，保存原始內容，並把看得懂的部分轉成資安事件。
//
// 日誌內容不可信任：能送日誌的人就能影響判斷。因此只接受列在 allow 的來源；
// UDP 的來源可以偽造，預設只用於分析與報表，不會據此自動封鎖。
package syslogd

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/httpx"
	"scrubd/internal/scrub"
)

const (
	queueSize   = 20000
	maxConns    = 512
	maxPerPeer  = 32
	idleTimeout = 24 * time.Hour
	frameTime   = time.Minute // 一則訊息開始之後，必須在這段時間內送完
	maxSenders  = 2000
)

// Reporter 接收關聯訊號。
type Reporter interface {
	Report(ctx context.Context, s scrub.Signal)
}

// packet 是已解析、等待處理的日誌。
type packet struct {
	m       Message
	trusted bool // 來源位址無法偽造，可以用來計分
}

// Sender 是一台送出日誌的設備。
type Sender struct {
	Name   string    `json:"name"` // 設備自稱的名稱；沒有時為位址
	From   string    `json:"from"`
	Count  uint64    `json:"count"`
	Hits   uint64    `json:"hits"` // 辨識出的資安事件數
	Last   time.Time `json:"last"`
	Secure bool      `json:"secure"` // 最近一次是否經由 TLS
	Proto  string    `json:"proto"`
}

// Status 是目前的狀態。
type Status struct {
	Listen   []string `json:"listen"`
	Received uint64   `json:"received"`
	Dropped  uint64   `json:"dropped"` // 來不及處理
	Refused  uint64   `json:"refused"` // 不在允許清單
	Score    bool     `json:"score"`
	TrustUDP bool     `json:"trust_udp"`
	Finger   string   `json:"fingerprint"` // TLS 憑證指紋；沒有啟用 TLS 時為空
	Senders  []Sender `json:"senders"`
}

// Server 是 Syslog 接收模組。
type Server struct {
	cfg    config.Syslog
	guard  Reporter
	events *core.Events
	onLog  func(sender string, severity int) // 可為 nil
	tls    *tls.Config
	finger string
	pem    []byte // 伺服器憑證，不含私鑰
	store  store
	ad     *adTracker // 只在 process 中使用
	queue  chan packet

	received, dropped, refused atomic.Uint64

	mu      sync.Mutex
	senders map[string]*Sender
	peers   map[netip.Addr]int
	find    chan struct{} // 同時只允許一個搜尋
}

// New 建立接收模組。onLog 會在每則日誌處理後呼叫，供報表統計。
func New(cfg config.Syslog, dataDir string, g Reporter, ev *core.Events, onLog func(string, int)) (*Server, error) {
	s := &Server{cfg: cfg, guard: g, events: ev, onLog: onLog, queue: make(chan packet, queueSize), senders: map[string]*Sender{},
		peers: map[netip.Addr]int{}, find: make(chan struct{}, 1)}
	s.ad = newADTracker(cfg.ADSync)
	s.store = store{dir: filepath.Join(dataDir, "syslog"), quota: int64(cfg.QuotaMB) << 20}
	if err := os.MkdirAll(s.store.dir, 0o700); err != nil {
		return nil, err
	}
	if cfg.TLS == "" {
		return s, nil
	}
	cert, finger, err := httpx.LoadCert(cfg.TLSCert, cfg.TLSKey, dataDir, "syslog", cfg.TLS)
	if err != nil {
		return nil, err
	}
	s.finger = finger
	for _, der := range cert.Certificate {
		s.pem = append(s.pem, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	s.tls = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if cfg.ClientCA != "" {
		b, err := os.ReadFile(cfg.ClientCA)
		if err != nil {
			return nil, err
		}
		s.tls.ClientCAs, s.tls.ClientAuth = x509.NewCertPool(), tls.RequireAndVerifyClientCert
		if !s.tls.ClientCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s 沒有可用的憑證", cfg.ClientCA)
		}
	}
	return s, nil
}

// CertPEM 回傳伺服器憑證，供設備設定信任；不含私鑰。沒有啟用 TLS 時為空。
func (s *Server) CertPEM() []byte { return s.pem }

// Name 回傳模組名稱。
func (s *Server) Name() string { return "Syslog 接收" }

// Run 開始接收，直到 ctx 結束。
func (s *Server) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		errMu sync.Mutex
		errs  []error
	)
	serve := func(fn func(context.Context) error) {
		wg.Go(func() {
			if err := fn(ctx); err != nil && ctx.Err() == nil {
				errMu.Lock()
				errs = append(errs, err)
				errMu.Unlock()
				cancel()
			}
		})
	}
	if s.cfg.UDP != "" {
		c, err := net.ListenPacket("udp", s.cfg.UDP)
		if err != nil {
			return err
		}
		serve(func(ctx context.Context) error { return s.udp(ctx, c.(*net.UDPConn)) })
	}
	for _, l := range []struct {
		addr  string
		proto string
		tls   *tls.Config
	}{{s.cfg.TCP, "tcp", nil}, {s.cfg.TLS, "tls", s.tls}} {
		if l.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			cancel()
			wg.Wait()
			return err
		}
		serve(func(ctx context.Context) error {
			return s.tcp(ctx, netutil.LimitListener(ln, maxConns), l.proto, l.tls)
		})
	}
	done := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(done)
		s.process(ctx, stop)
	}()
	wg.Wait()
	close(stop) // 所有接收端都結束後才收尾，已收到的日誌不會遺失
	<-done
	return errors.Join(errs...)
}

// allowed 判斷來源是否列在允許清單。
func (s *Server) allowed(a netip.Addr) bool {
	return slices.ContainsFunc(s.cfg.Allow, func(p netip.Prefix) bool { return p.Contains(a) })
}

// udp 接收 UDP 日誌。佇列滿時捨棄並計數。
func (s *Server) udp(ctx context.Context, c *net.UDPConn) error {
	defer context.AfterFunc(ctx, func() { c.Close() })()
	defer c.Close()
	if err := c.SetReadBuffer(8 << 20); err != nil {
		slog.Debug("無法加大 Syslog 接收緩衝", "err", err)
	}
	buf := make([]byte, maxFrame)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		a := from.Addr().Unmap().WithZone("")
		if !s.allowed(a) {
			s.refused.Add(1)
			continue
		}
		select {
		case s.queue <- s.packet(buf[:n], a, "udp"):
		default:
			s.dropped.Add(1)
		}
	}
}

// packet 解析一則日誌。
func (s *Server) packet(b []byte, from netip.Addr, proto string) packet {
	s.received.Add(1)
	m := parse(b)
	m.Time, m.From = time.Now().UTC(), from.String()
	name := cmp.Or(m.Host, m.From)
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.senders[m.From+"|"+name]
	if x == nil {
		if len(s.senders) >= maxSenders { // 名稱由對方自填，數量必須有上限
			name = m.From
		}
		if x = s.senders[m.From+"|"+name]; x == nil {
			x = &Sender{Name: name, From: m.From}
			s.senders[m.From+"|"+name] = x
		}
	}
	x.Count++
	x.Last, x.Proto, x.Secure = m.Time, proto, proto == "tls"
	return packet{m, proto != "udp" || s.cfg.TrustUDP}
}

// tcp 接受 TCP 或 TLS 連線。
func (s *Server) tcp(ctx context.Context, ln net.Listener, proto string, tc *tls.Config) error {
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	defer ln.Close()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			slog.Warn("接受 Syslog 連線失敗", "err", err)
			select { // 通常是檔案描述元用盡，稍等再試
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		a := ap.Addr().Unmap().WithZone("")
		if !s.allowed(a) || !s.enter(a) {
			s.refused.Add(1)
			c.Close()
			continue
		}
		wg.Go(func() {
			defer s.leave(a)
			defer context.AfterFunc(ctx, func() { c.Close() })()
			defer c.Close()
			if tc != nil {
				t := tls.Server(c, tc)
				hc, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				if err := t.HandshakeContext(hc); err != nil {
					slog.Warn("Syslog 的 TLS 連線失敗", "from", a, "err", err)
					return
				}
				c = t
			}
			s.stream(ctx, c, a, proto)
		})
	}
}

// enter 取得單一來源的連線名額。
func (s *Server) enter(a netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.peers[a] >= maxPerPeer {
		return false
	}
	s.peers[a]++
	return true
}

// leave 歸還連線名額。
func (s *Server) leave(a netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.peers[a]--; s.peers[a] <= 0 {
		delete(s.peers, a)
	}
}

// stream 讀取一條連線上的所有日誌。處理不及時會暫停讀取，由對方緩衝，不會遺失。
func (s *Server) stream(ctx context.Context, c net.Conn, from netip.Addr, proto string) {
	rd := bufio.NewReaderSize(c, maxFrame)
	for {
		c.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := rd.Peek(1); err != nil {
			return
		}
		c.SetReadDeadline(time.Now().Add(frameTime))
		b, err := frame(rd)
		if len(b) > 0 {
			select {
			case s.queue <- s.packet(b, from, proto):
			case <-ctx.Done():
				return
			}
		}
		if err != nil {
			if err != io.EOF && ctx.Err() == nil {
				slog.Warn("Syslog 連線中斷", "from", from, "err", err)
			}
			return
		}
	}
}

// frame 讀取一則訊息，支援 RFC 6587 的兩種切分方式：開頭標示長度，或以換行結尾。
func frame(rd *bufio.Reader) ([]byte, error) {
	first, err := rd.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] >= '1' && first[0] <= '9' {
		// 長度最多 5 位數，後面接一個空白；不符合時當成以換行切分的內容。
		head, _ := rd.Peek(1)
		for n := 2; n <= 6; n++ {
			if head, err = rd.Peek(n); err != nil || head[n-1] < '0' || head[n-1] > '9' {
				break
			}
		}
		if last := len(head) - 1; last > 0 && head[last] == ' ' {
			size, _ := strconv.Atoi(string(head[:last]))
			if size > maxFrame {
				return nil, errors.New("訊息過長")
			}
			rd.Discard(len(head))
			b := make([]byte, size)
			_, err := io.ReadFull(rd, b)
			return b, err
		}
	}
	b, err := rd.ReadSlice('\n')
	out := slices.Clone(b)
	for errors.Is(err, bufio.ErrBufferFull) { // 過長的部分捨棄到換行為止
		_, err = rd.ReadSlice('\n')
	}
	return out, err
}

// process 依序保存並分析日誌，直到所有接收端結束且佇列清空。
func (s *Server) process(ctx context.Context, stop <-chan struct{}) {
	tick := time.NewTicker(flushGap)
	defer tick.Stop()
	var warned time.Time
	check := func(err error) {
		if err != nil && time.Since(warned) > time.Hour {
			warned = time.Now()
			s.events.Add("alert", "syslog", "Syslog 無法寫入磁碟，新的日誌可能遺失：%v", err)
		}
	}
	defer func() { check(s.store.close()) }()
	var lost uint64
	for {
		select {
		case p := <-s.queue:
			check(s.store.write(p.m))
			s.inspect(ctx, p)
		case now := <-tick.C:
			check(s.store.flush(now))
			if n := s.dropped.Load(); n > lost {
				s.events.Add("warn", "syslog", "日誌過多，有 %d 則來不及處理而捨棄", n-lost)
				lost = n
			}
		case <-stop:
			for len(s.queue) > 0 {
				check(s.store.write((<-s.queue).m))
			}
			return
		}
	}
}

// inspect 統計日誌、辨識攻擊，並在來源可信時送進關聯計分。
func (s *Server) inspect(ctx context.Context, p packet) {
	name := cmp.Or(p.m.Host, p.m.From)
	if s.onLog != nil {
		s.onLog(name, p.m.Severity)
	}
	list, windows := s.ad.handle(p.m)
	if !windows {
		if f, ok := detect(p.m); ok {
			f.Time = p.m.Time
			list = append(list, f)
		}
	}
	if len(list) == 0 {
		return
	}
	s.mu.Lock()
	if x := s.senders[p.m.From+"|"+name]; x != nil {
		x.Hits += uint64(len(list))
	}
	s.mu.Unlock()
	for _, f := range list {
		s.report(ctx, p, f)
	}
}

// report 送出一件資安事件，並視情況計分。
func (s *Server) report(ctx context.Context, p packet, f found) {
	s.events.Incident(f.Incident)
	a := f.Source.Addr()
	// 內部來源通常是設定錯誤或內部主機有狀況，會列在報表，但不自動封鎖。
	if !*s.cfg.Score || !p.trusted || f.weight == 0 || !a.IsValid() || a.IsPrivate() {
		return
	}
	s.guard.Report(ctx, scrub.Signal{Source: a, Origin: "syslog", Kind: f.Kind, Weight: f.weight, Detail: clip(f.Host+"："+f.Text, 300)})
}

// Status 回傳目前的狀態。
func (s *Server) Status() Status {
	st := Status{Received: s.received.Load(), Dropped: s.dropped.Load(), Refused: s.refused.Load(), Score: *s.cfg.Score, TrustUDP: s.cfg.TrustUDP, Finger: s.finger, Senders: []Sender{}, Listen: []string{}}
	for _, l := range [][2]string{{"UDP", s.cfg.UDP}, {"TCP", s.cfg.TCP}, {"TLS", s.cfg.TLS}} {
		if l[1] != "" {
			st.Listen = append(st.Listen, l[0]+" "+l[1])
		}
	}
	s.mu.Lock()
	for _, x := range s.senders {
		st.Senders = append(st.Senders, *x)
	}
	s.mu.Unlock()
	slices.SortFunc(st.Senders, func(a, b Sender) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Name, b.Name)) })
	st.Senders = st.Senders[:min(len(st.Senders), 200)]
	return st
}

// ErrBusy 代表已有搜尋正在進行。
var ErrBusy = errors.New("已有搜尋正在進行，請稍後再試")

// Search 由新到舊搜尋保存的日誌。
func (s *Server) Search(ctx context.Context, q Query) (Result, error) {
	select {
	case s.find <- struct{}{}:
	default:
		return Result{}, ErrBusy
	}
	defer func() { <-s.find }()
	return s.store.search(ctx, q)
}
