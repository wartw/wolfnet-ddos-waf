package tlsinspect

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scrubd/internal/appctl"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/policy"
	"scrubd/internal/scrub"
)

const (
	helloTimeout  = 10 * time.Second
	dialTimeout   = 10 * time.Second
	maxPerSource  = 1024 // 單一裝置的連線上限，避免一台裝置占滿整個代理
	verifiedTTL   = 10 * time.Minute
	rejectedTTL   = 30 * time.Second
	maxVerified   = 10000
	maxPinned     = 200
	pinnedNotices = 10 * time.Minute
)

// Prepared 是編譯完成、可以直接套用的解密設定；nil 代表未啟用。
type Prepared struct {
	apps       appctl.Set
	domains    map[string]bool
	blockFiles bool
}

// Prepare 檢查並編譯解密設定。
func Prepare(p policy.InspectPolicy) (*Prepared, error) {
	if !p.Enabled {
		return nil, nil
	}
	set, err := appctl.NewSet(p.ExemptApps)
	if err != nil {
		return nil, fmt.Errorf("SSL 解密檢查的豁免項目：%w", err)
	}
	x := &Prepared{apps: set, domains: map[string]bool{}, blockFiles: p.BlockFiles}
	for _, d := range p.ExemptDomains {
		x.domains[d] = true
	}
	return x, nil
}

// exempt 判斷網站是否不解密。
func (p *Prepared) exempt(e *appctl.Engine, host string) bool {
	if host == "" {
		return false
	}
	for h := host; ; {
		if p.domains[h] {
			return true
		}
		_, rest, ok := strings.Cut(h, ".")
		if !ok {
			break
		}
		h = rest
	}
	site, proto := e.Identify(appctl.Result{Proto: "tls", Host: host})
	return site != proto && p.apps.Has(site) // 未知網站不會因為豁免協定而整批略過
}

// Stats 是解密模組的累計數字。
type Stats struct {
	Active    int64  `json:"active"`
	Decrypted uint64 `json:"decrypted"`
	Exempted  uint64 `json:"exempted"`
	Blocked   uint64 `json:"blocked"`
	BadCert   uint64 `json:"bad_cert"` // 網站憑證無效
	Refused   uint64 `json:"refused"`  // 裝置不接受本機憑證
}

// Pinned 是裝置不接受本機憑證的網站，通常需要加入豁免。
type Pinned struct {
	Host  string     `json:"host"`
	Src   netip.Addr `json:"src"` // 最近一次的來源
	Count int        `json:"count"`
	Last  time.Time  `json:"last"`
}

// verdict 是快取的憑證驗證結果。
type verdict struct {
	err     error
	expires time.Time
}

// verifyKey 識別一次憑證驗證；同一個名稱在不同位址要分開驗證。
type verifyKey struct {
	dst  netip.AddrPort
	host string
}

// Proxy 是 SSL 解密檢查模組。
type Proxy struct {
	cfg    config.TLSInspect
	engine *appctl.Engine
	guard  *scrub.Guard
	events *core.Events
	ca     *authority
	roots  *x509.CertPool
	policy atomic.Pointer[Prepared]
	dialer net.Dialer
	conns  chan net.Conn // 完成解密、等待 HTTP 伺服器接手的連線
	done   chan struct{}
	origin func(*net.TCPConn) (netip.AddrPort, error) // 測試時替換

	active                                         atomic.Int64
	decrypted, exempted, blocked, badCert, refused atomic.Uint64

	mu       sync.Mutex
	perSrc   map[netip.Addr]int
	verified map[verifyKey]verdict
	pinned   map[string]Pinned
}

// New 建立模組並載入根憑證。
func New(cfg config.TLSInspect, dir string, e *appctl.Engine, g *scrub.Guard, ev *core.Events) (*Proxy, error) {
	ca, err := openAuthority(dir)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("無法讀取系統的根憑證，請安裝 ca-certificates：%w", err)
	}
	if cfg.ExtraCAFile != "" {
		b, err := os.ReadFile(cfg.ExtraCAFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s 沒有可用的憑證", cfg.ExtraCAFile)
		}
	}
	return &Proxy{cfg: cfg, engine: e, guard: g, events: ev, ca: ca, roots: roots, dialer: net.Dialer{Timeout: dialTimeout, KeepAlive: time.Minute},
		conns: make(chan net.Conn), done: make(chan struct{}), origin: originalDst,
		perSrc: map[netip.Addr]int{}, verified: map[verifyKey]verdict{}, pinned: map[string]Pinned{}}, nil
}

// Name 回傳模組名稱。
func (p *Proxy) Name() string { return "SSL 解密檢查" }

// SetPolicy 換上新的設定；nil 代表停用。已建立的連線維持原本的處理方式。
func (p *Proxy) SetPolicy(x *Prepared) { p.policy.Store(x) }

// CertPEM 回傳要安裝到裝置的根憑證。
func (p *Proxy) CertPEM() []byte { return p.ca.PEM() }

// Info 回傳根憑證的指紋與到期日。
func (p *Proxy) Info() (fingerprint string, expires time.Time) {
	return p.ca.fingerprint(), p.ca.cert.NotAfter
}

// Stats 回傳累計數字。
func (p *Proxy) Stats() Stats {
	return Stats{p.active.Load(), p.decrypted.Load(), p.exempted.Load(), p.blocked.Load(), p.badCert.Load(), p.refused.Load()}
}

// Pinned 回傳不接受本機憑證的網站，最近的在前。
func (p *Proxy) Pinned() []Pinned {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Pinned, 0, len(p.pinned))
	for _, x := range p.pinned {
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Pinned) int { return b.Last.Compare(a.Last) })
	return out
}

// Accept 實作 net.Listener，把解密完成的連線交給 HTTP 伺服器。
func (p *Proxy) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}

// Close 實作 net.Listener；實際的收尾由 Run 負責。
func (p *Proxy) Close() error { return nil }

// Addr 實作 net.Listener。
func (p *Proxy) Addr() net.Addr { return &net.TCPAddr{Port: p.cfg.ListenPort} }

// Run 接受被導向的連線直到 ctx 結束。
func (p *Proxy) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p.cfg.ListenPort))
	if err != nil {
		return err
	}
	return p.serve(ctx, ln)
}

// serve 在指定的監聽器上提供服務。
func (p *Proxy) serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           p.handler(),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
		MaxHeaderBytes:    256 << 10,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, sessionKey{}, sessionOf(c))
		},
	}
	go srv.Serve(p)
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer func() {
		stop()
		close(p.done)
		srv.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() { //nolint:staticcheck // 檔案描述子用盡時稍後再試，不結束服務
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		tc := c.(*net.TCPConn)
		src := tc.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().WithZone("")
		if !p.enter(src) {
			tc.SetLinger(0)
			tc.Close()
			continue
		}
		go func() {
			s := &session{p: p, src: src}
			cc := &clientConn{TCPConn: tc, sess: s}
			defer func() {
				if r := recover(); r != nil { // 單一連線的錯誤不影響其他連線
					slog.Error("解密連線發生未預期錯誤", "panic", r)
					cc.Close()
				}
			}()
			if !s.handle(ctx, cc) {
				cc.Close()
			}
		}()
	}
}

// enter 登記一條新連線；超過整體或單一裝置上限時回傳 false。
func (p *Proxy) enter(src netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active.Load() >= int64(p.cfg.MaxConns) || p.perSrc[src] >= maxPerSource {
		return false
	}
	p.active.Add(1)
	p.perSrc[src]++
	return true
}

// leave 註銷一條連線。
func (p *Proxy) leave(src netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active.Add(-1)
	if p.perSrc[src]--; p.perSrc[src] <= 0 {
		delete(p.perSrc, src)
	}
}

// session 是一條用戶端連線的處理狀態。
type session struct {
	p         *Proxy
	src       netip.Addr
	dst       netip.AddrPort
	host      string // SNI；沒有時為空
	policy    *Prepared
	needsCert bool   // 網站要求過用戶端憑證
	deny      string // 不為空時，所有請求都回覆這個原因
	transport *http.Transport

	mu    sync.Mutex
	first net.Conn // 事先驗證過、尚未使用的上游連線
}

// certNeeded 是網站需要用戶端憑證時顯示的原因。
const certNeeded = "這個網站需要用戶端憑證，無法在解密檢查下使用。請管理員把它加入豁免清單。"

// dnsDenied 是封鎖 DNS over HTTPS 時顯示的原因。
const dnsDenied = "依管理規則，不允許使用外部的加密 DNS。"

// errDNS 代表網站回覆的內容是 DNS。
var errDNS = errors.New("外部加密 DNS")

// sessionKey 是在請求內容中存放工作階段的鍵。
type sessionKey struct{}

// sessionOf 由連線找出工作階段。
func sessionOf(c net.Conn) *session {
	switch x := c.(type) {
	case *tls.Conn:
		return x.NetConn().(*clientConn).sess
	case *sniffConn:
		return x.sess
	}
	return nil
}

// close 清理上游連線並註銷。
func (s *session) close() {
	s.mu.Lock()
	first := s.first
	s.first = nil
	s.mu.Unlock()
	if first != nil {
		first.Close()
	}
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	s.p.leave(s.src)
}

// name 是驗證與簽發憑證時使用的名稱；沒有 SNI 時使用目的 IP。
func (s *session) name() string {
	if s.host != "" {
		return s.host
	}
	return s.dst.Addr().String()
}

// handle 處理一條被導向的連線。回傳 true 代表連線已交給 HTTP 伺服器，由它負責關閉。
func (s *session) handle(ctx context.Context, c *clientConn) bool {
	p := s.p
	var err error
	if s.dst, err = p.origin(c.TCPConn); err != nil {
		return false
	}
	if p.guard != nil && p.guard.Denied(s.dst.Addr()) {
		p.blocked.Add(1)
		p.events.Add("warn", "inspect", "%s 連線到惡意名單內的 %s，已封鎖", s.src, s.dst)
		return false
	}
	c.SetDeadline(time.Now().Add(helloTimeout))
	hello, raw, err := readHello(c.TCPConn)
	if err != nil {
		if errors.Is(err, errNotTLS) {
			p.blocked.Add(1)
			p.events.Add("info", "inspect", "%s 在加密連接埠上使用非 TLS 的連線（%s），已封鎖；需要放行時請把目的位址加入排除", s.src, s.dst)
		}
		return false
	}
	c.pre, s.host = raw, hello.Host
	res := appctl.Result{Proto: "tls", Host: s.host}
	if slices.Contains(hello.ALPN, "dot") {
		res.Proto = "doh"
	}
	d := p.engine.DecideFlow(s.src, s.dst.Addr(), res)
	s.policy = p.policy.Load()
	bypass := s.policy == nil || s.policy.exempt(p.engine, s.host)
	p.engine.Record(s.src, s.dst, res, d, !bypass)
	if d.Block {
		p.blocked.Add(1)
		s.deny = "管理規則「" + d.Rule + "」不允許使用 " + d.App().Name
		if bypass {
			return false
		}
		return s.decrypt(ctx, c, hello, nil)
	}
	if bypass {
		p.exempted.Add(1)
		s.passThrough(ctx, c, raw)
		return false
	}
	up, reason := s.connect(ctx, hello.ALPN)
	if up == nil && reason == "" {
		return false
	}
	s.deny = reason
	return s.decrypt(ctx, c, hello, up)
}

// passThrough 不解密，直接轉送。先另外連線驗證網站憑證，
// 避免用戶端謊報豁免網站的名稱，實際上連到別處。
func (s *session) passThrough(ctx context.Context, c *clientConn, raw []byte) {
	if err := s.p.verify(ctx, s.dst, s.name()); err != nil {
		s.p.badCert.Add(1)
		s.p.events.Add("warn", "inspect", "%s 連到豁免網站 %s（%s），但憑證無法驗證，已封鎖：%v", s.src, s.name(), s.dst, err)
		return
	}
	up, err := s.p.dialer.DialContext(ctx, "tcp", s.dst.String())
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	if _, err := up.Write(raw); err != nil {
		up.Close()
		return
	}
	stop := context.AfterFunc(ctx, func() { up.Close(); c.TCPConn.Close() })
	defer stop()
	relay(c.TCPConn, up)
}

// upstreamConfig 是連到真正網站的 TLS 設定，憑證一律完整驗證。
func (p *Proxy) upstreamConfig(name string, alpn []string) *tls.Config {
	return &tls.Config{RootCAs: p.roots, ServerName: name, NextProtos: alpn, MinVersion: tls.VersionTLS12}
}

// verify 驗證 dst 確實持有 name 的有效憑證，結果會快取一段時間。
func (p *Proxy) verify(ctx context.Context, dst netip.AddrPort, name string) error {
	k := verifyKey{dst, name}
	now := time.Now()
	p.mu.Lock()
	v, ok := p.verified[k]
	p.mu.Unlock()
	if ok && now.Before(v.expires) {
		return v.err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	passed := false
	cfg := p.upstreamConfig(name, nil)
	cfg.VerifyConnection = func(tls.ConnectionState) error { passed = true; return nil }
	c, err := (&tls.Dialer{NetDialer: &p.dialer, Config: cfg}).DialContext(ctx, "tcp", dst.String())
	if err == nil {
		c.Close()
	}
	ttl := verifiedTTL
	if passed { // 網站另外要求用戶端憑證時，交握會失敗，但網站身分已經確認
		err = nil
	} else {
		ttl = rejectedTTL
	}
	p.mu.Lock()
	if len(p.verified) >= maxVerified {
		clear(p.verified)
	}
	p.verified[k] = verdict{err, now.Add(ttl)}
	p.mu.Unlock()
	return err
}

// connect 連到真正的網站並驗證憑證。回傳的 reason 不為空時，代表要向使用者顯示的封鎖原因；
// 兩者皆空代表網路不通，直接關閉連線即可。
func (s *session) connect(ctx context.Context, alpn []string) (up *tls.Conn, reason string) {
	ctx, cancel := context.WithTimeout(ctx, 2*dialTimeout)
	defer cancel()
	raw, err := s.p.dialer.DialContext(ctx, "tcp", s.dst.String())
	if err != nil {
		return nil, ""
	}
	wantsCert := false
	cfg := s.p.upstreamConfig(s.name(), alpn)
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		wantsCert = true
		return &tls.Certificate{}, nil
	}
	up = tls.Client(raw, cfg)
	err = up.HandshakeContext(ctx)
	if wantsCert { // 有些網站只是詢問、並非必要，因此仍繼續連線
		s.needsCert = true
		s.p.events.Add("info", "inspect", "%s 要求用戶端憑證；若無法使用，請加入豁免", s.name())
	}
	if err == nil {
		return up, ""
	}
	raw.Close()
	if wantsCert {
		return nil, certNeeded
	}
	var bad *tls.CertificateVerificationError
	if errors.As(err, &bad) {
		s.p.badCert.Add(1)
		s.p.events.Add("warn", "inspect", "%s 連到 %s（%s）的憑證無效，已封鎖：%v", s.src, s.name(), s.dst, bad.Err)
		return nil, "這個網站的安全憑證無效，連線可能遭到攔截，因此已封鎖。"
	}
	slog.Debug("上游 TLS 交握失敗", "host", s.name(), "dst", s.dst, "err", err)
	return nil, "無法與這個網站建立安全連線，它可能只支援過時的加密方式。"
}

// decrypt 以本機簽發的憑證與用戶端完成交握，再依內容類型交給 HTTP 檢查或直接轉送。
func (s *session) decrypt(ctx context.Context, c *clientConn, hello appctl.Hello, up *tls.Conn) bool {
	p := s.p
	s.mu.Lock()
	if up != nil {
		s.first = up
	}
	s.mu.Unlock()
	cert, err := p.ca.leafFor(s.name())
	if err != nil {
		p.events.Add("alert", "inspect", "無法簽發憑證：%v", err)
		return false
	}
	// 只提供上游也接受的通訊協定；上游沒有連線時（顯示封鎖頁）使用一般 HTTP。
	proto := ""
	if up != nil {
		proto = up.ConnectionState().NegotiatedProtocol
	} else if slices.Contains(hello.ALPN, "h2") {
		proto = "h2"
	} else if slices.Contains(hello.ALPN, "http/1.1") {
		proto = "http/1.1"
	}
	sent := false // 已經把憑證交給用戶端
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		sent = true
		return cert, nil
	}}
	if proto != "" {
		cfg.NextProtos = []string{proto}
	}
	c.SetDeadline(time.Now().Add(helloTimeout))
	t := tls.Server(c, cfg)
	if err := t.HandshakeContext(ctx); err != nil {
		if sent && !errors.Is(err, os.ErrDeadlineExceeded) && ctx.Err() == nil {
			s.refused()
		}
		return false
	}
	if name := appctl.CleanHost(t.ConnectionState().ServerName); name != s.host { // 兩個解析器的結果必須一致
		return false
	}
	p.decrypted.Add(1)
	s.transport = s.newTransport()
	switch proto {
	case "h2", "http/1.1":
		c.SetDeadline(time.Time{})
		return s.serveHTTP(ctx, t)
	case "":
		// 用戶端沒有表明協定，由解密後的開頭判斷。
		r := bufio.NewReaderSize(t, 4096)
		head, err := r.Peek(16)
		c.SetDeadline(time.Time{})
		if len(head) == 0 && err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return false
		}
		if looksHTTP(head) || s.deny != "" {
			return s.serveHTTP(ctx, &sniffConn{Conn: t, r: r, sess: s})
		}
		if errors.Is(err, os.ErrDeadlineExceeded) { // 逾時後 TLS 連線無法再使用
			return false
		}
		if head, _ = r.Peek(r.Buffered()); appctl.IsDNSStream(head) && p.engine.ForcesDNS(s.src, s.dst.Addr()) {
			s.blockDNS()
			return false
		}
		s.relayRaw(ctx, &sniffConn{Conn: t, r: r, sess: s}, up)
	default:
		c.SetDeadline(time.Time{})
		s.relayRaw(ctx, t, up)
	}
	return false
}

// blockDNS 記錄一次在加密連線內改用外部 DNS 的行為。
func (s *session) blockDNS() {
	s.p.blocked.Add(1)
	s.p.events.Add("info", "inspect", "%s 透過 %s 使用外部加密 DNS，已封鎖", s.src, s.name())
}

// relayRaw 轉送解密後不是 HTTP 的內容。網站身分已驗證，但內容無法進一步檢查。
func (s *session) relayRaw(ctx context.Context, c net.Conn, up *tls.Conn) {
	if s.deny != "" || up == nil {
		return
	}
	s.mu.Lock()
	s.first = nil
	s.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { up.Close(); c.Close() })
	defer stop()
	relay(c, up)
}

// serveHTTP 把連線交給共用的 HTTP 伺服器。
func (s *session) serveHTTP(ctx context.Context, c net.Conn) bool {
	select {
	case s.p.conns <- c:
		return true
	case <-ctx.Done():
	case <-s.p.done:
	}
	return false
}

// refused 記錄用戶端不接受本機憑證的情況；多半是沒有安裝根憑證，或程式自行綁定憑證。
// 各種用戶端拒絕的方式不同：有的送出警示，有的直接斷線，因此收到憑證後沒有完成交握都算。
func (s *session) refused() {
	s.p.refused.Add(1)
	now := time.Now()
	p := s.p
	p.mu.Lock()
	x, known := p.pinned[s.name()]
	notify := now.Sub(x.Last) > pinnedNotices
	if !known && len(p.pinned) >= maxPinned {
		oldest, at := "", now
		for k, v := range p.pinned {
			if v.Last.Before(at) {
				oldest, at = k, v.Last
			}
		}
		delete(p.pinned, oldest)
	}
	p.pinned[s.name()] = Pinned{s.name(), s.src, x.Count + 1, now}
	p.mu.Unlock()
	if notify {
		p.events.Add("info", "inspect", "%s 不接受 %s 的解密憑證；請確認已安裝根憑證，若只有這個程式無法使用，請加入豁免", s.src, s.name())
	}
}

// newTransport 建立這條用戶端連線專用的上游傳輸。所有連線都固定連到原本的目的位址，
// 並重新驗證憑證，請求內容無法改變連線對象。
func (s *session) newTransport() *http.Transport {
	return &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			s.mu.Lock()
			c := s.first
			s.first = nil
			s.mu.Unlock()
			if c != nil {
				return c, nil
			}
			up := &tls.Dialer{NetDialer: &s.p.dialer, Config: s.p.upstreamConfig(s.name(), []string{"h2", "http/1.1"})}
			return up.DialContext(ctx, "tcp", s.dst.String())
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: dialTimeout,
	}
}

// roundTripper 依請求所屬的工作階段選擇上游傳輸。
type roundTripper struct{}

// RoundTrip 實作 http.RoundTripper。
func (roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return r.Context().Value(sessionKey{}).(*session).transport.RoundTrip(r)
}

// handler 建立檢查與轉送請求的處理器。
func (p *Proxy) handler() http.Handler {
	proxy := &httputil.ReverseProxy{
		Transport:     roundTripper{},
		FlushInterval: -1, // 立即送出，不影響串流
		ErrorLog:      slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		Rewrite: func(r *httputil.ProxyRequest) {
			s := r.In.Context().Value(sessionKey{}).(*session)
			r.Out.URL.Scheme, r.Out.URL.Host = "https", s.dst.String()
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			r.Out.Host = r.In.Host
			if u := r.Out.Header.Get("Upgrade"); u != "" && !strings.EqualFold(u, "websocket") {
				// 只允許升級為 WebSocket；升級成 h2c 等協定後，後續請求就不會再被檢查。
				r.Out.Header.Del("Upgrade")
				r.Out.Header.Del("Connection")
			}
			if s.policy.blockFiles {
				// 只允許能檢查的壓縮方式。
				enc := "identity"
				if strings.Contains(strings.ToLower(r.In.Header.Get("Accept-Encoding")), "gzip") {
					enc = "gzip"
				}
				r.Out.Header.Set("Accept-Encoding", enc)
			}
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Alt-Svc") // 避免瀏覽器改用無法檢查的 HTTP/3
			s := r.Request.Context().Value(sessionKey{}).(*session)
			if appctl.IsDoHType(r.Header.Get("Content-Type")) && p.engine.ForcesDNS(s.src, s.dst.Addr()) {
				return errDNS
			}
			if s.policy.blockFiles {
				return checkFile(r)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s := r.Context().Value(sessionKey{}).(*session)
			var f fileBlocked
			switch {
			case errors.As(err, &f):
				p.blocked.Add(1)
				p.events.Add("warn", "inspect", "封鎖 %s 從 %s 下載%s", s.src, s.name(), f.kind)
				blockPage(w, http.StatusForbidden, "依管理規則"+f.Error()+"。")
			case errors.Is(err, errDNS):
				s.blockDNS()
				blockPage(w, http.StatusForbidden, dnsDenied)
			case r.Context().Err() != nil: // 用戶端已離開
				panic(http.ErrAbortHandler)
			case s.needsCert:
				blockPage(w, http.StatusBadGateway, certNeeded)
			default:
				slog.Debug("上游連線失敗", "host", s.name(), "err", err)
				blockPage(w, http.StatusBadGateway, "目前無法連到這個網站，請稍後再試。")
			}
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := r.Context().Value(sessionKey{}).(*session)
		if s == nil {
			panic(http.ErrAbortHandler)
		}
		if s.deny != "" {
			blockPage(w, http.StatusForbidden, s.deny)
			return
		}
		// 請求的網站必須與加密連線的網站相同，防止以允許的網站名稱掩護其他網站。
		if !s.sameHost(r.Host) {
			p.blocked.Add(1)
			p.events.Add("warn", "inspect", "%s 連到 %s，卻要求 %.100q 的內容，已封鎖", s.src, s.name(), r.Host)
			blockPage(w, http.StatusMisdirectedRequest, "請求的網站與加密連線的網站不同。")
			return
		}
		if p.engine.ForcesDNS(s.src, s.dst.Addr()) && appctl.IsDoHRequest(r) {
			s.blockDNS()
			blockPage(w, http.StatusForbidden, dnsDenied)
			return
		}
		res := appctl.Result{Proto: "tls", Host: s.host, Path: cmp.Or(r.URL.Path, "/")}
		if d := p.engine.Decide(s.src, res); d.Block { // 解密後才看得到路徑，因此每個請求都再判定一次
			p.blocked.Add(1)
			p.engine.Record(s.src, s.dst, res, d, true)
			blockPage(w, http.StatusForbidden, "應用程式控制規則「"+d.Rule+"」不允許使用這個頁面。")
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// sameHost 判斷 Host 標頭是否就是這條加密連線的網站。
func (s *session) sameHost(h string) bool {
	if host, port, err := net.SplitHostPort(h); err == nil {
		if port != fmt.Sprint(s.dst.Port()) {
			return false
		}
		h = host
	}
	h = strings.Trim(h, "[]")
	if s.host != "" {
		return appctl.CleanHost(h) == s.host
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Unmap() == s.dst.Addr()
}

// pageTemplate 的內容固定，只有原因會變動且一律跳脫。
const pageTemplate = `<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>連線已封鎖</title>` +
	`<body style="font:16px/1.7 sans-serif;max-width:36rem;margin:15vh auto;padding:0 1rem"><h1 style="font-size:1.5rem">連線已封鎖</h1><p>%s</p><p>如果需要使用，請聯絡網路管理員。</p>`

// blockPage 顯示封鎖原因。
func blockPage(w http.ResponseWriter, code int, reason string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	io.WriteString(w, fmt.Sprintf(pageTemplate, html.EscapeString(reason)))
}
