package bastion

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"scrubd/internal/audit"
	"scrubd/internal/authn"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/httpx"
	"scrubd/internal/platform"
)

//go:embed portal
var portalFS embed.FS

const (
	ticketLife = 30 * time.Second
	maxTickets = 64
)

// rdpRequest 是已通過檢查、等待瀏覽器開啟畫面的連線要求。
// 帳密只留在記憶體，使用一次或逾時就丟棄，不會出現在網址或日誌中。
type rdpRequest struct {
	user               *user
	target             *target
	login, password    string
	width, height, dpi int
	expires            time.Time
}

// Portal 是 RDP 的網頁入口。使用者在瀏覽器操作遠端桌面，畫面與操作由堡壘機錄下。
type Portal struct {
	s      *Server
	cfg    config.BastionWeb
	sess   *httpx.Sessions[*user]
	logins chan struct{} // 同時處理的登入數，避免密碼雜湊計算被當成攻擊手段

	mu      sync.Mutex
	tickets map[string]*rdpRequest
	auto    httpx.CertSource // 自動申請的憑證；可為 nil
}

// NewPortal 建立網頁入口；auto 提供自動申請的憑證，可為 nil。人員、目標、鎖定與錄影都和 SSH 入口共用。
func (s *Server) NewPortal(auto httpx.CertSource) *Portal {
	return &Portal{s: s, auto: auto, cfg: s.cfg.Web, sess: httpx.NewSessions[*user]("scrubd-rdp"),
		logins: make(chan struct{}, 8), tickets: map[string]*rdpRequest{}}
}

// Name 回傳模組名稱。
func (p *Portal) Name() string { return "RDP 入口" }

// Run 啟動 HTTPS 服務直到 ctx 結束。
func (p *Portal) Run(ctx context.Context) error {
	cert, finger, err := httpx.LoadCert(p.cfg.TLSCert, p.cfg.TLSKey, p.s.dataDir, "portal", p.cfg.Listen)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	httpx.Static(mux, portalFS, "portal")
	mux.HandleFunc("POST /api/login", p.login)
	mux.Handle("POST /api/logout", p.guarded(func(w http.ResponseWriter, r *http.Request, _ httpx.Session[*user]) error {
		p.sess.Drop(w, r)
		httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return nil
	}))
	mux.Handle("GET /api/me", p.guarded(p.me))
	mux.Handle("POST /api/rdp", p.guarded(p.request))
	mux.Handle("GET /api/rdp/{ticket}", p.guarded(func(w http.ResponseWriter, r *http.Request, x httpx.Session[*user]) error {
		return p.connect(ctx, w, r, x)
	}))
	p.s.events.Add("info", "bastion", "RDP 入口 https://%s 已啟動，憑證指紋 %s", p.cfg.Listen, finger)
	return httpx.Serve(ctx, p.cfg.Listen, cert, p.auto, nil, httpx.Harden(mux))
}

// guarded 確認已登入才執行，並統一處理錯誤。
func (p *Portal) guarded(h func(http.ResponseWriter, *http.Request, httpx.Session[*user]) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x, ok := p.sess.Get(r, true)
		if !ok || !p.s.current(x.User) { // 帳號被移除或修改後，原本的登入狀態失效
			httpx.WriteError(w, httpx.APIError{Code: http.StatusUnauthorized, Msg: "請先登入"})
			return
		}
		if err := h(w, r, x); err != nil {
			httpx.WriteError(w, err)
		}
	})
}

// login 驗證密碼與動態碼。動態碼與 SSH 入口共用紀錄，同一組碼不能在兩邊各用一次。
func (p *Portal) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Password, Code string }
	if err := httpx.Decode(r, &in); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s, src := p.s, httpx.Source(r)
	if s.guard.Denied(src) || s.fails.Locked("ip:"+src.String()) {
		httpx.WriteError(w, httpx.APIError{Code: http.StatusTooManyRequests, Msg: "失敗次數過多，請稍後再試"})
		return
	}
	select {
	case p.logins <- struct{}{}:
		defer func() { <-p.logins }()
	default:
		httpx.WriteError(w, httpx.APIError{Code: http.StatusTooManyRequests, Msg: "系統忙碌，請稍後再試"})
		return
	}
	u := s.dir.Load().users[in.User]
	hash := ""
	if u != nil {
		hash = u.password
	}
	passed := authn.VerifyPassword(hash, in.Password) && u != nil
	if passed {
		key := "user:" + u.name // 密碼正確後才以帳號計數，外人無法藉由亂猜把帳號鎖住
		passed = !s.fails.Locked(key) && s.totp.Verify(u.name, u.totp, in.Code)
		if passed {
			s.fails.Reset(key)
		} else if s.fails.Add(key) {
			s.events.Add("alert", "bastion", "帳號 %s 動態碼連續錯誤，暫時鎖定；其密碼可能已外洩", u.name)
		}
	}
	if !passed {
		s.loginFailed(r.Context(), src)
		httpx.WriteError(w, httpx.APIError{Code: http.StatusUnauthorized, Msg: "帳號、密碼或動態碼不正確"})
		return
	}
	s.fails.Reset("ip:" + src.String())
	if err := s.log.Write(audit.Record{Actor: u.name, Action: "bastion.login", Source: src.String(), Detail: "網頁"}); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.events.Incident(core.Incident{Source: platform.SourceOf(src), Kind: core.KindLoginOK, Module: "bastion", Target: u.name})
	p.sess.Create(w, u, src.String())
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// me 回傳登入者與可用的 RDP 目標。
func (p *Portal) me(w http.ResponseWriter, _ *http.Request, x httpx.Session[*user]) error {
	type item struct {
		Name      string `json:"name"`
		AskLogin  bool   `json:"ask_login"` // 堡壘機沒有保管帳密，需由使用者輸入
		Clipboard bool   `json:"clipboard"`
	}
	list := []item{}
	for _, n := range p.s.permitted(x.User) {
		if t := p.s.dir.Load().targets[n]; t != nil && t.Protocol == "rdp" {
			list = append(list, item{n, t.PasswordFile == "", t.AllowClipboard})
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"user": x.User.name, "targets": list, "record_keys": p.s.recordKeys()})
	return nil
}

// request 檢查權限並發給一次性的連線憑據。
func (p *Portal) request(w http.ResponseWriter, r *http.Request, x httpx.Session[*user]) error {
	var in struct {
		Target   string `json:"target"`
		Login    string `json:"login"`
		Password string `json:"password"`
		Width    int    `json:"width"`
		Height   int    `json:"height"`
		DPI      int    `json:"dpi"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	t, err := p.s.lookup(x.User, in.Target)
	if err != nil {
		return httpx.Bad(err)
	}
	if t.Protocol != "rdp" {
		return httpx.Bad(errors.New("這個目標請使用 SSH 連線"))
	}
	if t.PasswordFile != "" {
		in.Login = t.User
		if in.Password, err = readPassword(t.PasswordFile); err != nil {
			return fmt.Errorf("目標 %s 的密碼：%w", t.Name, err)
		}
	} else if in.Login == "" || in.Password == "" || len(in.Login) > 256 || len(in.Password) > 1024 {
		return httpx.Bad(errors.New("請輸入目標主機的帳號與密碼"))
	}
	id := make([]byte, 16)
	rand.Read(id)
	ticket, now := hex.EncodeToString(id), time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, q := range p.tickets {
		if now.After(q.expires) {
			delete(p.tickets, k)
		}
	}
	if len(p.tickets) >= maxTickets {
		return httpx.APIError{Code: http.StatusTooManyRequests, Msg: "系統忙碌，請稍後再試"}
	}
	p.tickets[ticket] = &rdpRequest{user: x.User, target: t, login: in.Login, password: in.Password,
		width: min(max(in.Width, 640), 3840), height: min(max(in.Height, 480), 2160), dpi: min(max(in.DPI, 96), 288), expires: now.Add(ticketLife)}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"ticket": ticket})
	return nil
}

// readPassword 讀取目標主機的密碼檔。
func readPassword(path string) (string, error) {
	if err := config.CheckSecretFile(path); err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	return strings.TrimRight(string(b), "\r\n"), err
}

// take 取出連線憑據；只能使用一次，且必須是同一個人。
func (p *Portal) take(ticket string, u *user) *rdpRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.tickets[ticket]
	if q == nil || q.user != u || time.Now().After(q.expires) {
		return nil
	}
	delete(p.tickets, ticket)
	return q
}

// rdpParams 決定交給 guacd 的連線參數。
// 檔案傳輸、印表機與音訊一律不開放；剪貼簿必須在目標設定中明確允許。
func rdpParams(q *rdpRequest) (map[string]string, error) {
	host, port, err := net.SplitHostPort(q.target.Address)
	if err != nil {
		return nil, err
	}
	m := map[string]string{
		"hostname": host, "port": port, "username": q.login, "password": q.password,
		"security": q.target.Security, "cert-fingerprints": "sha256:" + q.target.CertFingerprint, // 必須註明雜湊種類，否則 FreeRDP 會卡在無窮迴圈
		"disable-audio": "true", "disable-download": "true", "disable-upload": "true",
		"resize-method": "display-update", "client-name": "scrubd",
	}
	if q.target.Domain != "" {
		m["domain"] = q.target.Domain
	}
	if !q.target.AllowClipboard {
		m["disable-copy"], m["disable-paste"] = "true", "true"
	}
	return m, nil
}

// connect 開啟遠端桌面並在瀏覽器與 guacd 之間轉送，直到任一方結束。
func (p *Portal) connect(ctx context.Context, w http.ResponseWriter, r *http.Request, x httpx.Session[*user]) error {
	q := p.take(r.PathValue("ticket"), x.User)
	if q == nil {
		return httpx.APIError{Code: http.StatusNotFound, Msg: "連線要求已失效，請重新連線"}
	}
	s := p.s
	if !s.acquire() {
		s.events.Add("warn", "bastion", "連線數已滿，拒絕 %s", x.User.name)
		return httpx.APIError{Code: http.StatusServiceUnavailable, Msg: "連線數已滿，請稍後再試"}
	}
	defer s.release()
	// Accept 會核對 Origin，其他網站無法借用使用者的登入狀態開啟連線。
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"guacamole"}})
	if err != nil {
		return nil // Accept 已自行回應
	}
	defer ws.CloseNow()
	ws.SetReadLimit(maxInstr)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	src, _ := netip.ParseAddr(x.Source)
	if err := p.tunnel(ctx, cancel, ws, r, q, src); err != nil {
		s.events.Add("warn", "bastion", "RDP 目標 %s 連線中止：%v", q.target.Name, err)
		msg, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		ws.Write(msg, websocket.MessageText, instr("error", "無法連線到目標主機", "519")) // 519：上游無法使用
	}
	ws.Close(websocket.StatusNormalClosure, "")
	return nil
}

// tunnel 建立到 guacd 的連線、開始錄影並雙向轉送。使用者正常結束時回傳 nil。
func (p *Portal) tunnel(ctx context.Context, cancel context.CancelFunc, ws *websocket.Conn, r *http.Request, q *rdpRequest, src netip.Addr) error {
	s := p.s
	params, err := rdpParams(q)
	if err != nil {
		return err
	}
	sess, done, err := s.open(q.user, q.target, "rdp", src, "帳號 "+q.login, cancel)
	if err != nil {
		return err
	}
	defer done()
	rec, err := newGuacRecorder(s.recDir, sess)
	if err != nil {
		return fmt.Errorf("無法錄影：%w", err)
	}
	defer func() {
		if err := rec.Close(); err != nil {
			s.events.Add("alert", "bastion", "工作階段 %s 錄影不完整：%v", sess.ID, err)
		}
	}()
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", p.cfg.Guacd)
	if err != nil {
		return fmt.Errorf("guacd：%w", err)
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	g, err := guacHandshake(c, "rdp", q.width, q.height, q.dpi, params)
	if err != nil {
		return err
	}
	if err := ws.Write(ctx, websocket.MessageText, instr("", sess.ID)); err != nil {
		return nil
	}
	idle := newIdle(s.cfg.IdleTimeout, cancel) // 只有使用者操作才算有動作，畫面自行變化不算
	defer idle.t.Stop()
	var active atomic.Bool
	go p.watchLogin(ctx, cancel, r, &active)
	go func() {
		defer cancel()
		defer func() {
			if r := recover(); r != nil { // 單一連線的錯誤不應中斷其他人的工作階段
				slog.Error("RDP 入口發生未預期錯誤", "panic", r)
			}
		}()
		if err := p.fromBrowser(ctx, ws, c, rec, q.target.AllowClipboard, func() { idle.t.Reset(idle.d); active.Store(true) }); err != nil {
			s.events.Add("warn", "bastion", "工作階段 %s 已中止：%v", sess.ID, err)
		}
	}()
	var remoteErr error
	for {
		msg, err := g.next(func(raw []byte) error {
			isError := bytes.HasPrefix(raw, []byte("5.error,"))
			if !isError && !bytes.HasPrefix(raw, []byte("4.sync,")) {
				return nil // 其餘是畫面內容，不逐一拆解以維持效能
			}
			var e []string
			if _, err := scanInstr(raw, &e); err != nil || len(e) < 3 {
				return err
			}
			if isError { // guacd 回報目標連線失敗
				remoteErr = fmt.Errorf("%s（代碼 %s）", e[1], e[2])
				return nil
			}
			return rec.sync(e[1])
		})
		if err != nil {
			return remoteErr // 正常登出、使用者離開或被中斷時為 nil
		}
		// 先錄影再送給使用者；錄影失敗就中止，不允許「沒錄到但繼續操作」。
		if err := rec.write(msg); err != nil {
			return err
		}
		if err := ws.Write(ctx, websocket.MessageText, msg); err != nil {
			return nil
		}
	}
}

// watchLogin 定期確認使用者仍在登入狀態；登出或逾時就結束遠端桌面。
func (p *Portal) watchLogin(ctx context.Context, cancel context.CancelFunc, r *http.Request, active *atomic.Bool) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, ok := p.sess.Get(r, active.Swap(false)); !ok {
				cancel()
				return
			}
		}
	}
}

// fromBrowser 轉送瀏覽器的操作。只放行已知安全的指令：
// 若照單全收，使用者可以改用 argv 變更連線參數，或用 file、pipe 傳送檔案。
func (p *Portal) fromBrowser(ctx context.Context, ws *websocket.Conn, guacd net.Conn, rec *guacRecorder, clipboard bool, touched func()) error {
	var elems []string
	for {
		_, msg, err := ws.Read(ctx)
		if err != nil {
			return nil // 瀏覽器關閉
		}
		for len(msg) > 0 {
			elems = elems[:0]
			n, err := scanInstr(msg, &elems)
			if err != nil {
				return errGuac
			}
			raw := msg[:n]
			msg = msg[n:]
			switch op := elems[0]; op {
			case "": // 連線品質探測，由本系統回應，不送往 guacd
				if len(elems) == 3 && elems[1] == "ping" {
					if err := ws.Write(ctx, websocket.MessageText, raw); err != nil {
						return nil
					}
				}
				continue
			case "key", "mouse":
				if op == "mouse" || p.s.recordKeys() {
					if err := rec.input(elems); err != nil {
						return err
					}
				}
				touched()
			case "size", "sync", "ack", "nop", "disconnect":
			case "clipboard", "blob", "end":
				if !clipboard {
					continue
				}
			default:
				continue
			}
			if _, err := guacd.Write(raw); err != nil {
				return nil
			}
		}
	}
}

// guacRecorder 保存 Guacamole 協定內容，可在管理介面重播，也可用 guacenc 轉成影片。
type guacRecorder struct {
	mu     sync.Mutex
	f      *os.File
	err    error
	base   int64     // guacd 最近一次回報的時間（毫秒，起點由 guacd 決定）
	baseAt time.Time // 收到 base 的時刻
}

// newGuacRecorder 建立 RDP 錄影檔。
func newGuacRecorder(dir string, x *Session) (*guacRecorder, error) {
	f, err := createRecording(dir, x, ".guac")
	if err != nil {
		return nil, err
	}
	return &guacRecorder{f: f, baseAt: time.Now()}, nil
}

// write 寫入由完整指令組成的一段內容。
func (r *guacRecorder) write(b []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		_, r.err = r.f.Write(b)
	}
	return r.err
}

// sync 記下 guacd 的時間，讓操作事件與畫面使用同一個時間軸。
func (r *guacRecorder) sync(ts string) error {
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errGuac
	}
	r.mu.Lock()
	r.base, r.baseAt = n, time.Now()
	r.mu.Unlock()
	return nil
}

// now 推算目前在 guacd 時間軸上的時刻。
func (r *guacRecorder) now() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.base + time.Since(r.baseAt).Milliseconds()
}

// input 記錄鍵盤或滑鼠操作，並補上時間。欄位必須是整數，避免把任意內容寫進錄影檔。
func (r *guacRecorder) input(elems []string) error {
	want := map[string]int{"key": 3, "mouse": 4}[elems[0]]
	if len(elems) < want {
		return errGuac
	}
	for _, e := range elems[1:want] {
		if _, err := strconv.ParseInt(e, 10, 32); err != nil {
			return errGuac
		}
	}
	return r.write(instr(append(append([]string{}, elems[:want]...), strconv.FormatInt(r.now(), 10))...))
}

// Close 關閉錄影檔，並回報過程中的錯誤。
func (r *guacRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return errors.Join(r.err, r.f.Close())
}
