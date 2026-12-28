// Package bastion 是堡壘機：集中驗證、依人員授權、代為登入目標並全程錄影。
//
// 使用方式：
//
//	ssh -t alice@堡壘機 -p 2222 web01     登入 SSH 目標（金鑰由堡壘機保管）
//	https://堡壘機:8444                    在瀏覽器操作 RDP 目標（憑證與帳密由堡壘機處理）
//	ssh -L 15432:db01:5432 alice@堡壘機 -N 轉送到明確允許轉送的目標（只有連線紀錄）
package bastion

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"scrubd/internal/audit"
	"scrubd/internal/authn"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
	"scrubd/internal/scrub"
)

const (
	handshakeTimeout = 45 * time.Second // 包含使用者輸入動態碼的時間
	maxPending       = 64               // 尚未通過驗證的連線總數上限
	maxPendingPerIP  = 8
	maxChannels      = 16 // 每條連線可同時開啟的通道數
)

// user 是解析後的使用者。
type user struct {
	name     string
	keys     [][]byte
	totp     string
	password string // 網頁入口的密碼雜湊；空白代表不可使用網頁
	targets  map[string]bool
	all      bool
}

// target 是解析後的目標主機。
type target struct {
	config.Target
	signer  ssh.Signer
	hostKey ssh.PublicKey
}

// Session 是一個進行中的工作階段。
type Session struct {
	ID      string    `json:"id"`
	User    string    `json:"user"`
	Target  string    `json:"target"`
	Kind    string    `json:"kind"` // ssh、rdp 或 forward
	Source  string    `json:"source"`
	Started time.Time `json:"started"`
	kill    func()
	user    *user
	target  *target
}

// Server 是堡壘機模組。
type Server struct {
	cfg     config.Bastion
	dataDir string
	recDir  string
	guard   *scrub.Guard
	events  *core.Events
	log     *audit.Log
	hostKey ssh.Signer
	dir     atomic.Pointer[directory]
	totp    *authn.TOTPVerifier
	fails   *authn.Failures // 以來源 IP 與帳號分別計數

	mu       sync.Mutex
	pending  map[netip.Addr]int
	npending int
	conns    int
	sessions map[string]*Session
}

// New 建立堡壘機，載入金鑰並解析授權設定。
func New(cfg config.Bastion, dataDir string, g *scrub.Guard, ev *core.Events, log *audit.Log) (*Server, error) {
	s := &Server{cfg: cfg, dataDir: dataDir, recDir: filepath.Join(dataDir, "recordings"), guard: g, events: ev, log: log,
		totp:    authn.NewTOTPVerifier(),
		fails:   authn.NewFailures(cfg.MaxFailures, cfg.FailureWindow),
		pending: map[netip.Addr]int{}, sessions: map[string]*Session{}}
	if err := os.MkdirAll(s.recDir, 0o700); err != nil {
		return nil, err
	}
	var err error
	if s.hostKey, err = loadHostKey(filepath.Join(dataDir, "bastion_host_key")); err != nil {
		return nil, fmt.Errorf("堡壘機主機金鑰：%w", err)
	}
	d, err := s.parse(cfg, nil)
	if err != nil {
		return nil, err
	}
	s.dir.Store(d)
	return s, nil
}

// directory 是解析後的人員與目標。建立後不再更動，修改時整份換掉。
type directory struct {
	cfgUsers   map[string]config.BastionUser
	cfgTargets []config.Target
	users      map[string]*user
	targets    map[string]*target
}

// parse 解析人員與目標。內容沒有改變的項目沿用 old 的同一個物件，才能分辨哪些工作階段受到影響。
func (s *Server) parse(cfg config.Bastion, old *directory) (*directory, error) {
	if old == nil {
		old = &directory{}
	}
	d := &directory{cfgUsers: map[string]config.BastionUser{}, cfgTargets: cfg.Targets, users: map[string]*user{}, targets: map[string]*target{}}
	for _, u := range cfg.Users {
		d.cfgUsers[u.Name] = u
		if was, ok := old.cfgUsers[u.Name]; ok && reflect.DeepEqual(was, u) {
			d.users[u.Name] = old.users[u.Name]
			continue
		}
		x := &user{name: u.Name, totp: u.TOTPSecret, password: u.PasswordHash, targets: map[string]bool{}}
		for _, k := range u.AuthorizedKeys {
			pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
			if err != nil {
				return nil, err
			}
			x.keys = append(x.keys, pk.Marshal())
		}
		for _, t := range u.Targets {
			x.targets[t] = true
			x.all = x.all || t == "*"
		}
		d.users[u.Name] = x
	}
	for _, t := range cfg.Targets {
		if was := old.targets[t.Name]; was != nil && was.Target == t { // 上傳新的金鑰時檔名也會改變
			d.targets[t.Name] = was
			continue
		}
		x := &target{Target: t}
		if t.Protocol == "ssh" {
			if err := config.CheckSecretFile(t.KeyFile); err != nil {
				return nil, fmt.Errorf("目標 %s 的金鑰：%w", t.Name, err)
			}
			b, err := os.ReadFile(t.KeyFile)
			if err != nil {
				return nil, err
			}
			if x.signer, err = ssh.ParsePrivateKey(b); err != nil {
				return nil, fmt.Errorf("目標 %s 的金鑰：%w", t.Name, err)
			}
			if x.hostKey, _, _, _, err = ssh.ParseAuthorizedKey([]byte(t.HostKey)); err != nil {
				return nil, err
			}
		}
		if t.PasswordFile != "" { // 啟動時就先發現缺檔或權限過寬
			if _, err := readPassword(t.PasswordFile); err != nil {
				return nil, fmt.Errorf("目標 %s 的密碼：%w", t.Name, err)
			}
		}
		d.targets[t.Name] = x
	}
	return d, nil
}

// Reload 在執行中更換人員與目標。被移除或修改的人員與目標，進行中的工作階段會立即結束；其他人不受影響。
func (s *Server) Reload(cfg config.Bastion) error {
	d, err := s.parse(cfg, s.dir.Load())
	if err != nil {
		return err
	}
	s.mu.Lock() // 與 open 使用同一個鎖，不會有工作階段在更換的瞬間漏網
	s.dir.Store(d)
	var stale []*Session
	for _, x := range s.sessions {
		if d.users[x.User] != x.user || d.targets[x.Target] != x.target {
			stale = append(stale, x)
		}
	}
	s.mu.Unlock()
	for _, x := range stale {
		x.kill()
	}
	return nil
}

// current 判斷人員資料是否仍然有效；登入之後被移除或修改時為 false。
func (s *Server) current(u *user) bool { return s.dir.Load().users[u.name] == u }

// loadHostKey 讀取主機金鑰，第一次啟動時自動產生。
func loadHostKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(key, "scrubd")
		if err != nil {
			return nil, err
		}
		b = pem.EncodeToMemory(block)
		if err := policy.WriteFileAtomic(path, b); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

// Name 回傳模組名稱。
func (s *Server) Name() string { return "堡壘機" }

// Fingerprint 回傳主機金鑰指紋，供使用者第一次連線時核對。
func (s *Server) Fingerprint() string { return ssh.FingerprintSHA256(s.hostKey.PublicKey()) }

// Run 接受連線直到 ctx 結束。
func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	s.events.Add("info", "bastion", "堡壘機已啟動，主機金鑰指紋 %s", s.Fingerprint())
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
			slog.Warn("接受連線失敗", "err", err) // 例如檔案描述元用盡，稍候再試
			time.Sleep(200 * time.Millisecond)
			continue
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		src := ap.Addr().Unmap().WithZone("")
		if err != nil || s.guard.Denied(src) || s.fails.Locked("ip:"+src.String()) || !s.enter(src) {
			c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { // 單一連線的錯誤不應中斷其他人的工作階段
				if r := recover(); r != nil {
					slog.Error("堡壘機連線發生未預期錯誤", "panic", r)
					c.Close()
				}
			}()
			s.serve(ctx, c, src)
		})
	}
}

// enter 登記一條尚未驗證的連線；超過上限時回傳 false。
func (s *Server) enter(src netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.npending >= maxPending || s.pending[src] >= maxPendingPerIP {
		return false
	}
	s.npending++
	s.pending[src]++
	return true
}

// leave 取消登記尚未驗證的連線。
func (s *Server) leave(src netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.npending--
	if s.pending[src]--; s.pending[src] <= 0 {
		delete(s.pending, src)
	}
}

// errAuth 是統一的驗證失敗訊息，不透露是帳號還是金鑰有問題。
var errAuth = errors.New("驗證失敗")

// serverConfig 建立單一連線的驗證流程：先驗公鑰，再驗動態碼。
func (s *Server) serverConfig(attempted *bool) *ssh.ServerConfig {
	c := &ssh.ServerConfig{
		MaxAuthTries:  6,
		ServerVersion: "SSH-2.0-scrubd",
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			*attempted = true
			u := s.dir.Load().users[m.User()]
			if u == nil {
				return nil, errAuth
			}
			for _, want := range u.keys {
				if subtle.ConstantTimeCompare(want, k.Marshal()) == 1 {
					return &ssh.Permissions{Extensions: map[string]string{"user": u.name, "key": ssh.FingerprintSHA256(k)}}, nil
				}
			}
			return nil, errAuth
		},
		// 此時對方已證明持有私鑰，才進入第二道驗證。
		VerifiedPublicKeyCallback: func(m ssh.ConnMetadata, _ ssh.PublicKey, p *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			u := s.dir.Load().users[p.Extensions["user"]]
			if u == nil { // 登入途中被移除
				return nil, errAuth
			}
			if u.totp == "" { // 只有在設定明確關閉 require_totp 時才可能發生
				return p, nil
			}
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					if s.fails.Locked("user:" + u.name) {
						return nil, errAuth
					}
					ans, err := ask("", "", []string{"動態驗證碼: "}, []bool{false})
					if err != nil || len(ans) != 1 {
						return nil, errAuth
					}
					if !s.totp.Verify(u.name, u.totp, ans[0]) {
						if s.fails.Add("user:" + u.name) {
							s.events.Add("alert", "bastion", "帳號 %s 動態碼連續錯誤，暫時鎖定；其私鑰可能已外洩", u.name)
						}
						return nil, errAuth
					}
					return p, nil
				},
			}}
		},
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
			if method != "none" { // 用戶端一開始都會先以 none 詢問可用的方式
				*attempted = true
			}
		},
	}
	c.AddHostKey(s.hostKey)
	return c
}

// serve 處理一條連線從驗證到結束的完整流程。
func (s *Server) serve(ctx context.Context, c net.Conn, src netip.Addr) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	attempted := false
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	conn, chans, reqs, err := ssh.NewServerConn(c, s.serverConfig(&attempted))
	s.leave(src)
	if err != nil {
		if attempted {
			s.loginFailed(ctx, src)
		}
		return
	}
	defer conn.Close()
	c.SetDeadline(time.Time{})
	u := s.dir.Load().users[conn.Permissions.Extensions["user"]]
	if u == nil { // 登入途中被移除
		return
	}
	s.fails.Reset("ip:" + src.String())
	s.fails.Reset("user:" + u.name)

	if !s.acquire() {
		s.events.Add("warn", "bastion", "連線數已滿，拒絕 %s", u.name)
		return
	}
	defer s.release()
	if err := s.log.Write(audit.Record{Actor: u.name, Action: "bastion.login", Source: src.String(),
		Detail: conn.Permissions.Extensions["key"]}); err != nil {
		s.events.Add("alert", "bastion", "稽核無法寫入，拒絕登入：%v", err)
		return
	}
	s.events.Incident(core.Incident{Source: platform.SourceOf(src), Kind: core.KindLoginOK, Module: "bastion", Target: u.name})
	go ssh.DiscardRequests(reqs) // 不支援遠端轉送（-R），一律拒絕
	slots := make(chan struct{}, maxChannels)
	for nc := range chans {
		if !s.current(u) { // 登入之後帳號被移除或修改，必須重新登入
			nc.Reject(ssh.Prohibited, "帳號設定已經改變，請重新登入")
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			nc.Reject(ssh.ResourceShortage, "同時開啟的通道過多")
			continue
		}
		go func() {
			defer func() {
				<-slots
				if r := recover(); r != nil {
					slog.Error("堡壘機通道發生未預期錯誤", "panic", r)
					conn.Close()
				}
			}()
			switch nc.ChannelType() {
			case "session":
				s.handleSession(ctx, nc, u, src)
			case "direct-tcpip":
				s.handleForward(ctx, nc, u, src)
			default:
				nc.Reject(ssh.UnknownChannelType, "不支援的通道")
			}
		}()
	}
}

// acquire 取得一個連線名額；額滿時回傳 false。
func (s *Server) acquire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns >= s.cfg.MaxSessions {
		return false
	}
	s.conns++
	return true
}

// release 歸還連線名額。
func (s *Server) release() {
	s.mu.Lock()
	s.conns--
	s.mu.Unlock()
}

// recordKeys 回報是否記錄鍵盤輸入。
func (s *Server) recordKeys() bool { return *s.cfg.RecordKeys }

// loginFailed 累計登入失敗並回報關聯引擎。
func (s *Server) loginFailed(ctx context.Context, src netip.Addr) {
	if s.fails.Add("ip:" + src.String()) {
		s.events.Add("warn", "bastion", "%s 登入失敗次數過多，暫時拒絕連線", src)
	}
	s.events.Incident(core.Incident{Source: platform.SourceOf(src), Kind: core.KindSSHLogin, Module: "bastion", Target: "堡壘機"})
	s.guard.Report(ctx, scrub.Signal{Source: src, Origin: "bastion", Kind: "ssh_login",
		Weight: 100/float64(s.cfg.MaxFailures) + 1, Detail: "堡壘機登入失敗"})
}

// permitted 列出使用者可用的目標。
func (s *Server) permitted(u *user) []string {
	var out []string
	for name := range s.dir.Load().targets {
		if u.all || u.targets[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// lookup 取得使用者有權使用的目標；無權與不存在的回應相同。
func (s *Server) lookup(u *user, name string) (*target, error) {
	t := s.dir.Load().targets[name]
	if t == nil || !s.current(u) || !(u.all || u.targets[name]) {
		return nil, fmt.Errorf("沒有可用的目標 %q", name)
	}
	return t, nil
}

// open 登記工作階段並寫入稽核。稽核失敗時不允許開始。
func (s *Server) open(u *user, t *target, kind string, src netip.Addr, detail string, kill func()) (*Session, func(), error) {
	id := make([]byte, 8)
	rand.Read(id)
	x := &Session{ID: hex.EncodeToString(id), User: u.name, Target: t.Name, Kind: kind, Source: src.String(), Started: time.Now(), kill: kill, user: u, target: t}
	if err := s.log.Write(audit.Record{Actor: u.name, Action: "session.open." + kind, Object: t.Name, Source: x.Source,
		Detail: strings.TrimSpace(x.ID + " " + detail)}); err != nil {
		s.events.Add("alert", "bastion", "稽核無法寫入，拒絕連線：%v", err)
		return nil, nil, errors.New("系統無法記錄稽核，已拒絕連線")
	}
	s.mu.Lock()
	valid := s.current(u) && s.dir.Load().targets[t.Name] == t
	if valid {
		s.sessions[x.ID] = x
	}
	s.mu.Unlock()
	if !valid { // 權限剛被修改
		return nil, nil, errors.New("帳號或目標的設定已經改變，請重新登入")
	}
	return x, func() {
		s.mu.Lock()
		delete(s.sessions, x.ID)
		s.mu.Unlock()
		if err := s.log.Write(audit.Record{Actor: u.name, Action: "session.close", Object: t.Name, Source: x.Source, Detail: x.ID}); err != nil {
			slog.Error("稽核寫入失敗", "err", err)
		}
	}, nil
}

// Sessions 列出進行中的工作階段，由新到舊。
func (s *Server) Sessions() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Session, 0, len(s.sessions))
	for _, x := range s.sessions {
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b Session) int { return b.Started.Compare(a.Started) })
	return out
}

// Kill 強制結束工作階段。
func (s *Server) Kill(id string) error {
	s.mu.Lock()
	x := s.sessions[id]
	s.mu.Unlock()
	if x == nil {
		return errors.New("找不到這個工作階段，可能已經結束")
	}
	x.kill()
	return nil
}

// TargetInfo 是提供給管理介面的目標資訊，不含任何機密。
type TargetInfo struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Protocol string `json:"protocol"`
	Recorded bool   `json:"recorded"`
}

// Targets 列出所有目標。
func (s *Server) Targets() []TargetInfo {
	out := []TargetInfo{}
	for _, t := range s.dir.Load().cfgTargets {
		out = append(out, TargetInfo{t.Name, t.Address, t.Protocol, t.Protocol != "tcp" && !t.AllowForward})
	}
	return out
}
