// Package adguard 管理本系統附帶的 AdGuard Home：下載、設定、啟動、更新，失敗時退回舊版。
//
// 它由獨立的 scrubd-dns 服務執行，使用沒有特權的帳號，主程式重新啟動時不必重新載入名單。
// AdGuard Home 是另外執行的程式，本系統只透過它的 API 操作。主程式經由本機的通訊端下達指令。
package adguard

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	binName = "AdGuardHome"
	// StateDir、Socket 與 Bundled 的位置由 systemd 單元與安裝檔決定。
	StateDir = "/var/lib/scrubd-dns"
	Socket   = "/run/scrubd-dns/control.sock"
	Bundled  = "/usr/lib/scrubd/adguard"

	checkEvery = 24 * time.Hour
	retryEvery = time.Hour // 檢查失敗後重試的間隔
	// settle 是發現新版後等待的時間；有問題的版本通常很快就會被撤回或修正。
	settle  = 24 * time.Hour
	startup = 40 * time.Second // 啟動後必須在這段時間內能回答查詢
	stopFor = 10 * time.Second
)

// 目前的階段。
const (
	Off      = "off"
	Fetching = "downloading"
	Starting = "starting"
	Running  = "running"
	Updating = "updating"
	Failed   = "failed"
)

// Result 是最近一次換版的結果。
type Result struct {
	Time  time.Time `json:"time"`
	From  string    `json:"from"`
	To    string    `json:"to"`
	Error string    `json:"error"` // 空白代表成功
}

// saved 是存在磁碟的狀態。
type saved struct {
	Enabled    bool      `json:"enabled"`
	AutoUpdate bool      `json:"auto_update"`
	Listen     []string  `json:"listen"`
	Version    string    `json:"version"`
	Password   string    `json:"password"`
	Latest     string    `json:"latest"`
	Seen       time.Time `json:"seen"` // 第一次看到 Latest 的時間
	Checked    time.Time `json:"checked"`
	Next       time.Time `json:"next"` // 下次檢查更新的時間
	Bad        string    `json:"bad"`  // 換版失敗的版本，不再自動嘗試
	Last       *Result   `json:"last"`
}

// State 是提供給主程式的狀態。
type State struct {
	saved
	Phase string `json:"phase"`
	Error string `json:"error"` // 目前的問題
	Check string `json:"check"` // 最近一次檢查更新的錯誤
	URL   string `json:"url"`   // AdGuard Home 的 API 位址；沒有執行時空白
}

// Change 是主程式要求的變更；nil 代表不變。
type Change struct {
	Enabled    *bool     `json:"enabled,omitempty"`
	AutoUpdate *bool     `json:"auto_update,omitempty"`
	Listen     *[]string `json:"listen,omitempty"`
	Update     bool      `json:"update,omitempty"` // 立即檢查並更新
}

// Options 是服務的執行環境；測試時可以替換。
type Options struct {
	Dir, Socket, Bundled string
	Port                 int
	UID                  int // 允許下達指令的使用者
	Sources              []source
	Client               *http.Client
	Now                  func() time.Time
}

// Server 管理 AdGuard Home 的整個生命週期。所有動作都在 Run 的 goroutine 依序執行。
type Server struct {
	o    Options
	wake chan struct{}

	mu    sync.Mutex // 保護以下欄位
	st    State
	force bool // 使用者要求立即更新
}

// Run 執行服務直到 ctx 結束。
func Run(ctx context.Context, o Options) error {
	if o.Sources == nil {
		o.Sources = sources()
	}
	if o.Client == nil {
		o.Client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second}}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &Server{o: o, wake: make(chan struct{}, 1), st: State{Phase: Off, saved: saved{AutoUpdate: true, Listen: []string{}}}}
	if err := s.load(); err != nil {
		return err
	}
	l, err := listen(o.Socket)
	if err != nil {
		return err
	}
	h := &http.Server{Handler: s.routes(), ConnContext: peer, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go h.Serve(l)
	defer h.Close()
	return s.loop(ctx)
}

// load 讀取狀態檔；第一次執行時產生密碼。
func (s *Server) load() error {
	for _, d := range []string{"bin", "work"} {
		if err := os.MkdirAll(filepath.Join(s.o.Dir, d), 0o700); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(filepath.Join(s.o.Dir, "state.json"))
	if err == nil {
		if err := json.Unmarshal(b, &s.st.saved); err != nil {
			return fmt.Errorf("狀態檔損壞：%w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if s.st.Password == "" {
		raw := make([]byte, 32)
		rand.Read(raw)
		s.st.Password = base64.RawURLEncoding.EncodeToString(raw)
	}
	return s.save()
}

// save 寫入狀態檔。呼叫時不可持有 mu 以外的鎖。
func (s *Server) save() error {
	b, err := json.MarshalIndent(s.st.saved, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(s.o.Dir, "state.json"), b)
}

// update 修改狀態並存檔。
func (s *Server) update(f func(*State)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.st)
	if err := s.save(); err != nil {
		slog.Error("無法儲存狀態", "err", err)
	}
}

// state 回傳目前狀態的副本。
func (s *Server) state() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Listen = slices.Clone(st.Listen)
	return st
}

// kick 要求主迴圈立即處理。
func (s *Server) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// child 是執行中的 AdGuard Home。
type child struct {
	cmd  *exec.Cmd
	done chan struct{} // 結束時關閉
	url  string
	key  string // 啟動時的版本與監聽位址，用來判斷是否需要重新啟動
}

// key 是需要重新啟動才會生效的設定。
func (st State) key() string { return st.Version + " " + strings.Join(st.Listen, ",") }

// loop 讓實際狀態與要求一致。
func (s *Server) loop(ctx context.Context) error {
	var c *child
	defer func() { c.stop() }()
	backoff, failed := time.Second, time.Time{}
	for {
		st := s.state()
		wait := time.Minute
		switch {
		case !st.Enabled:
			c.stop()
			c = nil
			backoff = time.Second
			s.set(Off, "", "")
		case c.alive() && c.key == st.key():
			backoff = time.Second
			c = s.maintain(ctx, c)
		case time.Since(failed) < backoff: // 剛失敗過，等待後再試
			wait = backoff - time.Since(failed)
		default:
			c.stop()
			var err error
			if c, err = s.bringUp(ctx); err != nil && ctx.Err() == nil {
				slog.Error("AdGuard Home 無法啟動", "err", err)
				s.set(Failed, err.Error(), "")
				failed, backoff = time.Now(), min(backoff*2, 5*time.Minute)
				wait = backoff
			}
		}
		var exited chan struct{}
		if c != nil {
			exited = c.done
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-s.wake:
			failed = time.Time{} // 使用者有動作，不必等待
		case <-exited:
			if s.state().Phase == Running {
				s.set(Failed, "AdGuard Home 意外結束，正在重新啟動", "")
			}
			c, failed = nil, time.Now()
		case <-t.C:
		}
		t.Stop()
	}
}

// set 更新階段。
func (s *Server) set(phase, problem, url string) {
	s.mu.Lock()
	s.st.Phase, s.st.Error, s.st.URL = phase, problem, url
	s.mu.Unlock()
}

// bin 回傳指定版本的執行檔位置。
func (s *Server) bin(version string) string { return filepath.Join(s.o.Dir, "bin", version, binName) }

// configFile 是 AdGuard Home 的設定檔位置。
func (s *Server) configFile() string { return filepath.Join(s.o.Dir, "work", "AdGuardHome.yaml") }

// bringUp 確認已經安裝並啟動。
func (s *Server) bringUp(ctx context.Context) (*child, error) {
	st := s.state()
	if _, err := os.Stat(s.bin(st.Version)); st.Version == "" || err != nil {
		s.set(Fetching, "", "")
		v, err := s.install(ctx, "")
		if err != nil {
			return nil, fmt.Errorf("無法取得 AdGuard Home：%w", err)
		}
		s.update(func(x *State) { x.Version = v })
	}
	s.set(Starting, "", "")
	c, err := s.start(ctx)
	if err != nil {
		return nil, err
	}
	s.set(Running, "", c.url)
	return c, nil
}

// install 取得並檢查指定版本，回傳版本號。version 空白時優先使用安裝檔附帶的版本，沒有才下載最新版。
func (s *Server) install(ctx context.Context, version string) (string, error) {
	tmp, err := os.MkdirTemp(filepath.Join(s.o.Dir, "bin"), ".new-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	var archive []byte
	if version == "" {
		archive, _ = os.ReadFile(filepath.Join(s.o.Bundled, archiveName())) // 沒有附帶是正常情況
	}
	if archive == nil {
		if version == "" {
			if version, err = latest(ctx, s.o.Client, s.o.Sources); err != nil {
				return "", err
			}
		}
		if archive, err = download(ctx, s.o.Client, s.o.Sources, version); err != nil {
			return "", err
		}
	}
	if err := extract(archive, tmp); err != nil {
		return "", err
	}
	out, err := s.command(ctx, filepath.Join(tmp, binName), "--version").Output()
	if err != nil {
		return "", fmt.Errorf("新版無法在這台主機執行：%w", err)
	}
	f := strings.Fields(string(out))
	got := ""
	if len(f) > 0 {
		got = f[len(f)-1]
	}
	if !versionRE.MatchString(got) || (version != "" && got != version) {
		return "", fmt.Errorf("執行檔的版本是 %q，與預期的 %q 不同", got, version)
	}
	dir := filepath.Dir(s.bin(got))
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	return got, os.Rename(tmp, dir)
}

// command 建立子程序；本服務結束時一併結束，環境變數只保留必要的部分。
func (s *Server) command(ctx context.Context, bin string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, bin, args...)
	c.Dir = filepath.Join(s.o.Dir, "work")
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + c.Dir}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "TZ"} {
		if v := os.Getenv(k); v != "" {
			c.Env = append(c.Env, k+"="+v)
		}
	}
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return c
}

// start 以目前的版本與設定啟動 AdGuard Home，並等到它真的能回答查詢。
func (s *Server) start(ctx context.Context) (*child, error) {
	st := s.state()
	web, err := freeAddr()
	if err != nil {
		return nil, err
	}
	if err := prepare(s.configFile(), web, st.Password, st.Listen, s.o.Port); err != nil {
		return nil, fmt.Errorf("設定檔：%w", err)
	}
	work := filepath.Join(s.o.Dir, "work")
	c := &child{cmd: s.command(context.WithoutCancel(ctx), s.bin(st.Version), "--no-check-update", "--no-permcheck", "-w", work, "-c", s.configFile()),
		done: make(chan struct{}), url: "http://" + web, key: st.key()}
	tail := &lastLines{}
	c.cmd.Stdout, c.cmd.Stderr = tail, tail
	if err := c.launch(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(startup)
	for {
		if err = healthy(ctx, c.url, st.Password, s.o.Port); err == nil {
			tail.quiet()
			return c, nil
		}
		select {
		case <-c.done:
			return nil, fmt.Errorf("啟動後立即結束：%s", tail)
		case <-ctx.Done():
			c.stop()
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			c.stop()
			return nil, fmt.Errorf("啟動逾時：%w；%s", err, tail)
		}
	}
}

// launch 啟動子程序。Pdeathsig 綁定建立它的執行緒，所以由固定的執行緒負責啟動與等待。
func (c *child) launch() error {
	started := make(chan error, 1)
	go func() {
		lockThread()
		err := c.cmd.Start()
		started <- err
		if err == nil {
			c.cmd.Wait() // 結束原因已寫入輸出
			close(c.done)
		}
	}()
	return <-started
}

// alive 回報是否仍在執行。
func (c *child) alive() bool {
	if c == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// stop 要求結束；逾時就強制結束。
func (c *child) stop() {
	if !c.alive() {
		return
	}
	c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(stopFor):
		c.cmd.Process.Kill()
		<-c.done
	}
}

// due 判斷現在是否該自動更新：新版已推出一段時間、沒有失敗過，而且是使用量最低的凌晨。
func (st State) due(now time.Time) bool {
	return st.AutoUpdate && st.Latest != st.Bad && now.Sub(st.Seen) >= settle && now.Hour() >= 3 && now.Hour() < 5
}

// maintain 檢查更新，並在適當的時間換版。回傳目前執行中的程序，可能為 nil。
func (s *Server) maintain(ctx context.Context, c *child) *child {
	st, now := s.state(), s.o.Now()
	s.mu.Lock()
	force := s.force
	s.force = false
	s.mu.Unlock()
	if force || !now.Before(st.Next) {
		v, err := latest(ctx, s.o.Client, s.o.Sources)
		if ctx.Err() != nil {
			return c
		}
		s.update(func(x *State) {
			x.Checked, x.Next, x.Check = now, now.Add(checkEvery), ""
			if err != nil {
				x.Next, x.Check = now.Add(retryEvery), err.Error()
			} else if v != x.Latest {
				x.Latest, x.Seen = v, now
			}
		})
		if err != nil {
			slog.Warn("無法檢查 AdGuard Home 的新版本", "err", err)
		}
		st = s.state()
		if force && err != nil {
			return c
		}
	}
	if !newer(st.Latest, st.Version) || !(force || st.due(now)) {
		return c
	}
	return s.upgrade(ctx, c, st.Latest)
}

// upgrade 換成新版；新版不能正常回答查詢時，退回舊版與舊的設定檔。
func (s *Server) upgrade(ctx context.Context, c *child, to string) *child {
	from := s.state().Version
	slog.Info("更新 AdGuard Home", "from", from, "to", to)
	s.set(Updating, "", c.url)
	finish := func(problem string) {
		s.update(func(x *State) {
			x.Last = &Result{Time: s.o.Now(), From: from, To: to, Error: problem}
			if problem != "" {
				x.Bad = to
			}
		})
	}
	if _, err := s.install(ctx, to); err != nil { // 舊版仍在執行，不受影響
		if ctx.Err() == nil {
			slog.Error("無法取得新版", "err", err)
			s.update(func(x *State) { x.Last = &Result{Time: s.o.Now(), From: from, To: to, Error: err.Error()} })
			s.update(func(x *State) { x.Seen = s.o.Now() }) // 下載失敗多半是暫時的，隔天再試
		}
		s.set(Running, "", c.url)
		return c
	}
	c.stop()
	old, err := os.ReadFile(s.configFile()) // 新版會改寫設定檔的格式，舊版看不懂，必須先備份
	if err == nil {
		err = writeFile(filepath.Join(s.o.Dir, "config-"+from+".yaml"), old)
	}
	if err == nil {
		s.update(func(x *State) { x.Version = to })
		if c, err = s.start(ctx); err == nil {
			finish("")
			s.set(Running, "", c.url)
			s.prune(from, to)
			return c
		}
	}
	if ctx.Err() != nil { // 服務正在停止；還沒確認新版可用，下次從舊版開始
		s.update(func(x *State) { x.Version = from })
		s.restore(old)
		return nil
	}
	slog.Error("新版無法正常執行，退回舊版", "err", err)
	problem := err.Error()
	s.update(func(x *State) { x.Version = from })
	s.restore(old)
	if c, err = s.start(ctx); err != nil {
		finish(problem + "；退回 " + from + " 也失敗，將繼續重試：" + err.Error())
		s.set(Failed, err.Error(), "")
		return nil
	}
	finish(problem)
	s.set(Running, "", c.url)
	return c
}

// restore 還原設定檔。
func (s *Server) restore(old []byte) {
	if old == nil {
		return
	}
	if err := writeFile(s.configFile(), old); err != nil {
		slog.Error("無法還原設定檔", "err", err)
	}
}

// prune 只保留目前與前一個版本。
func (s *Server) prune(keep ...string) {
	es, _ := os.ReadDir(filepath.Join(s.o.Dir, "bin")) // 讀不到時下次再清
	for _, e := range es {
		if !slices.Contains(keep, e.Name()) {
			os.RemoveAll(filepath.Join(s.o.Dir, "bin", e.Name()))
		}
	}
	cs, _ := filepath.Glob(filepath.Join(s.o.Dir, "config-*.yaml"))
	for _, f := range cs {
		if v := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "config-"), ".yaml"); !slices.Contains(keep, v) {
			os.Remove(f)
		}
	}
}

// apply 檢查並記下主程式的要求。
func (s *Server) apply(c Change) error {
	if c.Listen != nil {
		if len(*c.Listen) > 256 {
			return errors.New("監聽位址過多")
		}
		for _, a := range *c.Listen {
			if ip, err := netip.ParseAddr(a); err != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
				return fmt.Errorf("監聽位址 %q 不正確", a)
			}
		}
	}
	s.update(func(x *State) {
		if c.Enabled != nil {
			x.Enabled = *c.Enabled
		}
		if c.AutoUpdate != nil {
			x.AutoUpdate = *c.AutoUpdate
		}
		if c.Listen != nil {
			x.Listen = *c.Listen
		}
		if c.Update {
			s.force, x.Bad = true, ""
		}
	})
	s.kick()
	return nil
}

// freeAddr 找一個沒有使用的本機連接埠給 AdGuard Home 的管理介面。
func freeAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}
