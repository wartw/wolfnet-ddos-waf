package hostctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"scrubd/internal/httpx"
)

// Status 是主機目前的狀態。
type Status struct {
	OS          string    `json:"os"`
	Hostname    string    `json:"hostname"`
	Settings    Settings  `json:"settings"`
	Now         time.Time `json:"now"`  // 主機時間，含時區
	Zone        string    `json:"zone"` // 時區名稱
	Boot        time.Time `json:"boot"`
	NextUpdate  time.Time `json:"next_update"`
	NextReboot  time.Time `json:"next_reboot"`
	Supported   bool      `json:"supported"` // 是否支援自動更新
	Updating    string    `json:"updating"`  // 執行中的更新種類
	Result      *Result   `json:"result"`    // 最近一次更新
	Kernel      string    `json:"kernel"`
	Pending     string    `json:"pending"` // 等待換上的新核心
	Missing     []string  `json:"missing"` // 新核心沒有、但目前使用中的模組
	Fatal       string    `json:"fatal"`   // 不可重新開機的原因
	Stale       []string  `json:"stale"`   // 仍使用舊版程式庫的服務
	RebootAsked bool      `json:"reboot_asked"`
	Approval    *Approval `json:"approval"`
	Locked      time.Time `json:"locked"` // 關閉登入的時間；沒有關閉時為零值
	People      []string  `json:"people"`
	Warnings    []string  `json:"warnings"`
}

// server 是 scrubd-host 服務。
type server struct {
	version string
	bin     string

	mu    sync.Mutex
	st    state
	kern  kernelInfo // 檢查較耗時，因此定期更新
	drift time.Time  // 最近一次檢查登入是否仍關閉

	applying bool // 正在套用或換回網路設定
}

// kernelInfo 是最近一次檢查核心與程式庫的結果。
type kernelInfo struct {
	at      time.Time
	pending string
	missing []string
	fatal   string
	stale   []string
}

// Serve 執行 scrubd-host 直到 ctx 結束。
func Serve(ctx context.Context, version string) error {
	if err := errors.Join(os.MkdirAll(stateDir, 0o700), os.Chmod(stateDir, 0o700)); err != nil {
		return err
	}
	s := &server{version: version}
	var err error
	if s.bin, err = executable(); err != nil {
		return err
	}
	if s.st, err = loadState(); err != nil {
		record("alert", "host.state", "system", "%v", err)
	}
	s.afterBoot()
	s.save()
	// 其他套件的自動更新可能自行重新開機，會跳過核心更新的確認。
	if _, err := os.Stat("/etc/apt/apt.conf.d"); err == nil {
		if err := writeSystem(aptNoReboot, "// "+ownerMark+"\nUnattended-Upgrade::Automatic-Reboot \"false\";\n", 0o644); err != nil {
			slog.Warn("無法停用其他程式的自動重新開機", "err", err)
		}
	}
	if l, _ := loadLock(); l != nil {
		startConsoles()
	}
	os.Remove(Socket)
	ln, err := net.Listen("unix", Socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(Socket, 0o600); err != nil {
		return err
	}
	go func() { // 獨立執行，不受更新與核心檢查影響
		for t := time.NewTicker(2 * time.Second); ; {
			s.watchNet()
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}()
	srv := &http.Server{Handler: s.routes(), ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	go func() {
		for t := time.NewTicker(20 * time.Second); ; {
			s.tick(time.Now())
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// save 保存狀態；呼叫者必須持有鎖，或尚未開始執行。
func (s *server) save() error {
	err := writeJSON(stateFile, s.st)
	if err != nil {
		slog.Error("主機維護的狀態無法存檔", "err", err)
	}
	return err
}

// afterBoot 在重新開機後確認核心是否符合預期。
func (s *server) afterBoot() {
	if s.st.Expect == "" {
		return
	}
	if cur := running(); cur == s.st.Expect {
		record("info", "host.booted", "system", "主機已重新開機，核心 %s", cur)
	} else if boot, err := bootTime(); err == nil && time.Since(boot) < time.Hour {
		record("alert", "host.booted", "system", "重新開機後的核心是 %s，不是預期的 %s", cur, s.st.Expect)
	} else {
		return // 還沒有真的重新開機
	}
	s.st.Expect = ""
}

// updating 回傳執行中的更新種類。
func updating() string {
	for _, k := range []string{"packages", "self"} {
		out, _ := exec.Command("systemctl", "is-active", "scrubd-update@"+k+".service").Output()
		if a := strings.TrimSpace(string(out)); a == "activating" || a == "active" {
			return k
		}
	}
	return ""
}

// startUpdate 啟動更新，不等待完成。
func startUpdate(kind string) error {
	if updating() != "" {
		return errors.New("更新正在執行")
	}
	exec.Command("systemctl", "reset-failed", "scrubd-update@"+kind+".service").Run()
	if out, err := exec.Command("systemctl", "start", "--no-block", "scrubd-update@"+kind+".service").CombinedOutput(); err != nil {
		return fmt.Errorf("無法啟動更新：%s", strings.TrimSpace(string(out)))
	}
	return nil
}

// inspect 重新檢查核心與程式庫；ten 分鐘內的結果直接沿用。
func (s *server) inspect(force bool) kernelInfo {
	s.mu.Lock()
	k := s.kern
	s.mu.Unlock()
	if !force && time.Since(k.at) < 10*time.Minute {
		return k
	}
	k = kernelInfo{at: time.Now(), pending: pendingKernel(), stale: staleUnits()}
	if k.pending != "" {
		k.missing, k.fatal = checkKernel(k.pending)
	}
	s.mu.Lock()
	s.kern = k
	s.mu.Unlock()
	return k
}

// tick 檢查各項排程。
func (s *server) tick(now time.Time) {
	busy := updating()
	s.mu.Lock()
	daily := Plan{Mode: "daily", Time: s.st.Settings.UpdateTime}
	if t := daily.last(now); t.After(s.st.LastUpdate) && busy == "" {
		s.st.LastUpdate = t
		s.save()
		if s.st.Settings.AutoUpdate && manager() != "" {
			if err := startUpdate("packages"); err != nil {
				record("alert", "host.update.failed", "system", "%v", err)
			}
			busy = "packages"
		}
	}
	checkDrift := now.Sub(s.drift) > 5*time.Minute || now.Before(s.drift)
	if checkDrift {
		s.drift = now
	}
	s.mu.Unlock()
	if checkDrift {
		s.repairLock()
	}
	if busy != "" { // 更新途中不可重新開機，也不必檢查還沒安裝完的核心
		s.mu.Lock()
		s.kern.at = time.Time{}
		s.mu.Unlock()
		return
	}
	k := s.inspect(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	if k.pending != s.st.Notified {
		s.st.Notified = k.pending
		s.save()
		if k.pending != "" {
			record("alert", "host.kernel", "system", "新核心 %s 已安裝，請到「系統 → 主機維護」確認後重新開機", kernelVersion(k.pending))
		}
	}
	s.rebootIfDue(now, k)
}

// decision 是排程檢查的結論。
type decision int

const (
	wait     decision = iota // 還沒到時間
	skip                     // 這次不執行
	hold                     // 會換上新核心，需要先確認
	mismatch                 // 確認之後核心又變了
	reboot                   // 重新開機
)

// decide 判斷現在是否應該重新開機。boot 是開機時刻，pending 是等待換上的核心。
func (st *state) decide(now, boot time.Time, pending string) decision {
	if a := st.Approval; a != nil && !now.Before(a.At) {
		switch {
		case a.Kernel != pending:
			return mismatch
		case now.Sub(a.At) > late:
			return skip
		}
		return reboot
	}
	t := st.Settings.Reboot.last(now)
	if t.IsZero() || !t.After(st.LastReboot) {
		return wait
	}
	// 剛開機不久，或主機在排定時間沒有運作，都不補做。
	if now.Sub(t) > late || now.Sub(boot) < time.Hour {
		return skip
	}
	if pending != "" {
		return hold
	}
	return reboot
}

// rebootIfDue 依排程與確認結果重新開機；呼叫者必須持有鎖。
func (s *server) rebootIfDue(now time.Time, k kernelInfo) {
	boot, err := bootTime()
	if err != nil {
		return
	}
	d := s.st.decide(now, boot, k.pending)
	if d == wait {
		return
	}
	if d == reboot || d == mismatch { // 動手之前重新確認，不使用先前的檢查結果
		k.pending, k.fatal = pendingKernel(), ""
		if k.pending != "" {
			_, k.fatal = checkKernel(k.pending)
		}
		d = s.st.decide(now, boot, k.pending)
	}
	a := s.st.Approval
	if a != nil && !now.Before(a.At) {
		s.st.Approval = nil
	}
	if t := s.st.Settings.Reboot.last(now); !t.IsZero() {
		s.st.LastReboot = t
	}
	if d == reboot && k.fatal != "" {
		s.save()
		record("alert", "host.reboot.failed", "system", "已取消重新開機：%s", k.fatal)
		return
	}
	switch d {
	case hold:
		record("alert", "host.reboot.held", "system", "定時重新開機已暫停：會換上新核心 %s，請先到「系統 → 主機維護」確認", kernelVersion(k.pending))
	case mismatch:
		record("alert", "host.reboot.held", "system", "已取消重新開機：確認之後核心又有變更，請重新確認")
	case skip:
		if a != nil && s.st.Approval == nil {
			record("warn", "host.reboot.held", "system", "已取消重新開機：錯過預定時間")
		}
	case reboot:
		s.st.Expect = running()
		if k.pending != "" {
			s.st.Expect = kernelVersion(k.pending)
		}
		by := "system"
		if a != nil {
			by = a.By
		}
		record("warn", "host.reboot", by, "主機重新開機，核心 %s", s.st.Expect)
		if s.save() != nil { // 存不進去就會在開機後重複執行
			record("alert", "host.reboot.failed", "system", "已取消重新開機：狀態無法存檔")
			return
		}
		if out, err := exec.Command("systemctl", "reboot").CombinedOutput(); err != nil {
			record("alert", "host.reboot.failed", "system", "無法重新開機：%s", strings.TrimSpace(string(out)))
		}
		return
	}
	s.save()
}

// repairLock 確認登入仍然關閉；套件更新或人為變更造成的開放會立刻補回並告警。
func (s *server) repairLock() {
	unlock, err := lockFile(lockDir+"/.lock", false)
	if err != nil {
		return
	}
	defer unlock()
	l, err := loadLock()
	if err != nil {
		record("alert", "host.lock.failed", "system", "%v", err)
		return
	}
	if l == nil {
		return
	}
	changed, err := applyLock(l, io.Discard)
	if len(changed) > 0 {
		err = errors.Join(err, writeJSON(lockPath, l), exec.Command("systemctl", "daemon-reload").Run())
		record("alert", "host.lock.repaired", "system", "發現登入被重新開放，已再次關閉：%s", strings.Join(changed, "、"))
		closeSessions()
	}
	if err != nil {
		record("alert", "host.lock.failed", "system", "無法確認登入已關閉：%v", err)
	}
}

// warnings 找出會跳過本系統確認流程的其他設定。
func warnings() []string {
	out := []string{}
	if b, err := os.ReadFile("/etc/dnf/automatic.conf"); err == nil {
		for l := range strings.Lines(string(b)) {
			k, v, _ := strings.Cut(strings.ReplaceAll(l, " ", ""), "=")
			if k == "reboot" && strings.TrimSpace(v) != "never" {
				out = append(out, "dnf-automatic 設定為自動重新開機，會跳過核心更新的確認")
			}
		}
	}
	if manager() == "" {
		out = append(out, "這個發行版不支援自動更新")
	}
	return out
}

// osName 回傳作業系統名稱。
func osName() string {
	b, _ := os.ReadFile("/etc/os-release")
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return "Linux"
}

// status 整理目前狀態。
func (s *server) status() Status {
	now := time.Now()
	k := s.inspect(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, _ := now.Zone()
	x := Status{OS: osName(), Settings: s.st.Settings, Now: now, Zone: zone, Supported: manager() != "", Updating: updating(), Kernel: running(),
		Pending: k.pending, Missing: k.missing, Fatal: k.fatal, Stale: k.stale, Approval: s.st.Approval, People: People(), Warnings: warnings()}
	x.Hostname, _ = os.Hostname()
	x.Boot, _ = bootTime()
	x.RebootAsked = firstExisting("/run/reboot-required") != ""
	if x.Settings.AutoUpdate && x.Supported {
		x.NextUpdate = Plan{Mode: "daily", Time: x.Settings.UpdateTime}.next(now)
	}
	x.NextReboot = x.Settings.Reboot.next(now)
	if b, err := os.ReadFile(resultFile); err == nil {
		r := new(Result)
		if json.Unmarshal(b, r) == nil {
			if r.End.IsZero() && x.Updating == "" {
				r.Error, r.End = "更新中途被中斷", r.Start
			}
			x.Result = r
		}
	}
	if l, err := loadLock(); err != nil {
		x.Warnings = append(x.Warnings, err.Error())
	} else if l != nil {
		x.Locked = l.Since
	}
	return x
}

// routes 建立固定的幾種動作。連入者只有本機的 root，也就是主程式與主機操作畫面。
func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, fn func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			v, err := fn(r)
			if err != nil {
				httpx.WriteError(w, httpx.Bad(err))
				return
			}
			httpx.WriteJSON(w, http.StatusOK, v)
		})
	}
	done := map[string]bool{"ok": true}
	s.configRoutes(handle)
	handle("GET /status", func(*http.Request) (any, error) { return s.status(), nil })
	handle("GET /journal", func(r *http.Request) (any, error) {
		var after int64
		fmt.Sscan(r.URL.Query().Get("after"), &after)
		return entries(after)
	})
	handle("GET /log", func(*http.Request) (any, error) {
		b, err := os.ReadFile(logFile)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if n := len(b) - 128<<10; n > 0 {
			b = b[n:]
		}
		return map[string]string{"text": strings.ToValidUTF8(string(b), "")}, err
	})
	handle("POST /settings", func(r *http.Request) (any, error) {
		var in Settings
		if err := errors.Join(httpx.Decode(r, &in), in.Validate()); err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		now := time.Now()
		// 改成今天較早的時間時，從下一次開始計算，不立刻執行。
		s.st.Settings, s.st.LastUpdate, s.st.LastReboot = in, now, now
		return done, s.save()
	})
	handle("POST /update/{kind}", func(r *http.Request) (any, error) {
		k := r.PathValue("kind")
		if k != "packages" && k != "self" {
			return nil, errors.New("更新種類不正確")
		}
		return done, startUpdate(k)
	})
	handle("POST /reboot", func(r *http.Request) (any, error) { return done, s.approve(r) })
	handle("POST /reboot/cancel", func(*http.Request) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.st.Approval = nil
		return done, s.save()
	})
	handle("POST /lock", func(r *http.Request) (any, error) {
		var in struct {
			By string `json:"by"`
		}
		if err := httpx.Decode(r, &in); err != nil {
			return nil, err
		}
		code, err := LockHost(false, in.By, io.Discard)
		if err != nil {
			return nil, err
		}
		time.AfterFunc(5*time.Second, closeSessions) // 先讓畫面顯示救援碼
		return map[string]string{"code": code}, nil
	})
	handle("POST /code", func(*http.Request) (any, error) {
		code, err := renewRescue()
		return map[string]string{"code": code}, err
	})
	return mux
}

// approve 記錄管理者的確認。必須指明看到的核心，內容不同就拒絕，避免確認到另一個核心。
func (s *server) approve(r *http.Request) error {
	var in struct {
		Approval
		Force bool `json:"force"` // 已知道新核心缺少部分模組
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if updating() != "" {
		return errors.New("更新正在執行，請等更新完成")
	}
	k := s.inspect(true)
	now := time.Now()
	switch {
	case in.Kernel != k.pending:
		return errors.New("核心狀態已經改變，請重新整理後再確認")
	case k.fatal != "":
		return errors.New(k.fatal)
	case len(k.missing) > 0 && !in.Force:
		return errors.New("新核心缺少使用中的模組：" + strings.Join(k.missing, "、"))
	case in.At.After(now.AddDate(0, 0, 31)):
		return errors.New("時間不可超過 31 天")
	}
	if in.At.Before(now) {
		in.At = now.Add(5 * time.Second) // 立刻執行，但先讓畫面收到回應
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Approval = &in.Approval
	if err := s.save(); err != nil {
		return err
	}
	if in.At.Sub(now) < 10*time.Second {
		time.AfterFunc(6*time.Second, func() { s.tick(time.Now()) })
	}
	return nil
}

// renewRescue 產生新的救援碼，舊的立刻失效。
func renewRescue() (string, error) {
	if l, err := loadLock(); err == nil && l == nil {
		return "", errors.New("主機還沒有關閉登入")
	}
	unlock, err := lockFile(lockDir+"/.lock", true)
	if err != nil {
		return "", err
	}
	defer unlock()
	l, err := loadLock()
	if err != nil {
		return "", err
	}
	if l == nil {
		return "", errors.New("主機還沒有關閉登入")
	}
	code, hash, err := newRescue()
	if err != nil {
		return "", err
	}
	l.Rescue = hash
	return code, writeJSON(lockPath, l)
}

// Installed 判斷這台主機是否裝有 scrubd-host 服務。
func Installed() bool {
	_, err := os.Stat(filepath.Join(unitDir, "scrubd-host.service"))
	return err == nil
}
