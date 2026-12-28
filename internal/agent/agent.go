// Package agent 是安裝在受保護主機上的偵測程式。它觀察程序、登入、重要檔案、帳號與連線，
// 把可疑的行為回報給 scrubd，並依 scrubd 的要求隔離主機。
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"scrubd/internal/edrproto"
	"scrubd/internal/policy"
)

const (
	reportEvery = 5 * time.Second
	maxBackoff  = 30 * time.Second
	maxQueue    = 5000 // 離線期間最多保留的發現數
	maxRepeat   = 10   // 同一項發現每小時最多回報的次數
)

// sensor 是一個偵測項目。執行到 ctx 結束；提早返回會被記為故障並重新啟動。
type sensor struct {
	name string
	run  func(ctx context.Context, a *Agent) error
}

// Agent 是執行中的代理。
type Agent struct {
	dir     string
	version string
	id      *Identity
	client  *client

	mu      sync.Mutex
	queue   []edrproto.Finding
	remotes []netip.Addr
	results []edrproto.KillResult
	dropped int
	sensors map[string]string
	repeats map[string]*repeat
	watch   []string
	done    map[string]bool // 已處理過的結束程序要求

	state isolation
}

// repeat 計算同一項發現在這一小時內的次數。
type repeat struct {
	since time.Time
	n     int
}

// isolation 是寫入磁碟的隔離狀態，重新開機後會立即恢復隔離。
type isolation struct {
	On     bool           `json:"on"`
	Server netip.AddrPort `json:"server"`
	Allow  []netip.Prefix `json:"allow"`
	Error  string         `json:"-"`
	Active bool           `json:"-"` // 規則確實已套用
}

// New 載入身分與隔離狀態。
func New(dir, version string) (*Agent, error) {
	id, err := LoadIdentity(dir)
	if err != nil {
		return nil, fmt.Errorf("尚未註冊，請先執行 install：%w", err)
	}
	a := &Agent{dir: dir, version: version, id: id, sensors: map[string]string{}, repeats: map[string]*repeat{}, done: map[string]bool{}}
	if a.client, err = newClient(id); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(a.statePath()); err == nil {
		if err := json.Unmarshal(b, &a.state); err != nil {
			slog.Error("隔離狀態檔損壞，等待 scrubd 重新指示", "err", err)
			a.state = isolation{}
		}
	}
	return a, nil
}

// statePath 是隔離狀態檔的位置。
func (a *Agent) statePath() string { return filepath.Join(a.dir, "isolation.json") }

// Run 執行所有偵測項目與回報，直到 ctx 結束。
func (a *Agent) Run(ctx context.Context) error {
	if a.state.On { // 在啟動偵測之前先恢復隔離
		a.applyIsolation(true)
	}
	var wg sync.WaitGroup
	for _, s := range platformSensors() {
		wg.Go(func() { a.supervise(ctx, s) })
	}
	err := a.reportLoop(ctx)
	wg.Wait()
	return err
}

// supervise 執行偵測項目；故障時記錄原因，稍後重新啟動，不影響其他項目。
func (a *Agent) supervise(ctx context.Context, s sensor) {
	wait := time.Second
	for ctx.Err() == nil {
		a.setSensor(s.name, nil)
		began := time.Now()
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("偵測項目發生未預期錯誤", "sensor", s.name, "panic", r, "stack", string(debug.Stack()))
					err = fmt.Errorf("未預期錯誤：%v", r)
				}
			}()
			return s.run(ctx, a)
		}()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("意外結束")
		}
		slog.Warn("偵測項目故障，稍後重試", "sensor", s.name, "err", err)
		a.setSensor(s.name, err)
		if time.Since(began) > time.Minute {
			wait = time.Second
		}
		sleep(ctx, wait)
		wait = min(wait*2, 5*time.Minute)
	}
}

// setSensor 更新偵測項目的狀態。
func (a *Agent) setSensor(name string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sensors[name] = ""
	if err != nil {
		a.sensors[name] = err.Error()
	}
}

// Emit 加入一項發現。相同的發現每小時只回報前幾次，避免排程工作等固定行為洗版。
func (a *Agent) Emit(fs ...edrproto.Finding) {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, f := range fs {
		if f.Time.IsZero() {
			f.Time = now
		}
		f.Count = max(f.Count, 1)
		f.Target, f.Text = clip(f.Target, 300), clip(f.Text, maxCmd+200)
		if f.Rule != edrproto.RuleLoginFail {
			k := f.Rule + "\x00" + f.Target + "\x00" + f.User
			r := a.repeats[k]
			if r == nil || now.Sub(r.since) > time.Hour {
				if len(a.repeats) > 10000 {
					clear(a.repeats)
				}
				r = &repeat{since: now}
				a.repeats[k] = r
			}
			if r.n++; r.n > maxRepeat {
				a.dropped++
				continue
			}
		}
		if len(a.queue) >= maxQueue {
			// 佇列滿時保留較嚴重的發現。
			i := slices.IndexFunc(a.queue, func(x edrproto.Finding) bool { return x.Severity > f.Severity })
			a.dropped++
			if i < 0 {
				continue
			}
			a.queue = slices.Delete(a.queue, i, i+1)
		}
		a.queue = append(a.queue, f)
	}
}

// clip 限制文字長度。
func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// addRemotes 加入要送交比對的連線對象。
func (a *Agent) addRemotes(ps []netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.remotes = append(a.remotes, ps...)
	a.remotes = a.remotes[max(0, len(a.remotes)-10*edrproto.MaxRemotes):]
}

// watched 回傳伺服器指定的監看路徑。
func (a *Agent) watched() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.watch)
}

// reportLoop 定期回報並執行伺服器的要求。
func (a *Agent) reportLoop(ctx context.Context) error {
	wait, failing := reportEvery, false
	for ctx.Err() == nil {
		more, err := a.report(ctx, false)
		switch {
		case ctx.Err() != nil:
		case err != nil:
			if !failing {
				slog.Warn("無法回報 scrubd，會持續重試", "err", err)
			}
			failing, wait = true, min(wait*2, maxBackoff)
		default:
			if failing {
				slog.Info("已恢復與 scrubd 的連線")
			}
			failing, wait = false, reportEvery
			if more { // 還有積壓的發現，立即繼續送
				wait = 100 * time.Millisecond
			}
		}
		sleep(ctx, wait)
	}
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a.report(c, true)
	return nil
}

// report 回報一次。送出失敗時內容會保留到下一次；more 代表還有沒送完的內容。
func (a *Agent) report(ctx context.Context, stopping bool) (more bool, err error) {
	host, _ := os.Hostname()
	if a.state.On && !stopping {
		a.applyIsolation(true) // 確認規則仍在，被其他程式清除時會補回
	}
	a.mu.Lock()
	r := edrproto.Report{Version: a.version, OS: runtime.GOOS, Arch: runtime.GOARCH, System: systemName(), Hostname: host, Stopping: stopping,
		Isolated: a.state.Active, IsolateError: a.state.Error, Sensors: maps.Clone(a.sensors), Dropped: a.dropped,
		Findings: slices.Clone(a.queue[:min(len(a.queue), edrproto.MaxFindings)]), Remotes: slices.Clone(a.remotes[:min(len(a.remotes), edrproto.MaxRemotes)]), Results: slices.Clone(a.results)}
	a.queue, a.remotes = a.queue[len(r.Findings):], a.remotes[len(r.Remotes):]
	a.mu.Unlock()

	var out edrproto.Reply
	err = post(ctx, a.client.http, a.client.base+"/v1/report", r, &out)
	a.mu.Lock()
	var refused httpError
	if errors.As(err, &refused) && refused.code/100 == 4 && refused.code != 429 {
		// 內容本身不被接受，重送也不會成功；捨棄這一批，避免永遠卡住。
		a.dropped += len(r.Findings)
		a.results = a.results[len(r.Results):]
	} else if err != nil {
		a.queue, a.remotes = append(r.Findings, a.queue...), append(r.Remotes, a.remotes...)
	} else {
		a.dropped -= r.Dropped
		a.results = a.results[len(r.Results):]
		a.watch = localPaths(out.Watch)
	}
	more = len(a.queue) > 0
	a.mu.Unlock()
	if err != nil || stopping {
		return false, err
	}
	a.obey(ctx, out)
	return more, nil
}

// obey 讓主機符合伺服器要求的狀態。
func (a *Agent) obey(ctx context.Context, r edrproto.Reply) {
	if r.Isolate != a.state.On || (r.Isolate && !slices.Equal(r.Allow, a.state.Allow)) {
		next := isolation{On: r.Isolate, Allow: r.Allow, Server: a.state.Server}
		if p := a.client.peer.Load(); p != nil {
			next.Server = *p
		}
		a.state = next
		if b, err := json.Marshal(next); err != nil {
			slog.Error("隔離狀態無法編碼", "err", err)
		} else if err := policy.WriteFileAtomic(a.statePath(), b); err != nil {
			slog.Error("隔離狀態無法存檔，重新開機後要等 scrubd 再次指示", "err", err)
		}
		a.applyIsolation(r.Isolate)
	}
	for _, k := range r.Kill {
		if a.done[k.ID] {
			continue
		}
		if len(a.done) > 1000 {
			clear(a.done)
		}
		a.done[k.ID] = true
		res := edrproto.KillResult{ID: k.ID}
		if err := killProcess(k.PID, k.Start); err != nil {
			res.Error = err.Error()
		}
		slog.Warn("依 scrubd 要求結束程序", "pid", k.PID, "error", res.Error)
		a.mu.Lock()
		a.results = append(a.results, res)
		a.mu.Unlock()
	}
	if r.Renew {
		if err := a.renew(ctx); err != nil {
			slog.Warn("憑證換發失敗，稍後重試", "err", err)
		}
	}
}

// applyIsolation 套用或解除隔離，並記錄實際結果。
func (a *Agent) applyIsolation(on bool) {
	was := a.state.Active
	var err error
	if on {
		if !a.state.Server.IsValid() {
			err = errors.New("不知道 scrubd 的位址，無法隔離")
		} else {
			err = isolate(a.state.Server, a.state.Allow)
		}
	} else {
		err = release()
	}
	a.state.Error = ""
	if err != nil {
		a.state.Error = err.Error()
		slog.Error("隔離狀態變更失敗", "isolate", on, "err", err)
	} else {
		a.state.Active = on
	}
	if a.state.Active && a.state.Server.IsValid() {
		server := a.state.Server
		a.client.pin.Store(&server)
	} else {
		a.client.pin.Store(nil)
	}
	if was != a.state.Active {
		slog.Warn("主機隔離狀態變更", "isolated", a.state.Active)
	}
}

// renew 換發憑證；沿用同一把私鑰，因此中途失敗也不會失去身分。
func (a *Agent) renew(ctx context.Context) error {
	var out edrproto.EnrollReply
	if err := post(ctx, a.client.http, a.client.base+"/v1/renew", struct{}{}, &out); err != nil {
		return err
	}
	next := *a.id
	next.Cert = out.Cert
	c, err := newClient(&next)
	if err != nil {
		return err
	}
	if err := next.save(a.dir); err != nil {
		return err
	}
	c.pin.Store(a.client.pin.Load())
	c.peer.Store(a.client.peer.Load())
	a.client.http.CloseIdleConnections()
	a.id, a.client = &next, c
	return nil
}

// Release 在本機強制解除隔離，供 scrubd 無法使用時由系統管理者執行。
func Release(dir string) error {
	err := release()
	if rerr := os.Remove(filepath.Join(dir, "isolation.json")); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		err = errors.Join(err, rerr)
	}
	return err
}

// sleep 等待一段時間，ctx 結束時提早返回。
func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// every 立即執行一次 fn，之後每隔 d 執行，直到 ctx 結束或發生錯誤。
func every(ctx context.Context, d time.Duration, fn func() error) error {
	for ctx.Err() == nil {
		if err := fn(); err != nil {
			return err
		}
		sleep(ctx, d)
	}
	return nil
}

// loginSensor 定期送出合併後的登入失敗；實際的登入紀錄由各平台的偵測項目加入。
func loginSensor(l *Logins) sensor {
	return sensor{"登入彙整", func(ctx context.Context, a *Agent) error {
		return every(ctx, 10*time.Second, func() error { a.Emit(l.Flush(time.Now())...); return nil })
	}}
}

// fileSensor 定期比對重要檔案。
func fileSensor(rules []watchRule) sensor {
	return sensor{"檔案監看", func(ctx context.Context, a *Agent) error {
		f := OpenFiles(filepath.Join(a.dir, "files.json"), runtime.GOOS, rules)
		return every(ctx, 30*time.Second, func() error {
			finds, err := f.Scan(a.watched())
			a.Emit(finds...)
			a.setSensor("檔案監看", err)
			return nil
		})
	}}
}
