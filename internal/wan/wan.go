// Package wan 建立並維持對外線路的連線：固定 IP、DHCP 與 PPPoE。
//
// 這個套件在獨立的服務（scrubd-wan）中執行。撥號與 DHCP 需要收發原始封包的權限，
// 分開之後，面對網頁與訪客流量的主程式不必取得這些權限；主程式更新或重新啟動時，線路也不會中斷。
// 兩邊只透過資料目錄內的檔案溝通：主程式寫入線路設定，這裡寫回連線狀態。
package wan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/policy"
)

// 連線類型。
const (
	TypeSystem = "system" // 沿用作業系統的網路設定，本系統不更動
	TypeStatic = "static"
	TypeDHCP   = "dhcp"
	TypePPPoE  = "pppoe"
)

// MaxID 是線路編號的上限。
const MaxID = 16

// PPPName 是 PPPoE 線路的介面名稱。固定名稱可讓防火牆與選路規則在重撥後繼續有效。
func PPPName(id int) string { return fmt.Sprintf("wan%d", id) }

// Spec 是建立一條連線所需的設定。
type Spec struct {
	ID        int            `json:"id"`
	Type      string         `json:"type"`
	Iface     string         `json:"iface"`
	Parent    string         `json:"parent,omitempty"`
	Addresses []netip.Prefix `json:"addresses,omitempty"`
	Gateway4  netip.Addr     `json:"gateway4,omitzero"`
	Gateway6  netip.Addr     `json:"gateway6,omitzero"`
	User      string         `json:"user,omitempty"`
	Password  string         `json:"password,omitempty"`
}

// checkSecret 檢查帳號密碼。內容會寫進 pppd 的選項檔，因此不接受控制字元。
func checkSecret(what, s string) error {
	if s == "" || len(s) > 200 {
		return fmt.Errorf("請填寫 PPPoE %s", what)
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return fmt.Errorf("PPPoE %s只能使用英文、數字與一般符號", what)
		}
	}
	return nil
}

// Validate 檢查連線設定。介面名稱的格式由呼叫者檢查。
func (s Spec) Validate() error {
	switch s.Type {
	case TypeSystem, TypeDHCP:
		return nil
	case TypePPPoE:
		return errors.Join(checkSecret("帳號", s.User), checkSecret("密碼", s.Password))
	case TypeStatic:
	default:
		return errors.New("連線類型只能是 system、static、dhcp 或 pppoe")
	}
	if len(s.Addresses) == 0 || len(s.Addresses) > 64 {
		return errors.New("固定 IP 請填寫 1 到 64 個位址")
	}
	has := [2]bool{}
	for i, p := range s.Addresses {
		a := p.Addr()
		if !p.IsValid() || a.Zone() != "" || a.Is4In6() || !a.IsGlobalUnicast() || p.Bits() == 0 {
			return fmt.Errorf("位址 %s 不合法，請包含網段長度，例如 203.0.113.10/24", p)
		}
		if a.Is4() && p.Bits() < 31 && a == p.Masked().Addr() {
			return fmt.Errorf("%s 是網段本身，不是主機位址", p)
		}
		if slices.ContainsFunc(s.Addresses[:i], func(q netip.Prefix) bool { return q.Addr() == a }) {
			return fmt.Errorf("位址 %s 重複", a)
		}
		if a.Is4() {
			has[0] = true
		} else {
			has[1] = true
		}
	}
	for i, g := range []netip.Addr{s.Gateway4, s.Gateway6} {
		if has[i] != g.IsValid() {
			return errors.New("固定 IP 的每個 IP 版本都必須同時填寫位址與閘道")
		}
		if slices.ContainsFunc(s.Addresses, func(p netip.Prefix) bool { return p.Addr() == g }) {
			return errors.New("閘道不可與本機位址相同")
		}
	}
	return nil
}

// 連線狀態。
const (
	StateConnecting = "connecting"
	StateUp         = "up"
	StateError      = "error" // 會自動重試
)

// Status 是一條連線目前的狀態。Addresses 與 Iface 同時記錄本服務設定過什麼，
// 重新啟動後才能只移除自己加上的內容。
type Status struct {
	State     string         `json:"state"`
	Error     string         `json:"error,omitempty"`
	Iface     string         `json:"iface"`
	Type      string         `json:"type"`
	Addresses []netip.Prefix `json:"addresses"`
	Gateway   netip.Addr     `json:"gateway,omitzero"`
	DNS       []netip.Addr   `json:"dns,omitempty"` // 對方提供的 DNS，只供參考，不會自動採用
	Since     time.Time      `json:"since"`         // 進入目前狀態的時間
	Expires   time.Time      `json:"expires,omitzero"`
}

// specPath 與 statusPath 是溝通用的檔案位置。
func specPath(dir string, id int) string { return filepath.Join(dir, fmt.Sprintf("line-%d.json", id)) }
func statusPath(dir string, id int) string {
	return filepath.Join(dir, fmt.Sprintf("status-%d.json", id))
}

// Dir 是資料目錄內存放線路檔案的位置。
func Dir(dataDir string) string { return filepath.Join(dataDir, "wan") }

// Publish 由主程式呼叫，更新要維持的連線；不在清單內的連線會被結束。內容沒有改變的線路不會重新連線。
func Publish(dir string, specs []Spec) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	want := map[int][]byte{}
	for _, s := range specs {
		if s.Type == TypeSystem {
			continue
		}
		b, err := json.Marshal(s)
		if err != nil {
			return err
		}
		want[s.ID] = b
	}
	var errs []error
	for id := 1; id <= MaxID; id++ {
		b, ok := want[id]
		if !ok {
			if err := os.Remove(specPath(dir, id)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if old, err := os.ReadFile(specPath(dir, id)); err == nil && string(old) == string(b) {
			continue
		}
		errs = append(errs, policy.WriteFileAtomic(specPath(dir, id), b))
	}
	return errors.Join(errs...)
}

// ReadStatus 讀取一條連線的狀態；沒有資料時回傳 false。
func ReadStatus(dir string, id int) (Status, bool) {
	var s Status
	b, err := os.ReadFile(statusPath(dir, id))
	return s, err == nil && json.Unmarshal(b, &s) == nil
}

// heartbeat 是服務存活的記號檔；主程式據此提醒服務沒有執行。
const heartbeat = "alive"

// Alive 回報連線服務是否正在執行。
func Alive(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, heartbeat))
	return err == nil && time.Since(fi.ModTime()) < 30*time.Second
}

// link 是一條執行中的連線。
type link struct {
	spec   Spec
	raw    string // 設定檔原文，用來判斷是否改變
	dir    string
	last   string // 上次寫入的狀態（不含時間），避免重複寫入磁碟
	since  time.Time
	cancel context.CancelFunc
	done   chan struct{}
	dial   *sync.Mutex // 同一張網卡一次只撥一條
}

// report 寫入目前狀態；沒有改變時不寫入。
func (l *link) report(s Status) {
	s.Iface, s.Type = l.spec.Iface, l.spec.Type
	if s.Addresses == nil {
		s.Addresses = []netip.Prefix{}
	}
	key, _ := json.Marshal(s)
	if string(key) == l.last {
		return
	}
	old := Status{}
	json.Unmarshal([]byte(l.last), &old) // 第一次為空內容，忽略錯誤
	if l.since.IsZero() || old.State != s.State || !slices.Equal(old.Addresses, s.Addresses) {
		l.since = time.Now()
		slog.Info("線路狀態改變", "line", l.spec.ID, "type", s.Type, "state", s.State, "addresses", s.Addresses, "err", s.Error)
	}
	l.last, s.Since = string(key), l.since
	b, _ := json.Marshal(s)
	if err := policy.WriteFileAtomic(statusPath(l.dir, l.spec.ID), b); err != nil {
		slog.Error("無法寫入線路狀態", "line", l.spec.ID, "err", err)
	}
}

// Run 維持所有連線直到 ctx 結束。結束時保留固定 IP 與 DHCP 的位址，服務更新時才不會斷線。
func Run(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	links, dials := map[int]*link{}, map[string]*sync.Mutex{}
	stop := func(id int) {
		links[id].cancel()
		<-links[id].done
		delete(links, id)
	}
	defer func() {
		for _, l := range links { // 先全部通知，再逐一等待
			l.cancel()
		}
		for id := range links {
			stop(id)
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var beat time.Time
	for {
		if time.Since(beat) > 10*time.Second {
			beat = time.Now()
			if err := os.WriteFile(filepath.Join(dir, heartbeat), nil, 0o600); err != nil {
				return fmt.Errorf("無法寫入 %s：%w", dir, err)
			}
			os.Chtimes(filepath.Join(dir, heartbeat), beat, beat)
		}
		for id := 1; id <= MaxID; id++ {
			raw, err := os.ReadFile(specPath(dir, id))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				slog.Error("無法讀取線路設定，沿用目前的連線", "line", id, "err", err)
				continue
			}
			l := links[id]
			if l != nil && l.raw == string(raw) {
				continue
			}
			if l != nil {
				stop(id)
			}
			var s Spec
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &s); err != nil || s.ID != id || s.Validate() != nil {
					slog.Error("線路設定內容不正確，已略過", "line", id, "err", err)
					s = Spec{}
				}
			}
			// 換了介面或位址時，先清掉上次留下的內容；設定相同則保留，避免無謂的中斷。
			if old, ok := ReadStatus(dir, id); ok && !keeps(old, s) {
				cleanup(old, id)
				os.Remove(statusPath(dir, id))
			}
			if s.ID == 0 {
				if len(raw) > 0 { // 記住損壞的內容，避免每秒重複處理
					done := make(chan struct{})
					close(done)
					links[id] = &link{raw: string(raw), cancel: func() {}, done: done}
				}
				continue
			}
			if dials[s.Parent] == nil {
				dials[s.Parent] = &sync.Mutex{}
			}
			links[id] = start(ctx, dir, s, string(raw), dials[s.Parent])
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// keeps 判斷上次設定的位址在新設定下是否仍然適用。
func keeps(old Status, s Spec) bool {
	if old.Iface != s.Iface || old.Type != s.Type {
		return false
	}
	return s.Type != TypeStatic || !slices.ContainsFunc(old.Addresses, func(p netip.Prefix) bool { return !slices.Contains(s.Addresses, p) })
}

// start 開始維持一條連線；發生錯誤時逐次延長等待時間再重試。
func start(ctx context.Context, dir string, s Spec, raw string, dial *sync.Mutex) *link {
	ctx, cancel := context.WithCancel(ctx)
	l := &link{spec: s, raw: raw, dir: dir, cancel: cancel, done: make(chan struct{}), dial: dial}
	run := map[string]func(context.Context) error{TypeStatic: l.static, TypeDHCP: l.dhcp, TypePPPoE: l.pppoe}[s.Type]
	go func() {
		defer close(l.done)
		wait := retryMin
		for ctx.Err() == nil {
			begin := time.Now()
			err := guard(ctx, run)
			if ctx.Err() != nil {
				return
			}
			if time.Since(begin) > 2*time.Minute { // 曾經正常一段時間，重新從最短的間隔開始
				wait = retryMin
			}
			var slow *slowError
			if errors.As(err, &slow) {
				wait = retryMax
			}
			l.report(Status{State: StateError, Error: strings.TrimSpace(err.Error())})
			if l.waitRetry(ctx, wait) {
				wait = retryMin
			} else {
				wait = min(wait*2, retryMax)
			}
		}
	}()
	return l
}

// waitRetry 等待到下一次重試。等待期間網路線重新接上時提早結束並回傳 true，不必等完已延長的間隔。
func (l *link) waitRetry(ctx context.Context, d time.Duration) bool {
	base := l.spec.Iface
	if l.spec.Type == TypePPPoE {
		base = l.spec.Parent
	}
	plugged := carrier(base)
	for end := time.Now().Add(d); time.Now().Before(end) && pause(ctx, 500*time.Millisecond); {
		on := carrier(base)
		if on && !plugged {
			return true
		}
		plugged = on
	}
	return false
}

// 重試間隔的範圍。
const (
	retryMin = 3 * time.Second
	retryMax = 2 * time.Minute
)

// slowError 代表立刻重試也不會成功，例如帳號密碼錯誤；頻繁重試還可能讓帳號被停用。
type slowError struct{ error }

// guard 執行 fn，並把 panic 轉成錯誤，避免一條線路的問題影響其他線路。
func guard(ctx context.Context, fn func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("未預期的錯誤：%v", r)
		}
	}()
	if err = fn(ctx); err == nil {
		err = errors.New("連線意外結束")
	}
	return err
}
