// Package hostctl 負責維護主機本身：自動更新套件與核心、定時重新開機、關閉主機的所有登入，
// 以及主機螢幕上的操作畫面。
//
// 這些工作需要完整的系統權限，因此由獨立的 scrubd-host 服務執行；對外開放連接埠的主程式
// 只能透過本機的 socket 要求固定的幾種動作，不能指定任意指令。
package hostctl

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"scrubd/internal/policy"
)

const (
	// Socket 是 scrubd-host 的通訊位置，只有 root 能連入。
	Socket = "/run/scrubd-host/host.sock"
	// stateDir 存放設定、執行結果與紀錄。
	stateDir = "/var/lib/scrubd-host"

	stateFile   = stateDir + "/state.json"
	resultFile  = stateDir + "/update.json"
	journalFile = stateDir + "/journal.jsonl"
	logFile     = stateDir + "/update.log"

	maxJournal = 1 << 20       // 紀錄檔超過這個大小時只保留後半
	late       = 3 * time.Hour // 錯過時間多久以內仍要補做重新開機
)

// Plan 是定時重新開機的設定。
type Plan struct {
	Mode    string `json:"mode"`    // off、daily、weekly、monthly
	Weekday int    `json:"weekday"` // 0 是星期日
	Day     int    `json:"day"`     // 每月幾號，1 到 28
	Time    string `json:"time"`    // 主機時區的 HH:MM
}

// Settings 是可在管理介面調整的設定。
type Settings struct {
	AutoUpdate bool   `json:"auto_update"`
	UpdateTime string `json:"update_time"`
	Reboot     Plan   `json:"reboot"`
}

// defaults 是第一次啟動時的設定：每天自動更新，定時重新開機由管理者自行開啟。
func defaults() Settings {
	return Settings{AutoUpdate: true, UpdateTime: "03:30", Reboot: Plan{Mode: "off", Day: 1, Time: "04:30"}}
}

// clock 解析 HH:MM。
func clock(s string) (h, m int, err error) {
	t, err := time.Parse("15:04", s)
	if err != nil || len(s) != 5 {
		return 0, 0, fmt.Errorf("時間「%s」的格式應為 04:30", s)
	}
	return t.Hour(), t.Minute(), nil
}

// Validate 檢查設定。
func (s Settings) Validate() error {
	_, _, err := clock(s.UpdateTime)
	_, _, err2 := clock(s.Reboot.Time)
	if err := errors.Join(err, err2); err != nil {
		return err
	}
	switch s.Reboot.Mode {
	case "off", "daily", "weekly", "monthly":
	default:
		return errors.New("定時重新開機的週期不正確")
	}
	if s.Reboot.Weekday < 0 || s.Reboot.Weekday > 6 || s.Reboot.Day < 1 || s.Reboot.Day > 28 {
		return errors.New("星期或日期不正確；每月只能選 1 到 28 日")
	}
	return nil
}

// on 判斷某一天是否要重新開機。
func (p Plan) on(d time.Time) bool {
	return p.Mode == "daily" || p.Mode == "weekly" && int(d.Weekday()) == p.Weekday || p.Mode == "monthly" && d.Day() == p.Day
}

// at 回傳某一天的執行時刻。
func (p Plan) at(d time.Time) time.Time {
	h, m, _ := clock(p.Time)
	return time.Date(d.Year(), d.Month(), d.Day(), h, m, 0, 0, d.Location())
}

// last 回傳不晚於 now 的最近一次執行時刻；沒有啟用時回傳零值。
func (p Plan) last(now time.Time) time.Time {
	for i := range 32 {
		if d := now.AddDate(0, 0, -i); p.on(d) && !p.at(d).After(now) {
			return p.at(d)
		}
	}
	return time.Time{}
}

// next 回傳 now 之後的下一次執行時刻；沒有啟用時回傳零值。
func (p Plan) next(now time.Time) time.Time {
	for i := range 32 {
		if d := now.AddDate(0, 0, i); p.on(d) && p.at(d).After(now) {
			return p.at(d)
		}
	}
	return time.Time{}
}

// Approval 是管理者對「換用新核心」的確認。只對當時看到的那個核心有效。
type Approval struct {
	At     time.Time `json:"at"`
	Kernel string    `json:"kernel"` // 沒有新核心時為空白
	By     string    `json:"by"`
}

// state 是 scrubd-host 保存的狀態。
type state struct {
	Settings   Settings  `json:"settings"`
	Approval   *Approval `json:"approval"`
	LastUpdate time.Time `json:"last_update"` // 最近一次排程更新的時刻，避免重複執行
	LastReboot time.Time `json:"last_reboot"` // 最近一次處理過的重新開機時刻
	Notified   string    `json:"notified"`    // 已提醒過的新核心
	Expect     string    `json:"expect"`      // 重新開機後應該使用的核心
	NetNotice  string    `json:"net_notice"`  // 上一次網路設定沒有保留的原因
}

// loadState 讀取狀態；第一次執行時從現在開始計算排程，不會立刻更新或重新開機。
func loadState() (state, error) {
	now := time.Now()
	fresh := state{Settings: defaults(), LastUpdate: now, LastReboot: now}
	b, err := os.ReadFile(stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return fresh, nil
	}
	if err != nil {
		return fresh, err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return fresh, fmt.Errorf("主機維護的設定檔損壞，已改用預設值：%w", err)
	}
	if err := s.Settings.Validate(); err != nil {
		return fresh, fmt.Errorf("主機維護的設定不正確，已改用預設值：%w", err)
	}
	return s, nil
}

// writeJSON 以不會留下半份檔案的方式寫入 JSON。
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return policy.WriteFileAtomic(path, b)
}

// Entry 是一筆紀錄。主程式會讀走並寫入事件與稽核；主程式沒有執行時，紀錄會留到下次啟動。
type Entry struct {
	ID     int64     `json:"id"` // 遞增
	Time   time.Time `json:"time"`
	Level  string    `json:"level"` // info、warn、alert
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	Text   string    `json:"text"`
}

// record 寫入一筆紀錄。更新程序、操作畫面與 scrubd-host 都會寫，因此用檔案鎖協調。
func record(level, action, actor, format string, args ...any) {
	if err := appendEntry(Entry{Level: level, Action: action, Actor: actor, Text: fmt.Sprintf(format, args...)}); err != nil {
		fmt.Fprintln(os.Stderr, "紀錄無法寫入：", err)
	}
}

// appendEntry 在鎖定下寫入，並在檔案過大時只保留後半。
func appendEntry(e Entry) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(journalFile+".lock", true)
	if err != nil {
		return err
	}
	defer unlock()
	list, err := entries(0)
	if err != nil {
		return err
	}
	e.Time = time.Now()
	e.ID = e.Time.UnixNano()
	if n := len(list); n > 0 && list[n-1].ID >= e.ID { // 系統時間可能倒退
		e.ID = list[n-1].ID + 1
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if fi, err := os.Stat(journalFile); err == nil && fi.Size() > maxJournal {
		var out []byte
		for _, x := range list[len(list)/2:] {
			l, _ := json.Marshal(x)
			out = append(append(out, l...), '\n')
		}
		return policy.WriteFileAtomic(journalFile, append(append(out, b...), '\n'))
	}
	f, err := os.OpenFile(journalFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(b, '\n'))
	return errors.Join(werr, f.Sync(), f.Close())
}

// entries 由舊到新回傳編號大於 after 的紀錄；損壞的行略過。
func entries(after int64) ([]Entry, error) {
	f, err := os.Open(journalFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, maxJournal)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.ID > after {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

// lockFile 取得檔案鎖。wait 為 false 時，已被占用就立刻回傳錯誤。
func lockFile(path string, wait bool) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	how := unix.LOCK_EX
	if !wait {
		how |= unix.LOCK_NB
	}
	if err := unix.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// bootTime 回傳開機時刻。
func bootTime() (time.Time, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, err
	}
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return time.Unix(n, 0), err
		}
	}
	return time.Time{}, errors.New("無法讀取開機時間")
}

// firstExisting 回傳第一個存在的檔案；都不存在時回傳空白。
func firstExisting(paths ...string) string {
	i := slices.IndexFunc(paths, func(p string) bool { _, err := os.Stat(p); return err == nil })
	if i < 0 {
		return ""
	}
	return filepath.Clean(paths[i])
}
