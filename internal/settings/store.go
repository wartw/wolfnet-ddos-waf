// Package settings 讓管理介面可以修改設定檔的所有內容，不必登入主機。
//
// 安全原則：
//   - 只有 Schema 列出的欄位可以修改，其餘一律拒絕。
//   - 機密只能寫入，不能讀回；檔案只接受上傳內容，不接受主機上的路徑。
//   - 新設定先通過完整驗證才會寫入。需要重新啟動的設定若無法啟動，或在期限內沒有確認，會自動換回原本的設定。
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"scrubd/internal/config"
	"scrubd/internal/policy"
)

const (
	confirmTime = 5 * time.Minute // 重新啟動後必須重新登入，因此比防火牆規則的確認時間長
	readyTime   = 8 * time.Second // 持續執行這麼久才算啟動成功
)

// ErrRestart 代表服務應該結束，由系統服務重新啟動以套用新設定。
var ErrRestart = errors.New("套用新設定，重新啟動服務")

// pending 是已寫入、還沒確定保留的設定。它存放在設定檔旁邊，重新啟動後才知道該不該復原。
type pending struct {
	By       string    `json:"by"`
	Items    []string  `json:"items"` // 改變的項目名稱
	Confirm  bool      `json:"confirm"`
	Deadline time.Time `json:"deadline"`
	Tries    int       `json:"tries"` // 已經嘗試啟動幾次
	Ready    bool      `json:"ready"` // 曾經成功啟動
}

// Notice 是自動復原的說明，顯示到管理員關閉為止。
type Notice struct {
	Time   time.Time `json:"time"`
	Items  []string  `json:"items"`
	Reason string    `json:"reason"`
	Told   bool      `json:"told"` // 已寫入事件與稽核
}

// Change 是一項改變，供確認畫面與稽核使用。
type Change struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// Plan 說明一次修改的內容與影響。
type Plan struct {
	Changes []Change  `json:"changes"`
	Restart bool      `json:"restart"` // 需要重新啟動服務
	Confirm bool      `json:"confirm"` // 重新啟動後必須確認
	Listen  string    `json:"listen"`  // 管理介面的新位址；沒有改變時為空
	TOTP    []NewTOTP `json:"totp,omitempty"`
	reauth  bool
}

// State 是目前的確認狀態。
type State struct {
	Pending  bool      `json:"pending"`
	Deadline time.Time `json:"deadline"`
	Items    []string  `json:"items"`
	Notice   *Notice   `json:"notice"`
}

// live 是可以在執行中套用的設定。
type live struct {
	prefix string
	apply  func(*config.Config) error
}

// Store 管理設定檔。
type Store struct {
	path    string
	mu      sync.Mutex
	pend    *pending
	notice  *Notice
	live    []live
	restart chan struct{}
	wake    chan struct{}
}

// Open 開啟設定檔。必須在讀取設定之前呼叫：上一次的新設定若沒有成功啟動，或逾時沒有確認，會先換回原本的內容。
func Open(path string) (*Store, error) {
	s := &Store{path: path, restart: make(chan struct{}, 1), wake: make(chan struct{}, 1)}
	readJSON(s.file("notice"), &s.notice)
	readJSON(s.file("pending"), &s.pend)
	p := s.pend
	switch {
	case p == nil:
		return s, nil
	case !p.Ready && p.Tries > 0:
		return s, s.restoreLocked("使用新設定時服務無法正常啟動")
	case p.Confirm && time.Now().After(p.Deadline):
		return s, s.restoreLocked("沒有在期限內確認")
	}
	p.Tries++
	return s, s.save()
}

// file 回傳放在設定檔旁邊的檔案。
func (s *Store) file(kind string) string { return s.path + "." + kind }

// uploads 是上傳檔案的目錄。
func (s *Store) uploads() string { return filepath.Join(filepath.Dir(s.path), "files") }

// readJSON 讀取檔案；不存在或損壞時維持零值。
func readJSON(path string, v any) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if err := json.Unmarshal(b, v); err != nil {
		slog.Error("無法讀取設定狀態", "path", path, "err", err)
	}
}

// writeJSON 寫入檔案。
func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return policy.WriteFileAtomic(path, b)
}

// save 保存等待確認的狀態。
func (s *Store) save() error { return writeJSON(s.file("pending"), s.pend) }

// restoreLocked 換回原本的設定檔，並留下說明。
func (s *Store) restoreLocked(reason string) error {
	b, err := os.ReadFile(s.file("prev"))
	if err != nil {
		return fmt.Errorf("無法復原設定：%w", err)
	}
	if err := policy.WriteFileAtomic(s.path, b); err != nil {
		return fmt.Errorf("無法復原設定：%w", err)
	}
	s.notice = &Notice{Time: time.Now(), Items: s.pend.Items, Reason: reason}
	err = writeJSON(s.file("notice"), s.notice)
	return errors.Join(err, s.commitLocked())
}

// commitLocked 結束等待狀態，並清除不再使用的檔案。
func (s *Store) commitLocked() error {
	// 先刪除狀態檔：中途斷電時最多留下沒有作用的備份，不會誤把舊設定換回來。
	if err := os.Remove(s.file("pending")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.pend = nil
	os.Remove(s.file("prev"))
	s.clean()
	return nil
}

// Keep 保留 path 目前的內容，取消等待中的自動復原。只能在服務沒有執行時呼叫，供主機操作畫面使用。
func Keep(path string) error { return (&Store{path: path}).commitLocked() }

// uploadRE 是本系統產生的檔名；其他檔案不會被清除。
var uploadRE = regexp.MustCompile(`^[0-9a-f]{24}\.(txt|crt|key)$`)

// clean 刪除設定檔不再使用的上傳檔案，舊的金鑰與密碼不會留在磁碟上。
func (s *Store) clean() {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	es, _ := os.ReadDir(s.uploads())
	for _, e := range es {
		if uploadRE.MatchString(e.Name()) && !strings.Contains(string(b), e.Name()) {
			os.Remove(filepath.Join(s.uploads(), e.Name()))
		}
	}
}

// Failed 在服務啟動失敗時呼叫：如果正在試用新設定，換回原本的設定並回傳 true。
func (s *Store) Failed(cause error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pend == nil || s.pend.Ready {
		return false
	}
	if err := s.restoreLocked("使用新設定時服務無法啟動：" + clip(cause.Error())); err != nil {
		slog.Error("設定沒有復原", "err", err)
		return false
	}
	return true
}

// Live 登記可以在執行中套用的設定。prefix 是欄位位置的開頭；apply 失敗時會再以原本的設定呼叫一次。
// 必須在開始執行之前登記完成。
func (s *Store) Live(prefix string, apply func(*config.Config) error) {
	s.live = append(s.live, live{prefix, apply})
}

// Name 回傳模組名稱。
func (s *Store) Name() string { return "設定" }

// Run 確認新設定能正常執行，並在逾時或需要重新啟動時結束服務。
func (s *Store) Run(ctx context.Context) error {
	ready := time.NewTimer(readyTime)
	defer ready.Stop()
	deadline := time.NewTimer(time.Hour)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		if s.pend != nil && s.pend.Confirm {
			deadline.Reset(time.Until(s.pend.Deadline))
		} else {
			deadline.Reset(time.Hour)
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
		case <-s.restart:
			return ErrRestart
		case <-ready.C:
			if err := s.ready(); err != nil {
				return err
			}
		case <-deadline.C:
			s.mu.Lock()
			late := s.pend != nil && s.pend.Confirm && !time.Now().Before(s.pend.Deadline)
			var err error
			if late {
				err = s.restoreLocked("沒有在期限內確認")
			}
			s.mu.Unlock()
			if err != nil {
				return err
			}
			if late {
				return ErrRestart
			}
		}
	}
}

// ready 記錄服務已成功啟動；不需要確認的設定在這時確定保留。
func (s *Store) ready() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pend == nil {
		s.clean()
		return nil
	}
	if !s.pend.Confirm {
		return s.commitLocked()
	}
	s.pend.Ready = true
	return s.save()
}

// kick 通知 Run 重新計算期限。
func (s *Store) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// askRestart 要求服務重新啟動。稍等一下，讓瀏覽器先收到回應。
func (s *Store) askRestart() {
	time.AfterFunc(500*time.Millisecond, func() {
		select {
		case s.restart <- struct{}{}:
		default:
		}
	})
}

// State 回傳確認狀態。
func (s *Store) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Notice: s.notice}
	if s.pend != nil {
		st.Pending, st.Deadline, st.Items = s.pend.Confirm, s.pend.Deadline, s.pend.Items
	}
	return st
}

// ErrNoPending 代表沒有等待確認的設定，可能已經逾時復原。
var ErrNoPending = errors.New("沒有等待確認的設定，可能已經自動復原")

// Confirm 確定保留新設定。
func (s *Store) Confirm() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pend == nil || !s.pend.Confirm {
		return ErrNoPending
	}
	if err := s.commitLocked(); err != nil {
		return err
	}
	s.kick()
	return nil
}

// Revert 放棄新設定並重新啟動。
func (s *Store) Revert() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pend == nil {
		return ErrNoPending
	}
	if err := s.restoreLocked("由管理員復原"); err != nil {
		return err
	}
	s.askRestart()
	return nil
}

// Announce 回傳還沒寫入事件與稽核的復原說明；每一次復原只會回傳一次。
func (s *Store) Announce() *Notice {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notice == nil || s.notice.Told {
		return nil
	}
	s.notice.Told = true
	if err := writeJSON(s.file("notice"), s.notice); err != nil {
		slog.Error("無法更新設定狀態", "err", err)
	}
	return s.notice
}

// Dismiss 關閉自動復原的說明。
func (s *Store) Dismiss() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notice = nil
	if err := os.Remove(s.file("notice")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// read 讀取目前的設定檔。
func (s *Store) read() ([]byte, map[string]any, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return nil, nil, err
	}
	c, err := config.Parse(b)
	if err != nil {
		return nil, nil, fmt.Errorf("設定檔內容有誤：%w", err)
	}
	v, err := config.Values(c)
	return b, v, err
}

// Values 回傳介面使用的所有設定值與版本編號，不含機密。
func (s *Store) Values() (rev string, out map[string]any, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, vals, err := s.read()
	if err != nil {
		return "", nil, err
	}
	out = map[string]any{}
	for _, sec := range Schema {
		for _, f := range sec.Fields {
			out[f.Key] = shown(f, lookup(vals, f.Key))
		}
	}
	return revOf(b), out, nil
}

// Writable 檢查服務能不能寫入設定檔；升級前的服務設定沒有這項權限。
func (s *Store) Writable() bool {
	f, err := os.CreateTemp(filepath.Dir(s.path), ".tmp-*")
	if err != nil {
		return false
	}
	f.Close()
	return os.Remove(f.Name()) == nil
}

var (
	// ErrConflict 代表設定檔在開啟頁面之後已被修改。
	ErrConflict = errors.New("設定已被其他人修改，請重新整理後再試一次")
	// ErrWaiting 代表上一次的修改還沒確認。
	ErrWaiting = errors.New("上一次的設定還在等待確認，請先確認或復原")
	// ErrReauth 代表這次修改需要再輸入一次密碼。
	ErrReauth = errors.New("這次修改包含敏感設定，請輸入你的密碼")
	// ErrNothing 代表內容沒有改變。
	ErrNothing = errors.New("內容沒有改變")
)

// fields 列出所有可以修改的欄位與所屬區塊。
var fields = func() map[string]struct {
	Field
	sec Section
} {
	out := map[string]struct {
		Field
		sec Section
	}{}
	for _, sec := range Schema {
		for _, f := range sec.Fields {
			out[f.Key] = struct {
				Field
				sec Section
			}{f, sec}
		}
	}
	return out
}()

// friendly 把錯誤訊息中的欄位位置換成介面上的名稱。
func friendly(err error) error {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) }) // 先比對較長的，避免只換掉一部分
	var pairs []string
	for _, k := range keys {
		pairs = append(pairs, k, "「"+fields[k].Label+"」")
	}
	return errors.New(strings.NewReplacer(pairs...).Replace(err.Error()))
}

// prepare 驗證修改內容並產生新的設定檔，不改變任何東西。
func (s *Store) prepare(rev string, in map[string]json.RawMessage) (Plan, *batch, []byte, *config.Config, error) {
	b := &batch{dir: s.uploads(), files: map[string][]byte{}}
	fail := func(err error) (Plan, *batch, []byte, *config.Config, error) { return Plan{}, nil, nil, nil, err }
	if s.pend != nil {
		return fail(ErrWaiting)
	}
	raw, vals, err := s.read()
	if err != nil {
		return fail(err)
	}
	if rev != revOf(raw) {
		return fail(ErrConflict)
	}
	plan := Plan{Changes: []Change{}}
	edits := map[string]any{}
	for _, sec := range Schema { // 依畫面順序處理，錯誤與稽核的順序才會固定
		_, toggled := in[sec.Switch]
		idle := sec.Idle && !toggled && lookup(vals, sec.Switch) != true
		for _, f := range sec.Fields {
			r, ok := in[f.Key]
			if !ok {
				continue
			}
			old := lookup(vals, f.Key)
			var v any
			var changed bool
			if f.Type == Cert {
				var key any
				if v, key, changed, err = b.cert(r); changed {
					edits[f.KeyFile] = key
				}
			} else {
				v, changed, err = b.parse(f, r, old)
			}
			if err != nil {
				return fail(fmt.Errorf("「%s」%w", f.Label, err))
			}
			if !changed {
				continue
			}
			edits[f.Key] = v
			to := brief(f, plainValue(v))
			if from := brief(f, old); from == to {
				to += "（內容已更新）"
				plan.Changes = append(plan.Changes, Change{f.Key, f.Label, from, to})
			} else {
				plan.Changes = append(plan.Changes, Change{f.Key, f.Label, from, to})
			}
			plan.Confirm = plan.Confirm || f.Guard && !idle
			plan.reauth = plan.reauth || sec.Reauth
			plan.Restart = plan.Restart || !idle && !slices.ContainsFunc(s.live, func(l live) bool { return strings.HasPrefix(f.Key, l.prefix) })
		}
	}
	for k := range in {
		if _, ok := fields[k]; !ok {
			return fail(fmt.Errorf("沒有 %q 這項設定", k))
		}
	}
	if len(edits) == 0 {
		return fail(ErrNothing)
	}
	out, err := config.Edit(raw, edits)
	if err != nil {
		return fail(err)
	}
	c, err := config.Parse(out)
	if err != nil {
		return fail(friendly(err))
	}
	if v, ok := edits["admin.listen"]; ok {
		plan.Listen = fmt.Sprint(v)
	}
	plan.Confirm = plan.Confirm && plan.Restart
	plan.TOTP = b.totp
	return plan, b, out, c, nil
}

// plainValue 把新值轉成與設定檔讀出相同的型別，供顯示使用。
func plainValue(v any) any {
	switch x := v.(type) {
	case []string:
		return normal(x)
	case int64:
		return int(x)
	}
	return v
}

// Preview 檢查修改內容並說明影響，不會套用。
func (s *Store) Preview(rev string, in map[string]json.RawMessage) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, _, _, _, err := s.prepare(rev, in)
	p.TOTP = nil // 預覽產生的密鑰不會使用，不可顯示
	return p, err
}

// NeedPassword 判斷這次修改是否需要再輸入密碼。
func (p Plan) NeedPassword() bool { return p.reauth }

// Apply 套用修改。allow 在寫入前呼叫，用來檢查密碼與寫入稽核；回傳錯誤時不會改變任何東西。
func (s *Store) Apply(by, rev string, in map[string]json.RawMessage, allow func(Plan) error) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	plan, b, out, c, err := s.prepare(rev, in)
	if err != nil {
		return plan, err
	}
	if err := allow(plan); err != nil {
		return Plan{}, err
	}
	if err := b.write(); err != nil {
		return Plan{}, err
	}
	if !plan.Restart {
		var fns []func(*config.Config) error
		for _, l := range s.live {
			if slices.ContainsFunc(plan.Changes, func(x Change) bool { return strings.HasPrefix(x.Key, l.prefix) }) {
				fns = append(fns, l.apply)
			}
		}
		if err := s.commitLive(out, c, fns); err != nil {
			s.clean()
			return Plan{}, err
		}
		s.clean()
		return plan, nil
	}
	old, err := os.ReadFile(s.path)
	if err != nil {
		return Plan{}, err
	}
	p := &pending{By: by, Confirm: plan.Confirm, Deadline: time.Now().Add(confirmTime)}
	for _, x := range plan.Changes {
		p.Items = append(p.Items, x.Label)
	}
	// 順序不可改變：備份與狀態都寫好之後才更換設定檔，任何時候斷電都能復原。
	if err := policy.WriteFileAtomic(s.file("prev"), old); err != nil {
		return Plan{}, err
	}
	s.pend = p
	if err := errors.Join(s.save(), policy.WriteFileAtomic(s.path, out)); err != nil {
		return Plan{}, errors.Join(err, s.commitLocked())
	}
	if s.notice != nil { // 舊的說明已經沒有意義
		s.notice = nil
		os.Remove(s.file("notice"))
	}
	s.askRestart()
	return plan, nil
}

// write 寫入上傳的檔案。
func (b *batch) write() error {
	if len(b.files) == 0 {
		return nil
	}
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return err
	}
	for p, x := range b.files {
		if err := policy.WriteFileAtomic(p, x); err != nil {
			return err
		}
	}
	return nil
}

// commitLive 在執行中套用設定，成功後才寫入檔案；任何一步失敗都換回原本的設定。
func (s *Store) commitLive(out []byte, c *config.Config, fns []func(*config.Config) error) error {
	old, err := config.Load(s.path)
	if err != nil {
		return err
	}
	for i, fn := range fns {
		if err = fn(c); err != nil {
			for _, undo := range fns[:i+1] {
				if e := undo(old); e != nil {
					err = errors.Join(err, fmt.Errorf("原本的設定也無法恢復：%w", e))
				}
			}
			return err
		}
	}
	if err = policy.WriteFileAtomic(s.path, out); err != nil {
		for _, undo := range fns {
			err = errors.Join(err, undo(old))
		}
	}
	return err
}

// Update 供其他模組修改設定檔：changes 的寫法與 config.Edit 相同，驗證通過後以 apply 立即套用再寫入。
// 只用於已在執行中生效、不需要重新啟動的內容。change 會收到目前的設定，回傳要修改的內容。
func (s *Store) Update(change func(*config.Config) (map[string]any, error), apply func(*config.Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pend != nil { // 復原時會換回整份檔案，這次的修改會不見
		return ErrWaiting
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	cur, err := config.Parse(raw)
	if err != nil {
		return err
	}
	edits, err := change(cur)
	if err != nil {
		return err
	}
	out, err := config.Edit(raw, edits)
	if err != nil {
		return err
	}
	c, err := config.Parse(out)
	if err != nil {
		return friendly(err)
	}
	return s.commitLive(out, c, []func(*config.Config) error{apply})
}
