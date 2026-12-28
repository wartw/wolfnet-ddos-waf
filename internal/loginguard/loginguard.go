// Package loginguard 決定誰可以連到管理介面：只允許指定的 IP 或網段，並自動封鎖反覆登入失敗的來源。
//
// 檢查在 TLS 交握之前進行，不受清洗的觀察模式影響。從本機連入（例如 SSH 轉送）永遠放行，
// 設定錯誤時管理者才有辦法進來修正。
package loginguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"scrubd/internal/authn"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

const (
	maxEntries = 200                // 單一名單的筆數上限
	maxNote    = 100                // 備註的字元數上限
	maxBans    = 10000              // 封鎖紀錄上限，避免大量來源撐爆記憶體與磁碟
	maxDenied  = 200                // 保留的被拒來源數
	memory     = 7 * 24 * time.Hour // 封鎖到期後，保留多久的累犯紀錄
)

// Entry 是名單中的一個 IP 或網段。
type Entry struct {
	Prefix netip.Prefix `json:"prefix"`
	Note   string       `json:"note"`
}

// Settings 是可在管理介面調整的設定。
type Settings struct {
	Allow       []Entry `json:"allow"`        // 可以連入的來源；空白代表不限制
	Trusted     []Entry `json:"trusted"`      // 不自動封鎖的來源；連續失敗仍會暫停登入
	MaxFailures int     `json:"max_failures"` // 失敗幾次就封鎖
	Window      int     `json:"window"`       // 計算失敗次數的時間（分鐘）
	Ban         int     `json:"ban"`          // 第一次封鎖的時間（分鐘），再犯逐次加倍
	BanMax      int     `json:"ban_max"`      // 封鎖時間上限（分鐘）
}

// defaults 是還沒有設定過時使用的值。
func defaults() Settings {
	return Settings{Allow: []Entry{}, Trusted: []Entry{}, MaxFailures: 5, Window: 15, Ban: 60, BanMax: 7 * 24 * 60}
}

// Validate 檢查設定，並把網段整理成標準寫法。
func (s *Settings) Validate() error {
	for _, l := range []struct {
		name string
		list *[]Entry
	}{{"允許登入的來源", &s.Allow}, {"信任的來源", &s.Trusted}} {
		if len(*l.list) > maxEntries {
			return fmt.Errorf("%s最多 %d 筆", l.name, maxEntries)
		}
		out := make([]Entry, 0, len(*l.list)) // 不可為 nil，否則介面會收到 null
		for _, e := range *l.list {
			if !e.Prefix.IsValid() {
				return fmt.Errorf("%s有不正確的 IP 或網段", l.name)
			}
			e.Prefix = policy.NormalizePrefix(e.Prefix)
			if e.Prefix.Bits() == 0 {
				return fmt.Errorf("%s不可使用 %s；不需要限制時請留空", l.name, e.Prefix)
			}
			e.Note = strings.TrimSpace(e.Note)
			if len([]rune(e.Note)) > maxNote || strings.ContainsFunc(e.Note, unicode.IsControl) {
				return fmt.Errorf("%s %s 的備註過長或含有控制字元", l.name, e.Prefix)
			}
			if !slices.ContainsFunc(out, func(x Entry) bool { return x.Prefix == e.Prefix }) {
				out = append(out, e)
			}
		}
		*l.list = out
	}
	switch {
	case s.MaxFailures < 3 || s.MaxFailures > 20:
		return errors.New("失敗次數必須是 3 到 20 次")
	case s.Window < 1 || s.Window > 24*60:
		return errors.New("計算時間必須是 1 到 1440 分鐘")
	case s.Ban < 1 || s.BanMax > 365*24*60 || s.Ban > s.BanMax:
		return errors.New("封鎖時間必須是 1 分鐘以上、上限不超過 365 天，且上限不可小於第一次的時間")
	}
	return nil
}

// has 判斷位址是否落在名單內。
func has(list []Entry, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(e Entry) bool { return e.Prefix.Contains(a) })
}

// Ban 是一筆封鎖。到期後仍保留一段時間，用來計算累犯次數。
type Ban struct {
	Prefix netip.Prefix `json:"prefix"` // IPv6 以 /64 計，避免更換位址就能繞過
	Since  time.Time    `json:"since"`
	Until  time.Time    `json:"until"`
	Count  int          `json:"count"`  // 累計被封鎖幾次
	Denied int          `json:"denied"` // 封鎖期間又嘗試連線的次數，不寫入檔案
}

// Denied 是不在允許名單內而被拒絕的來源。
type Denied struct {
	Addr  netip.Addr `json:"addr"`
	Count int        `json:"count"`
	Last  time.Time  `json:"last"`
}

// Store 保存設定與封鎖，並在每一條連線進來時判斷是否放行。
type Store struct {
	path string
	now  func() time.Time

	saveMu sync.Mutex // 讓寫檔依序進行；必須先於 mu 取得

	mu        sync.Mutex
	set       Settings
	fails     *authn.Failures
	bans      map[netip.Prefix]*Ban
	denied    map[netip.Addr]*Denied
	localOnly bool // 設定檔損壞時只允許本機連入，直到重新儲存
}

// file 是存檔的格式。
type file struct {
	Settings Settings `json:"settings"`
	Bans     []Ban    `json:"bans"`
}

// Open 載入設定。檔案損壞時仍會回傳可用的 Store，但只允許從本機連入：
// 名單已經不可信，寧可暫時擋住，也不能變成任何人都可以連。
func Open(path string) (*Store, error) {
	s := &Store{path: path, now: time.Now, set: defaults(), bans: map[netip.Prefix]*Ban{}, denied: map[netip.Addr]*Denied{}}
	err := s.load()
	if err != nil {
		s.set, s.bans, s.localOnly = defaults(), map[netip.Prefix]*Ban{}, true
		err = fmt.Errorf("管理介面的登入限制無法讀取，目前只能從本機（SSH 轉送）連入，請重新儲存設定：%w", err)
	}
	s.fails = newFailures(s.set)
	return s, err
}

// load 讀取存檔；檔案不存在代表還沒有設定過。
func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	f := file{Settings: defaults()}
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	if err := f.Settings.Validate(); err != nil {
		return err
	}
	s.set = f.Settings
	for _, b := range f.Bans {
		if b.Prefix.IsValid() && s.now().Before(b.Until.Add(memory)) {
			s.bans[b.Prefix] = &b
		}
	}
	return nil
}

// newFailures 依設定建立失敗計數器。
func newFailures(s Settings) *authn.Failures {
	return authn.NewFailures(s.MaxFailures, time.Duration(s.Window)*time.Minute)
}

// save 把 set 與目前的封鎖寫入檔案。呼叫者必須持有 saveMu，但不可持有 mu。
func (s *Store) save(set Settings) error {
	f := file{Settings: set, Bans: []Ban{}}
	s.mu.Lock()
	for _, b := range s.bans {
		c := *b
		c.Denied = 0
		f.Bans = append(f.Bans, c)
	}
	s.mu.Unlock()
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return policy.WriteFileAtomic(s.path, b)
}

// Local 判斷連線是否來自本機：回送位址，或來源就是本機收到連線的那個位址。
// TCP 必須完成交握，外部主機無法冒用。
func Local(remote, local netip.Addr) bool {
	remote, local = clean(remote), clean(local)
	return remote.IsLoopback() || (remote.IsValid() && remote == local)
}

// clean 移除 IPv4 對應格式與介面名稱，讓位址可以直接比較。
func clean(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// Admit 判斷是否接受這條連線，並統計被拒絕的來源。
func (s *Store) Admit(remote, local netip.Addr) bool {
	if Local(remote, local) {
		return true
	}
	remote = clean(remote)
	if !remote.IsValid() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if b := s.bans[platform.SourceOf(remote)]; b != nil && now.Before(b.Until) {
		b.Denied++
		return false
	}
	if !s.localOnly && (len(s.set.Allow) == 0 || has(s.set.Allow, remote)) {
		return true
	}
	d := s.denied[remote]
	if d == nil {
		if len(s.denied) >= maxDenied {
			var old *Denied
			for _, x := range s.denied {
				if old == nil || x.Last.Before(old.Last) {
					old = x
				}
			}
			delete(s.denied, old.Addr)
		}
		d = &Denied{Addr: remote}
		s.denied[remote] = d
	}
	d.Count++
	d.Last = now
	return false
}

// Restricted 回報目前是否限制來源。
func (s *Store) Restricted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.localOnly || len(s.set.Allow) > 0
}

// Paused 回報來源是否因為失敗過多而暫停登入。用於本機與信任的來源，它們不會被封鎖。
func (s *Store) Paused(src netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fails.Locked(platform.SourceOf(src).String())
}

// Result 是記錄一次登入失敗後的處置。
type Result struct {
	Ban    *Ban    // 這次失敗觸發的封鎖；沒有封鎖時為 nil
	Exempt bool    // 本機或信任的來源，不可封鎖
	Weight float64 // 提供給關聯引擎的分數，連續失敗達到上限時剛好滿 100 分
}

// Fail 記錄一次登入失敗，達到上限時封鎖來源。寫檔失敗時封鎖仍然有效，只是重新啟動後會消失。
func (s *Store) Fail(remote, local netip.Addr) (Result, error) {
	p := platform.SourceOf(remote)
	s.mu.Lock()
	r := Result{Exempt: Local(remote, local) || has(s.set.Trusted, clean(remote)), Weight: 100/float64(s.set.MaxFailures) + 1}
	if !s.fails.Add(p.String()) || r.Exempt || !p.IsValid() {
		s.mu.Unlock()
		return r, nil
	}
	s.fails.Reset(p.String()) // 之後改由封鎖期限控制
	now, b := s.now(), s.bans[p]
	if b == nil {
		s.makeRoom(now)
		b = &Ban{Prefix: p}
		s.bans[p] = b
	}
	d, limit := time.Duration(s.set.Ban)*time.Minute, time.Duration(s.set.BanMax)*time.Minute
	for i := 0; i < b.Count && d < limit; i++ {
		d *= 2
	}
	b.Count++
	b.Since, b.Until, b.Denied = now, now.Add(min(d, limit)), 0
	copied := *b
	r.Ban = &copied
	s.mu.Unlock()
	return r, s.persist()
}

// makeRoom 清掉過舊的紀錄；仍然已滿時淘汰最早到期的一筆。呼叫者必須持有 mu。
func (s *Store) makeRoom(now time.Time) {
	if len(s.bans) < maxBans {
		return
	}
	var first *Ban
	for p, b := range s.bans {
		if now.After(b.Until.Add(memory)) {
			delete(s.bans, p)
		} else if first == nil || b.Until.Before(first.Until) {
			first = b
		}
	}
	if len(s.bans) >= maxBans && first != nil {
		delete(s.bans, first.Prefix)
	}
}

// persist 以目前的設定存檔。設定損壞時不覆蓋原檔，留給管理者查看。
func (s *Store) persist() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	set, broken := s.set, s.localOnly
	s.mu.Unlock()
	if broken {
		return nil
	}
	return s.save(set)
}

// Succeed 在登入成功後清除失敗次數。
func (s *Store) Succeed(src netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails.Reset(platform.SourceOf(src).String())
}

// ErrSelf 代表新設定會擋住正在操作的人。
var ErrSelf = errors.New("允許登入的來源沒有包含你目前的 IP，套用後你會立刻被擋在外面")

// Set 儲存並立即套用設定。設定必須先通過 Validate。寫檔成功才會生效。
func (s *Store) Set(set Settings, remote, local netip.Addr) error {
	if len(set.Allow) > 0 && !Local(remote, local) && !has(set.Allow, clean(remote)) {
		return ErrSelf
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if err := s.save(set); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if set.MaxFailures != s.set.MaxFailures || set.Window != s.set.Window {
		s.fails = newFailures(set) // 上限或時間改變，重新計數
	}
	s.set, s.localOnly = set, false
	for a := range s.denied {
		if len(set.Allow) == 0 || has(set.Allow, a) {
			delete(s.denied, a)
		}
	}
	return nil
}

// ErrNotBanned 代表找不到要解除的封鎖。
var ErrNotBanned = errors.New("找不到這筆封鎖")

// Unban 解除封鎖，並清除累犯紀錄。
func (s *Store) Unban(p netip.Prefix) error {
	s.mu.Lock()
	_, ok := s.bans[p]
	delete(s.bans, p)
	s.fails.Reset(p.String())
	s.mu.Unlock()
	if !ok {
		return ErrNotBanned
	}
	return s.persist()
}

// Status 是提供給介面的狀態。
type Status struct {
	Settings  Settings `json:"settings"`
	Bans      []Ban    `json:"bans"`       // 生效中的封鎖，由新到舊
	Denied    []Denied `json:"denied"`     // 不在允許名單而被拒絕的來源，由新到舊
	LocalOnly bool     `json:"local_only"` // 設定檔損壞，目前只允許本機連入
}

// Status 回傳目前的設定與狀態。
func (s *Store) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Status{Settings: s.set, Bans: []Ban{}, Denied: []Denied{}, LocalOnly: s.localOnly}
	now := s.now()
	for _, b := range s.bans {
		if now.Before(b.Until) {
			out.Bans = append(out.Bans, *b)
		}
	}
	for _, d := range s.denied {
		out.Denied = append(out.Denied, *d)
	}
	slices.SortFunc(out.Bans, func(a, b Ban) int { return b.Since.Compare(a.Since) })
	slices.SortFunc(out.Denied, func(a, b Denied) int { return b.Last.Compare(a.Last) })
	return out
}
