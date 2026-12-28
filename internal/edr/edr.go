// Package edr 是主機代理的伺服器端：核發身分、接收發現、比對惡意名單，並下達隔離與結束程序的要求。
//
// 代理安裝在可能被入侵的主機上，因此這裡把代理送來的所有內容都當成不可信：
// 種類、長度、數量都有限制，也不允許單一代理任意讓系統封鎖大量位址。
package edr

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"scrubd/internal/agent"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/edrproto"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
	"scrubd/internal/scrub"
)

const (
	offlineAfter    = 2 * time.Minute
	maxRecent       = 200 // 每台主機保留在記憶體的發現數
	maxTokens       = 100
	maxAllow        = 50
	maxSignals      = 100 // 單一代理每 10 分鐘最多回報的攻擊來源數
	signalWindow    = 10 * time.Minute
	loginWeight     = 10.0
	maxLoginWeight  = 60.0 // 一次回報最多加的分數；至少要兩次回報才會封鎖
	badRemoteRepeat = 6 * time.Hour
)

// Agent 是一台已註冊的主機。前半部寫入磁碟，後半部只存在記憶體。
type Agent struct {
	ID       string    `json:"id"`
	Key      string    `json:"key"` // 公鑰雜湊
	Name     string    `json:"name"`
	OS       string    `json:"os"`
	Enrolled time.Time `json:"enrolled"`
	Expires  time.Time `json:"expires"` // 憑證到期時間
	Isolate  bool      `json:"isolate"` // 管理者要求的狀態
	Reason   string    `json:"reason"`
	LastSeen time.Time `json:"last_seen"`
	Stopped  bool      `json:"stopped"` // 代理正常停止

	addr     netip.Addr
	report   edrproto.Report // 最近一次回報，不含發現
	recent   []edrproto.Finding
	kills    []edrproto.Kill
	results  []string
	sources  map[netip.Addr]time.Time // 近期回報過的攻擊來源
	remotes  map[netip.Addr]time.Time // 近期告警過的惡意對象
	offline  bool
	isoError string
}

// token 是一組註冊碼；只保存雜湊。
type token struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
	Left    int       `json:"left"`
}

// Settings 是套用到所有代理的設定。
type Settings struct {
	Watch []string       `json:"watch"` // 額外監看的檔案或目錄
	Allow []netip.Prefix `json:"allow"` // 隔離期間仍可連線的管理網段
}

// store 是寫入磁碟的內容。
type store struct {
	Agents   []*Agent `json:"agents"`
	Tokens   []token  `json:"tokens"`
	Settings Settings `json:"settings"`
}

// Server 是代理的伺服器端模組。
type Server struct {
	cfg    config.EDR
	dir    string
	ca     *authority
	guard  *scrub.Guard
	events *core.Events

	mu       sync.Mutex
	agents   map[string]*Agent
	tokens   []token
	settings Settings
	dirty    bool
}

// New 載入已註冊的代理。
func New(cfg config.EDR, dataDir string, guard *scrub.Guard, events *core.Events) (*Server, error) {
	s := &Server{cfg: cfg, dir: filepath.Join(dataDir, "edr"), guard: guard, events: events, agents: map[string]*Agent{}, settings: Settings{Watch: []string{}, Allow: []netip.Prefix{}}}
	if err := platform.SecureDir(s.dir); err != nil {
		return nil, err
	}
	var err error
	if s.ca, err = openAuthority(s.dir); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var x store
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, fmt.Errorf("%s 內容損壞：%w", s.path(), err)
	}
	for _, a := range x.Agents {
		s.agents[a.ID] = a
	}
	s.tokens = x.Tokens
	if x.Settings.Watch != nil {
		s.settings.Watch = x.Settings.Watch
	}
	if x.Settings.Allow != nil {
		s.settings.Allow = x.Settings.Allow
	}
	return s, nil
}

// path 是代理清單的位置。
func (s *Server) path() string { return filepath.Join(s.dir, "agents.json") }

// saveLocked 寫入磁碟。呼叫者必須持有鎖。
func (s *Server) saveLocked() error {
	x := store{Tokens: s.tokens, Settings: s.settings}
	for _, a := range s.agents {
		x.Agents = append(x.Agents, a)
	}
	slices.SortFunc(x.Agents, func(a, b *Agent) int { return cmp.Compare(a.ID, b.ID) })
	b, err := json.MarshalIndent(x, "", " ")
	if err != nil {
		return err
	}
	if err := policy.WriteFileAtomic(s.path(), b); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

// Name 回傳模組名稱。
func (s *Server) Name() string { return "主機偵測" }

// Run 啟動代理使用的 HTTPS 服務，並定期檢查離線的代理。
func (s *Server) Run(ctx context.Context) error {
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				s.tick(now)
			}
		}
	}()
	err := s.serve(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(err, s.saveLocked())
}

// tick 找出失去聯絡的代理，並把最後連線時間寫入磁碟。
func (s *Server) tick(now time.Time) {
	var lost []core.Incident
	s.mu.Lock()
	for _, a := range s.agents {
		if a.offline || a.Stopped || a.LastSeen.IsZero() || now.Sub(a.LastSeen) < offlineAfter {
			continue
		}
		a.offline = true
		lost = append(lost, core.Incident{Host: a.Name, Kind: edrproto.KindAgent, Module: "edr", Rule: "offline", RuleName: "主機代理失去聯絡（T1562.001）", Severity: 3, Target: a.Name,
			Text: "超過 2 分鐘沒有回報，最後一次是 " + a.LastSeen.Local().Format("01/02 15:04:05") + "。可能是關機、斷線，或代理遭到關閉"})
	}
	if s.dirty {
		if err := s.saveLocked(); err != nil {
			slog.Error("代理清單無法寫入", "err", err)
		}
	}
	s.mu.Unlock()
	for _, i := range lost { // 送出事件時不可持有鎖
		s.raise(i)
	}
}

// raise 送出結構化事件；中度以上同時寫入事件頁。
// 事件頁連檢視者都能看，因此不放命令列與帳號，細節只在需要值班權限的頁面顯示。
func (s *Server) raise(i core.Incident) {
	s.events.Incident(i)
	if i.Severity <= 3 {
		level := "warn"
		if i.Severity == 1 {
			level = "alert"
		}
		s.events.Add(level, "edr", "%s：%s，詳細內容請看事件案件或主機頁", i.Host, i.RuleName)
	}
}

// NewToken 產生註冊碼。原文只回傳這一次。
func (s *Server) NewToken(valid time.Duration, uses int) (string, time.Time, error) {
	if valid < time.Minute || valid > 7*24*time.Hour || uses < 1 || uses > 1000 {
		return "", time.Time{}, errors.New("有效時間必須在 7 天內，數量必須介於 1 與 1000")
	}
	b := make([]byte, 24)
	rand.Read(b)
	secret := hex.EncodeToString(b)
	exp := time.Now().Add(valid).Truncate(time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = slices.DeleteFunc(s.tokens, func(t token) bool { return time.Now().After(t.Expires) || t.Left <= 0 })
	if len(s.tokens) >= maxTokens {
		return "", time.Time{}, errors.New("尚未使用的註冊碼過多，請等待到期")
	}
	s.tokens = append(s.tokens, token{Hash: hashSecret(secret), Expires: exp, Left: uses})
	if err := s.saveLocked(); err != nil {
		s.tokens = s.tokens[:len(s.tokens)-1]
		return "", time.Time{}, err
	}
	return secret + "." + s.ca.fingerprint(), exp, nil
}

// hashSecret 計算註冊碼的雜湊。註冊碼是 192 位元的亂數，不需要慢速雜湊。
func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var errToken = errors.New("註冊碼不正確、已用完或已過期")

// hostRE 是可接受的主機名稱；其他字元一律換掉，避免混進畫面、通知或記錄。
var hostRE = regexp.MustCompile(`[^\p{L}\p{N}._-]+`)

// enroll 以註冊碼登記一台主機並核發憑證。
func (s *Server) enroll(in edrproto.EnrollRequest, pub any, from netip.Addr) (edrproto.EnrollReply, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, h := time.Now(), hashSecret(in.Secret)
	i := slices.IndexFunc(s.tokens, func(t token) bool { return t.Hash == h && t.Left > 0 && now.Before(t.Expires) })
	if i < 0 {
		return edrproto.EnrollReply{}, errToken
	}
	if len(s.agents) >= s.cfg.MaxAgents {
		return edrproto.EnrollReply{}, errors.New("主機數量已達上限")
	}
	id := strings.ToLower(rand.Text()[:16])
	der, err := s.ca.signAgent(id, pub)
	if err != nil {
		return edrproto.EnrollReply{}, err
	}
	name := s.freeName(clean(hostRE.ReplaceAllString(in.Hostname, "-"), 60), id)
	a := &Agent{ID: id, Key: keyHash(pub), Name: name, OS: clean(in.OS, 20), Enrolled: now, Expires: now.Add(agentCertLife), addr: from}
	s.tokens[i].Left--
	s.agents[id] = a
	if err := s.saveLocked(); err != nil {
		s.tokens[i].Left++
		delete(s.agents, id)
		return edrproto.EnrollReply{}, err
	}
	return edrproto.EnrollReply{ID: id, Cert: der}, nil
}

// freeName 避免兩台主機使用相同名稱，否則案件會混在一起，也能防止冒用其他主機的名稱。
func (s *Server) freeName(name, id string) string {
	if name == "" {
		name = "host"
	}
	for _, a := range s.agents {
		if strings.EqualFold(a.Name, name) {
			return name + "-" + id[:4]
		}
	}
	return name
}

// clean 移除控制字元與看不見的格式字元，並限制長度。
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return strings.TrimSpace(s)
}

// kindsAllowed 是代理可以回報的種類。
var kindsAllowed = []string{edrproto.KindLogin, edrproto.KindProcess, edrproto.KindFile, edrproto.KindPersist, edrproto.KindAccount, edrproto.KindNetwork, edrproto.KindMalware, edrproto.KindAgent}

// sanitize 檢查並整理一項發現；不合格時回傳 false。
func sanitize(f *edrproto.Finding, now time.Time) bool {
	if !slices.Contains(kindsAllowed, f.Kind) || f.Severity < 1 || f.Severity > 4 {
		return false
	}
	f.Rule, f.Name = clean(f.Rule, 40), clean(f.Name, 80)
	f.Target, f.Text, f.User = clean(f.Target, 300), clean(f.Text, 1500), clean(f.User, 100)
	f.Source = f.Source.Unmap().WithZone("")
	f.Count = min(max(f.Count, 1), 1_000_000)
	if f.PID < 0 || f.PID > 1<<31-1 {
		f.PID = 0
	}
	// 主機時間可能不準；超出合理範圍時改用收到的時間，離線期間的發現最多保留一天。
	if f.Time.After(now.Add(5*time.Minute)) || now.Sub(f.Time) > 24*time.Hour {
		f.Time = now
	}
	return f.Rule != ""
}

// accept 處理一次回報並回傳代理應處於的狀態。
func (s *Server) accept(ctx context.Context, id string, from netip.Addr, r edrproto.Report) edrproto.Reply {
	now := time.Now()
	finds := r.Findings[:min(len(r.Findings), edrproto.MaxFindings)]
	remotes := r.Remotes[:min(len(r.Remotes), edrproto.MaxRemotes)]
	r.Findings, r.Remotes = nil, nil
	finds = slices.DeleteFunc(finds, func(f edrproto.Finding) bool { return !sanitize(&f, now) })
	for i := range finds { // DeleteFunc 只傳入副本，保留下來的要再整理一次
		sanitize(&finds[i], now)
	}
	r.Hostname, r.System, r.Version = clean(r.Hostname, 60), clean(r.System, 80), clean(r.Version, 30)
	r.OS, r.Arch, r.IsolateError = clean(r.OS, 20), clean(r.Arch, 20), clean(r.IsolateError, 300)
	sensors := map[string]string{}
	for k, v := range r.Sensors {
		if len(sensors) < 20 {
			sensors[clean(k, 80)] = clean(v, 300)
		}
	}
	r.Sensors = sensors

	s.mu.Lock()
	a := s.agents[id]
	if a == nil {
		s.mu.Unlock()
		return edrproto.Reply{}
	}
	name, back := a.Name, a.offline
	a.LastSeen, a.Stopped, a.offline, a.addr = now, r.Stopping, false, from
	for _, res := range r.Results[:min(len(r.Results), 50)] {
		if i := slices.IndexFunc(a.kills, func(k edrproto.Kill) bool { return k.ID == res.ID }); i >= 0 {
			msg := fmt.Sprintf("%s 已結束程序 %d", now.Local().Format("01/02 15:04:05"), a.kills[i].PID)
			if res.Error != "" {
				msg = fmt.Sprintf("%s 無法結束程序 %d：%s", now.Local().Format("01/02 15:04:05"), a.kills[i].PID, clean(res.Error, 200))
			}
			a.results = append(a.results, msg)
			a.results = a.results[max(0, len(a.results)-20):]
			a.kills = slices.Delete(a.kills, i, i+1)
		}
	}
	r.Results = nil
	isoFailed := r.IsolateError != "" && r.IsolateError != a.isoError
	a.isoError = r.IsolateError
	isoChanged := a.report.Version != "" && a.report.Isolated != r.Isolated
	a.report = r
	a.recent = append(a.recent, finds...)
	a.recent = slices.Clone(a.recent[max(0, len(a.recent)-maxRecent):])
	bad := s.badRemotes(a, remotes, now)
	signals := s.signals(a, finds, now)
	peers := map[netip.Addr]string{} // 內部主機的位址，用來指出橫向移動
	for _, x := range s.agents {
		if x != a && x.addr.IsValid() {
			peers[x.addr] = x.Name
		}
	}
	reply := edrproto.Reply{Isolate: a.Isolate, Allow: s.settings.Allow, Watch: s.settings.Watch, Kill: slices.Clone(a.kills), Renew: time.Until(a.Expires) < agentRenewLeft}
	s.dirty = true
	s.mu.Unlock()

	if back {
		s.events.Add("info", "edr", "%s 的代理已恢復連線", name)
	}
	if isoFailed {
		s.raise(core.Incident{Host: name, Kind: edrproto.KindAgent, Module: "edr", Rule: "isolate_failed", RuleName: "主機隔離失敗", Severity: 1, Target: name, Text: r.IsolateError})
	} else if isoChanged {
		s.events.Add("warn", "edr", "%s %s", name, map[bool]string{true: "已隔離", false: "已解除隔離"}[r.Isolated])
	}
	for _, f := range finds {
		s.raise(incident(name, f, peers))
	}
	for _, x := range bad {
		s.raise(core.Incident{Time: now, Host: name, Source: platform.SourceOf(x), Kind: edrproto.KindNetwork, Module: "edr", Rule: "bad_remote", RuleName: "與惡意名單中的位址連線（T1071）", Severity: 2, Target: x.String(),
			Text: "主機與 " + x.String() + " 有連線，這個位址在動態名單或封鎖名單中"})
	}
	for _, x := range signals {
		s.guard.Report(ctx, x)
	}
	return reply
}

// incident 把發現轉成全系統共用的事件格式。
func incident(host string, f edrproto.Finding, peers map[netip.Addr]string) core.Incident {
	i := core.Incident{Time: f.Time, Host: host, Kind: f.Kind, Module: "edr", Rule: f.Rule, RuleName: f.Name, Target: f.Target, Severity: f.Severity, Text: f.Text}
	if f.User != "" && f.User != f.Target {
		i.Text += "（帳號 " + f.User + "）"
	}
	if f.Rule == edrproto.RuleLoginNew { // 登入成功不是攻擊，不計入攻擊統計
		i.Kind = core.KindLoginOK
	}
	if f.Source.IsValid() {
		i.Source = platform.SourceOf(f.Source)
		if p := peers[f.Source]; p != "" && f.Kind == edrproto.KindLogin {
			i.Text += "。來源是另一台受監控的主機 " + p + "，可能是橫向移動"
			if f.Rule == edrproto.RuleLoginFail && f.Severity == 3 {
				i.Severity = 2
			}
		}
	}
	return i
}

// badRemotes 找出位於惡意名單的連線對象。呼叫者必須持有鎖。
func (s *Server) badRemotes(a *Agent, remotes []netip.Addr, now time.Time) []netip.Addr {
	if a.remotes == nil {
		a.remotes = map[netip.Addr]time.Time{}
	}
	for x, t := range a.remotes {
		if now.Sub(t) > badRemoteRepeat {
			delete(a.remotes, x)
		}
	}
	var out []netip.Addr
	for _, x := range remotes {
		x = x.Unmap().WithZone("")
		if _, dup := a.remotes[x]; dup || !x.IsValid() || len(out) >= 20 || !s.guard.Listed(x) {
			continue
		}
		a.remotes[x] = now
		out = append(out, x)
	}
	return out
}

// signals 把登入失敗轉成來源的可疑分數，讓一台主機受到的攻擊能保護所有主機。
// 遭入侵的代理可能藉此誣陷無辜位址，因此限制每台代理能影響的來源數；內部位址不自動封鎖。
// 呼叫者必須持有鎖。
func (s *Server) signals(a *Agent, finds []edrproto.Finding, now time.Time) []scrub.Signal {
	if a.sources == nil {
		a.sources = map[netip.Addr]time.Time{}
	}
	for x, t := range a.sources {
		if now.Sub(t) > signalWindow {
			delete(a.sources, x)
		}
	}
	var out []scrub.Signal
	for _, f := range finds {
		if f.Rule != edrproto.RuleLoginFail || !f.Source.IsValid() || f.Source.IsPrivate() {
			continue
		}
		if _, ok := a.sources[f.Source]; !ok {
			if len(a.sources) >= maxSignals {
				continue
			}
			a.sources[f.Source] = now
		}
		out = append(out, scrub.Signal{Source: f.Source, Origin: "edr", Kind: edrproto.KindLogin, Weight: min(float64(f.Count)*loginWeight, maxLoginWeight), Detail: a.Name + " 登入失敗"})
	}
	return out
}

// errNoAgent 代表找不到指定的主機。
var errNoAgent = errors.New("找不到這台主機")

// SetIsolated 要求隔離或解除隔離；代理下一次回報（約 5 秒內）就會執行。
func (s *Server) SetIsolated(id string, on bool, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		return errNoAgent
	}
	was, old := a.Isolate, a.Reason
	a.Isolate, a.Reason = on, clean(reason, 200)
	if err := s.saveLocked(); err != nil {
		a.Isolate, a.Reason = was, old
		return err
	}
	return nil
}

// Kill 要求結束某項發現的程序。只接受代理自己回報過的程序，避免輸入錯誤的 PID。
func (s *Server) Kill(id string, pid int, start uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		return errNoAgent
	}
	if pid <= 0 || !slices.ContainsFunc(a.recent, func(f edrproto.Finding) bool { return f.PID == pid && f.Start == start }) {
		return errors.New("找不到這個程序的紀錄")
	}
	if slices.ContainsFunc(a.kills, func(k edrproto.Kill) bool { return k.PID == pid && k.Start == start }) {
		return nil
	}
	if len(a.kills) >= 50 {
		return errors.New("等待中的要求過多")
	}
	a.kills = append(a.kills, edrproto.Kill{ID: strings.ToLower(rand.Text()[:12]), PID: pid, Start: start})
	return nil
}

// Remove 移除一台主機，它的憑證立即失效。隔離中的主機必須先解除，否則會永遠無法連線。
func (s *Server) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		return errNoAgent
	}
	if a.Isolate || (a.report.Isolated && !a.offline && !a.Stopped) {
		return errors.New("主機仍在隔離中，請先解除隔離並等待完成")
	}
	delete(s.agents, id)
	if err := s.saveLocked(); err != nil {
		s.agents[id] = a
		return err
	}
	return nil
}

// SetSettings 修改套用到所有代理的設定。
func (s *Server) SetSettings(x Settings) error {
	if len(x.Watch) > edrproto.MaxWatch || len(x.Allow) > maxAllow {
		return fmt.Errorf("監看路徑最多 %d 個，管理網段最多 %d 個", edrproto.MaxWatch, maxAllow)
	}
	n := Settings{Watch: []string{}, Allow: []netip.Prefix{}}
	for _, p := range x.Watch {
		if err := agent.CheckWatch(p); err != nil {
			return err
		}
		n.Watch = append(n.Watch, p)
	}
	for _, p := range x.Allow {
		if !p.IsValid() || p.Bits() < 8 {
			return errors.New("隔離期間允許的網段不合法或範圍過大")
		}
		n.Allow = append(n.Allow, policy.NormalizePrefix(p))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.settings
	s.settings = n
	if err := s.saveLocked(); err != nil {
		s.settings = old
		return err
	}
	return nil
}

// FindingView 是給介面的發現；啟動時間以文字傳送，因為數值超過 JavaScript 能精確表示的範圍。
type FindingView struct {
	edrproto.Finding
	Start uint64 `json:"pid_start,string"`
}

// View 是介面顯示的主機資料。
type View struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	OS       string            `json:"os"`
	System   string            `json:"system"`
	Version  string            `json:"version"`
	Addr     string            `json:"addr"`
	State    string            `json:"state"` // online、offline、stopped、pending
	Isolate  bool              `json:"isolate"`
	Isolated bool              `json:"isolated"`
	Reason   string            `json:"reason"`
	IsoError string            `json:"isolate_error"`
	LastSeen time.Time         `json:"last_seen"`
	Enrolled time.Time         `json:"enrolled"`
	Expires  time.Time         `json:"expires"`
	Sensors  map[string]string `json:"sensors"`
	Counts   [5]int            `json:"counts"` // 近期各嚴重度的發現數，索引即嚴重度
	Dropped  int               `json:"dropped"`
	Findings []FindingView     `json:"findings,omitempty"`
	Results  []string          `json:"results,omitempty"`
}

// viewLocked 整理一台主機的資料。呼叫者必須持有鎖。
func (a *Agent) viewLocked(now time.Time) View {
	v := View{ID: a.ID, Name: a.Name, OS: a.OS, System: a.report.System, Version: a.report.Version, State: "online", Isolate: a.Isolate, Isolated: a.report.Isolated, Reason: a.Reason,
		IsoError: a.report.IsolateError, LastSeen: a.LastSeen, Enrolled: a.Enrolled, Expires: a.Expires, Sensors: a.report.Sensors, Dropped: a.report.Dropped}
	if a.addr.IsValid() {
		v.Addr = a.addr.String()
	}
	switch {
	case a.LastSeen.IsZero():
		v.State = "pending"
	case a.Stopped:
		v.State = "stopped"
	case now.Sub(a.LastSeen) >= offlineAfter:
		v.State = "offline"
	}
	for _, f := range a.recent {
		v.Counts[f.Severity]++
	}
	return v
}

// Hosts 列出所有主機，依名稱排序。
func (s *Server) Hosts() []View {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]View, 0, len(s.agents))
	for _, a := range s.agents {
		out = append(out, a.viewLocked(now))
	}
	slices.SortFunc(out, func(a, b View) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return out
}

// Host 回傳一台主機的詳細資料，包含最近的發現，由新到舊。
func (s *Server) Host(id string) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		return View{}, errNoAgent
	}
	v := a.viewLocked(time.Now())
	v.Results = slices.Clone(a.results)
	for _, f := range slices.Backward(a.recent) {
		v.Findings = append(v.Findings, FindingView{f, f.Start})
	}
	slices.Reverse(v.Results)
	return v, nil
}

// Find 以主機名稱找出代理編號，供案件處置使用。
func (s *Server) Find(name string) (id string, isolated, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.agents {
		if a.Name == name {
			return a.ID, a.Isolate, true
		}
	}
	return "", false, false
}

// Settings 回傳目前的設定。
func (s *Server) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// Port 回傳代理使用的連接埠，供介面產生安裝指令。
func (s *Server) Port() string { return s.cfg.Listen[strings.LastIndexByte(s.cfg.Listen, ':')+1:] }
