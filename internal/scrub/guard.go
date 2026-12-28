// Package scrub 負責判定攻擊來源、管理封鎖，以及把各模組的訊號關聯成自動處置。
package scrub

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// 封鎖被拒絕的原因。
var (
	ErrAllowlisted = errors.New("位於允許名單或本機位址，不可封鎖")
	ErrTooWide     = errors.New("網段過大，IPv4 最大 /16、IPv6 最大 /32")
	ErrFull        = errors.New("封鎖名單已滿")
)

// ttlMargin 是核心端期限比程式多保留的時間；正常情況由程式解除，核心端只當保險。
const ttlMargin = 10 * time.Minute

// Entry 是一筆封鎖紀錄。
type Entry struct {
	Prefix  netip.Prefix `json:"prefix"`
	Reason  string       `json:"reason"`
	Origin  string       `json:"origin"`
	Created time.Time    `json:"created"`
	Expires time.Time    `json:"expires"`
}

// offence 記錄某來源被封過幾次，用來逐次延長時間。
type offence struct {
	count int
	last  time.Time
}

// score 是某來源目前累積的可疑分數。
type score struct {
	value   float64
	last    time.Time
	signals map[string]int
}

// GuardConfig 是 Guard 的設定。
type GuardConfig struct {
	Allow       []netip.Prefix
	DryRun      bool
	Duration    time.Duration
	MaxDuration time.Duration
	MaxEntries  int
}

// Guard 是全系統唯一可以下達封鎖的地方。允許名單、數量上限與稽核都在這裡統一把關。
type Guard struct {
	cfg     GuardConfig
	backend platform.Backend
	events  *core.Events
	log     *audit.Log

	mu       sync.RWMutex
	entries  map[netip.Prefix]Entry
	offences map[netip.Prefix]offence
	scores   map[netip.Prefix]score
	feed     prefixIndex
}

// NewGuard 建立封鎖管理員。
func NewGuard(cfg GuardConfig, b platform.Backend, ev *core.Events, log *audit.Log) *Guard {
	g := &Guard{cfg: cfg, backend: b, events: ev, log: log,
		entries: map[netip.Prefix]Entry{}, offences: map[netip.Prefix]offence{}, scores: map[netip.Prefix]score{}}
	for i, p := range cfg.Allow {
		g.cfg.Allow[i] = policy.NormalizePrefix(p)
	}
	return g
}

// Protected 判斷網段是否不可封鎖：允許名單、回送、未指定、鏈路本機與群播位址。
func (g *Guard) Protected(p netip.Prefix) bool {
	a := p.Addr()
	if a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return true
	}
	return slices.ContainsFunc(g.cfg.Allow, p.Overlaps)
}

// covering 找出已涵蓋 p 的封鎖。呼叫者必須持有鎖。
func (g *Guard) covering(p netip.Prefix) (Entry, bool) {
	for bits := p.Bits(); bits >= minBits(p.Addr()); bits-- {
		q, _ := p.Addr().Prefix(bits)
		if e, ok := g.entries[q]; ok {
			return e, true
		}
	}
	return Entry{}, false
}

// minBits 是允許封鎖的最短遮罩長度。
func minBits(a netip.Addr) int {
	if a.Is4() {
		return 16
	}
	return 32
}

// Finding 是一個應該封鎖的來源與原因。
type Finding struct {
	Source netip.Prefix
	Reason string
}

// Block 封鎖單一網段。dur 為 0 時依累犯次數自動決定時間。
func (g *Guard) Block(ctx context.Context, p netip.Prefix, dur time.Duration, origin, reason string) error {
	return g.BlockAll(ctx, []Finding{{p, reason}}, dur, origin)
}

// BlockAll 一次封鎖多個來源，只更新一次核心、只落盤一次稽核，
// 大規模攻擊時不會因為逐筆處理而拖慢。個別來源被拒絕不影響其他來源。
func (g *Guard) BlockAll(ctx context.Context, fs []Finding, dur time.Duration, origin string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var (
		errs   []error
		added  []Entry
		remove []netip.Prefix // 被新網段取代的舊封鎖，核心的區間集合不接受重疊
	)
	fresh := map[netip.Prefix]bool{}
	for _, f := range fs {
		e, old, err := g.plan(f, dur, origin)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !e.Prefix.IsValid() { // 已經封鎖，不需處理
			continue
		}
		for _, q := range old {
			delete(g.entries, q)
			if fresh[q] { // 同一批內剛加入、核心還不知道的項目
				delete(fresh, q)
				added = slices.DeleteFunc(added, func(x Entry) bool { return x.Prefix == q })
			} else {
				remove = append(remove, q)
			}
		}
		g.entries[e.Prefix] = e
		fresh[e.Prefix] = true
		added = append(added, e)
	}
	if len(added) == 0 {
		return errors.Join(errs...)
	}
	blocks := make([]platform.Block, len(added))
	recs := make([]audit.Record, len(added))
	for i, e := range added {
		blocks[i] = platform.Block{Prefix: e.Prefix, TTL: e.Expires.Sub(e.Created) + ttlMargin}
		recs[i] = audit.Record{Actor: origin, Action: "block.add", Object: e.Prefix.String(), Detail: e.Reason}
	}
	if err := g.backend.UpdateBlocks(ctx, blocks, remove); err != nil {
		if err = g.resync(ctx, err); err != nil {
			for _, e := range added {
				delete(g.entries, e.Prefix)
			}
			return errors.Join(append(errs, err)...)
		}
	}
	verb := "封鎖"
	if g.cfg.DryRun {
		verb = "觀察模式，未實際封鎖"
	}
	for _, e := range added {
		g.events.Add("warn", origin, "%s %s，%s（%s）", verb, e.Prefix, e.Reason, e.Expires.Sub(e.Created).Round(time.Second))
		g.events.Incident(core.Incident{Time: e.Created, Source: e.Prefix, Kind: core.KindBlock, Module: origin, Blocked: !g.cfg.DryRun, Text: e.Reason})
	}
	g.record(recs...)
	return errors.Join(errs...)
}

// plan 檢查一筆封鎖是否允許，並找出它會取代的舊封鎖。
// 回傳的 Entry 沒有網段時代表已經封鎖、不需處理。呼叫者必須持有鎖。
func (g *Guard) plan(f Finding, dur time.Duration, origin string) (Entry, []netip.Prefix, error) {
	p := policy.NormalizePrefix(f.Source)
	switch {
	case !p.IsValid() || p.Addr().Zone() != "":
		return Entry{}, nil, errors.New("網段不合法")
	case p.Bits() < minBits(p.Addr()):
		return Entry{}, nil, ErrTooWide
	case g.Protected(p):
		return Entry{}, nil, ErrAllowlisted
	}
	now := time.Now()
	var old []netip.Prefix
	if e, ok := g.covering(p); ok {
		// 已封鎖時通常不必處理；只有明確要求更長的時間才延長。
		if e.Prefix != p || dur <= 0 || !now.Add(min(dur, g.cfg.MaxDuration)).After(e.Expires) {
			return Entry{}, nil, nil
		}
		old = append(old, p)
	}
	if !p.IsSingleIP() {
		for q := range g.entries {
			if q != p && p.Overlaps(q) {
				old = append(old, q)
			}
		}
	}
	if len(g.entries)-len(old) >= g.cfg.MaxEntries {
		return Entry{}, nil, ErrFull
	}
	if dur <= 0 {
		dur = g.nextDuration(p, now)
	}
	dur = min(dur, g.cfg.MaxDuration)
	return Entry{Prefix: p, Reason: f.Reason, Origin: origin, Created: now, Expires: now.Add(dur)}, old, nil
}

// resync 在增量更新失敗時重建整份封鎖，讓核心與程式的狀態重新一致。呼叫者必須持有鎖。
func (g *Guard) resync(ctx context.Context, cause error) error {
	slog.Warn("封鎖名單更新失敗，改為整份重建", "err", cause)
	now := time.Now()
	all := make([]platform.Block, 0, len(g.entries))
	for p, e := range g.entries {
		all = append(all, platform.Block{Prefix: p, TTL: e.Expires.Sub(now) + ttlMargin})
	}
	if err := g.backend.ResetBlocks(ctx, all); err != nil {
		return errors.Join(cause, err)
	}
	return nil
}

// nextDuration 依累犯次數把封鎖時間加倍。呼叫者必須持有鎖。
func (g *Guard) nextDuration(p netip.Prefix, now time.Time) time.Duration {
	o := g.offences[p]
	if now.Sub(o.last) > g.cfg.MaxDuration*2 {
		o.count = 0
	}
	d := g.cfg.Duration
	for range o.count {
		if d >= g.cfg.MaxDuration {
			break
		}
		d *= 2
	}
	o.count++
	o.last = now
	g.offences[p] = o
	return min(d, g.cfg.MaxDuration)
}

// Unblock 手動解除封鎖。
func (g *Guard) Unblock(ctx context.Context, p netip.Prefix, actor string) error {
	p = policy.NormalizePrefix(p)
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.entries[p]
	if !ok {
		return errors.New("找不到這筆封鎖")
	}
	delete(g.entries, p)
	delete(g.offences, p)
	delete(g.scores, p)
	if err := g.backend.UpdateBlocks(ctx, nil, []netip.Prefix{p}); err != nil {
		if err = g.resync(ctx, err); err != nil {
			g.entries[p] = e
			return err
		}
	}
	g.events.Add("info", "guard", "%s 解除封鎖 %s", actor, p)
	g.record(audit.Record{Actor: actor, Action: "block.remove", Object: p.String()})
	return nil
}

// Expire 解除到期的封鎖，並清理過期的分數與累犯紀錄。
func (g *Guard) Expire(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for p, s := range g.scores {
		if now.Sub(s.last) > scoreTTL {
			delete(g.scores, p)
		}
	}
	for p, o := range g.offences {
		if now.Sub(o.last) > g.cfg.MaxDuration*2 {
			delete(g.offences, p)
		}
	}
	var gone []netip.Prefix
	for p, e := range g.entries {
		if now.After(e.Expires) {
			gone = append(gone, p)
			delete(g.entries, p)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	g.events.Add("info", "guard", "%d 筆封鎖到期解除", len(gone))
	if err := g.backend.UpdateBlocks(ctx, nil, gone); err != nil {
		return g.resync(ctx, err)
	}
	return nil
}

// record 寫入稽核；封鎖屬於防護動作，稽核失敗時仍要生效，因此只記錄錯誤。
func (g *Guard) record(rs ...audit.Record) {
	if err := g.log.Write(rs...); err != nil {
		slog.Error("稽核寫入失敗", "err", err)
	}
}

// List 回傳目前的封鎖，由新到舊。
func (g *Guard) List() []Entry {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Entry, 0, len(g.entries))
	for _, e := range g.entries {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return b.Created.Compare(a.Created) })
	return out
}

// Denied 回報某位址目前是否該拒絕，供應用層（例如經過代理的網站流量）使用。
func (g *Guard) Denied(a netip.Addr) bool {
	if g.cfg.DryRun {
		return false
	}
	p := platform.SourceOf(a)
	g.mu.RLock()
	defer g.mu.RUnlock()
	if _, ok := g.covering(p); ok {
		return true
	}
	return g.feed.contains(a.Unmap()) && !g.Protected(p)
}

// Listed 判斷位址是否在動態名單或封鎖名單中，供主機連線比對使用；觀察模式也照常比對。
func (g *Guard) Listed(a netip.Addr) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	_, blocked := g.covering(platform.SourceOf(a))
	return blocked || g.feed.contains(a.Unmap())
}

// DryRun 回報是否為觀察模式。
func (g *Guard) DryRun() bool { return g.cfg.DryRun }

// SetFeed 套用動態 IP 名單，並剔除會影響允許名單的項目。回傳實際套用的筆數。
func (g *Guard) SetFeed(ctx context.Context, ps []netip.Prefix) (int, error) {
	kept := make([]netip.Prefix, 0, len(ps))
	for _, p := range policy.MergePrefixes(ps) {
		if !g.Protected(p) {
			kept = append(kept, p)
		}
	}
	if err := g.backend.SetFeed(ctx, kept); err != nil {
		return 0, err
	}
	idx := newPrefixIndex(kept)
	g.mu.Lock()
	g.feed = idx
	g.mu.Unlock()
	return len(kept), nil
}

// prefixIndex 是依遮罩長度分組的網段索引，查詢成本與名單大小無關。
type prefixIndex struct {
	bits4, bits6 []int
	set          map[netip.Prefix]struct{}
}

// newPrefixIndex 建立索引。
func newPrefixIndex(ps []netip.Prefix) prefixIndex {
	idx := prefixIndex{set: make(map[netip.Prefix]struct{}, len(ps))}
	for _, p := range ps {
		idx.set[p] = struct{}{}
		list := &idx.bits6
		if p.Addr().Is4() {
			list = &idx.bits4
		}
		if !slices.Contains(*list, p.Bits()) {
			*list = append(*list, p.Bits())
		}
	}
	return idx
}

// contains 判斷位址是否落在任一網段內。
func (x prefixIndex) contains(a netip.Addr) bool {
	list := x.bits6
	if a.Is4() {
		list = x.bits4
	}
	for _, b := range list {
		p, _ := a.Prefix(b)
		if _, ok := x.set[p]; ok {
			return true
		}
	}
	return false
}

const (
	// scoreLimit 是自動封鎖的門檻。
	scoreLimit = 100.0
	// scoreHalfLife 是分數減半的時間，讓偶發的誤觸隨時間淡化。
	scoreHalfLife = 5 * time.Minute
	scoreTTL      = time.Hour
	maxScores     = 50000
)

// Signal 是任一模組觀察到的可疑行為。
type Signal struct {
	Source netip.Addr
	Origin string  // 哪個模組發現的
	Kind   string  // 行為種類，例如 waf、ssh_login
	Weight float64 // 可疑程度；累積到 100 分即封鎖
	Detail string
}

// Report 累積訊號分數，跨模組達到門檻時自動封鎖。這是動態 ACL 的核心：
// 同一來源在網站、堡壘機與封包層的行為會合併計算，而不是各看各的。
func (g *Guard) Report(ctx context.Context, s Signal) {
	p := platform.SourceOf(s.Source)
	if !p.IsValid() || g.Protected(p) {
		return
	}
	now := time.Now()
	g.mu.Lock()
	sc, ok := g.scores[p]
	if !ok {
		if len(g.scores) >= maxScores { // 避免偽造來源耗盡記憶體，隨機淘汰一筆
			for k := range g.scores {
				delete(g.scores, k)
				break
			}
		}
		sc.signals = map[string]int{}
	}
	sc.value = sc.value*math.Exp2(-now.Sub(sc.last).Hours()/scoreHalfLife.Hours()) + s.Weight
	sc.last = now
	sc.signals[s.Kind]++
	hit := sc.value >= scoreLimit
	if hit {
		delete(g.scores, p)
	} else {
		g.scores[p] = sc
	}
	g.mu.Unlock()
	if !hit {
		return
	}
	if err := g.Block(ctx, p, 0, s.Origin, describe(sc.signals, s.Detail)); err != nil && !errors.Is(err, ErrAllowlisted) {
		g.events.Add("alert", "guard", "無法封鎖 %s：%v", p, err)
	}
}

// describe 把累積的訊號整理成人看得懂的原因。
func describe(signals map[string]int, last string) string {
	names := make([]string, 0, len(signals))
	for k := range signals {
		names = append(names, k)
	}
	slices.Sort(names)
	s := "關聯分析："
	for i, k := range names {
		if i > 0 {
			s += "、"
		}
		s += fmt.Sprintf("%s %d 次", k, signals[k])
	}
	return s + "；最後一次：" + last
}

// Suspect 是尚未達到門檻的可疑來源。
type Suspect struct {
	Prefix  netip.Prefix   `json:"prefix"`
	Score   float64        `json:"score"`
	Last    time.Time      `json:"last"`
	Signals map[string]int `json:"signals"`
}

// Suspects 回傳分數最高的可疑來源。
func (g *Guard) Suspects(n int) []Suspect {
	g.mu.RLock()
	defer g.mu.RUnlock()
	now := time.Now()
	out := make([]Suspect, 0, len(g.scores))
	for p, s := range g.scores {
		cp := make(map[string]int, len(s.signals))
		for k, v := range s.signals {
			cp[k] = v
		}
		v := s.value * math.Exp2(-now.Sub(s.last).Hours()/scoreHalfLife.Hours())
		out = append(out, Suspect{p, math.Round(v), s.last, cp})
	}
	slices.SortFunc(out, func(a, b Suspect) int { return cmp.Compare(b.Score, a.Score) })
	return out[:min(n, len(out))]
}

// Score 回傳某個來源目前的可疑分數，供其他模組決定是否要更嚴格。
func (g *Guard) Score(a netip.Addr) float64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	s, ok := g.scores[platform.SourceOf(a)]
	if !ok {
		return 0
	}
	return s.value * math.Exp2(-time.Since(s.last).Hours()/scoreHalfLife.Hours())
}
