// Package feed 定期更新動態名單：惡意 IP、已遭利用的 CVE 與過濾規則包。
//
// 共同原則：只走 HTTPS、限制大小、驗證後才採用；更新失敗時沿用上一份有效內容。
package feed

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/policy"
	"scrubd/internal/scrub"
)

const (
	maxDownload     = 32 << 20
	downloadTimeout = 2 * time.Minute
	// backupRecheck 是使用備用來源期間，重新嘗試主要來源的間隔。
	backupRecheck = 6 * time.Hour
)

// Status 是一個來源的更新狀態。
type Status struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`
	URL     string    `json:"url"`
	Entries int       `json:"entries"`
	Updated time.Time `json:"updated,omitzero"` // 內容最後一次成功更新的時間
	Error   string    `json:"error"`
	Backup  bool      `json:"backup"`  // 目前內容來自備用來源；此時 URL 是該備用網址
	Backups int       `json:"backups"` // 備用來源的數量
}

// Source 是由其他模組處理內容的來源。
type Source struct {
	Name, Kind, URL string
	Backups         []string // 主要來源失敗時依序嘗試
	Every           time.Duration
	// BackupAfter 是現有內容放多久之後才願意改用備用來源；備用來源是不同的資料集時，
	// 短暫斷線不必急著切換。
	BackupAfter time.Duration
	MaxSize     int64         // 下載大小上限；0 為預設值
	Timeout     time.Duration // 下載時限；0 為預設值
	Compress    bool          // 快取以 gzip 保存；Apply 必須能讀取 gzip 內容
	Apply       func(context.Context, []byte) (int, error)
}

// CVE 是與自家產品有關的漏洞，以及目前是否有過濾規則。
type CVE struct {
	Vuln
	Rules []int `json:"rules"`
	CRS   bool  `json:"crs"` // OWASP CRS 內有提及此漏洞
}

// source 是一個可更新的來源。
type source struct {
	Status
	urls   []string // 第一個是主要來源，其餘為備用
	after  time.Duration
	every  time.Duration
	limit  int64
	wait   time.Duration
	pack   bool
	loaded bool // 快取已經載入過
	fails  int  // 連續失敗次數
	apply  func(ctx context.Context, body []byte) (int, error)
	sigKey func(body []byte, sig string) error // 不為 nil 時需要驗證簽章
}

// Manager 負責所有動態來源。
type Manager struct {
	cfg     config.Feeds
	dir     string
	guard   *scrub.Guard
	events  *core.Events
	crs     map[string]bool
	reload  func(*Bundle) error
	client  *http.Client
	kick    chan struct{}
	sources []*source

	mu     sync.RWMutex
	lists  map[string][]netip.Prefix
	vulns  []Vuln
	bundle *Bundle
	known  map[string]bool

	exploited map[string]bool // 清單中所有的漏洞編號，不限自家產品
}

// New 建立管理員。reload 會在規則包更新時被呼叫，回傳錯誤代表新規則無法載入。
func New(cfg config.Feeds, dir string, g *scrub.Guard, ev *core.Events, crs map[string]bool, reload func(*Bundle) error) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, dir: dir, guard: g, events: ev, crs: crs, reload: reload,
		kick: make(chan struct{}, 1), lists: map[string][]netip.Prefix{}, client: newClient(nil)}
	for _, l := range cfg.IPLists {
		m.add(Source{Name: l.Name, Kind: "ip", URL: l.URL, Backups: l.Backups, Every: l.Interval,
			Apply: func(ctx context.Context, b []byte) (int, error) { return m.applyList(ctx, l.Name, b) }})
	}
	if cfg.KEV.URL != "" {
		m.add(Source{Name: "kev", Kind: "cve", URL: cfg.KEV.URL, Backups: cfg.KEV.Backups, Every: cfg.KEV.Interval, Apply: m.applyKEV})
	}
	if cfg.Rules.URL != "" {
		key, err := config.ParseRuleKey(cfg.Rules.PublicKey)
		if err != nil {
			return nil, err
		}
		s := m.add(Source{Name: "rules", Kind: "rules", URL: cfg.Rules.URL, Backups: cfg.Rules.Backups, Every: cfg.Rules.Interval, Apply: m.applyRules})
		s.sigKey = func(b []byte, sig string) error { return VerifyBundle(key, b, sig) } // 備用來源也必須有相同的簽章
	}
	return m, m.loadLocal()
}

// add 登記一個來源。
func (m *Manager) add(s Source) *source {
	x := &source{Status: Status{Name: s.Name, Kind: s.Kind, URL: s.URL, Backups: len(s.Backups)},
		urls: append([]string{s.URL}, s.Backups...), after: s.BackupAfter, every: s.Every, apply: s.Apply,
		limit: cmp.Or(s.MaxSize, maxDownload), wait: cmp.Or(s.Timeout, downloadTimeout), pack: s.Compress}
	m.sources = append(m.sources, x)
	return x
}

// AddSource 加入由其他模組處理的來源，例如應用特徵。必須在 Run 之前呼叫。
func (m *Manager) AddSource(s Source) {
	apply := s.Apply
	s.Apply = func(ctx context.Context, b []byte) (int, error) {
		n, err := apply(ctx, b)
		if err == nil {
			m.events.Add("info", "feed", "%s 已更新，%d 筆", s.Name, n)
		}
		return n, err
	}
	m.add(s)
}

// Preload 先載入某一類來源的快取，供啟動時就需要資料的模組使用。必須在 Run 之前呼叫。
func (m *Manager) Preload(ctx context.Context, kind string) {
	for _, s := range m.sources {
		if s.Kind == kind {
			m.loadCache(ctx, s)
			s.loaded = true
		}
	}
}

// loadLocal 載入本機的規則包。
func (m *Manager) loadLocal() error {
	cfg := m.cfg
	if cfg.Rules.LocalFile != "" {
		b, err := os.ReadFile(cfg.Rules.LocalFile)
		if err != nil {
			return err
		}
		x, err := ParseBundle(b)
		if err != nil {
			return fmt.Errorf("%s：%w", cfg.Rules.LocalFile, err)
		}
		m.bundle = x
	}
	return nil
}

// newClient 建立只接受 HTTPS 的下載用戶端；roots 僅供測試使用。
func newClient(tc *tls.Config) *http.Client {
	if tc == nil {
		tc = &tls.Config{}
	}
	tc.MinVersion = tls.VersionTLS12
	return &http.Client{ // 總時限由每次下載的 ctx 控制，大型資料需要較久
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment,
			TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second, ForceAttemptHTTP2: true},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || len(via) >= 3 {
				return errors.New("拒絕重新導向")
			}
			return nil
		},
	}
}

// NewClient 建立只接受 HTTPS 的下載用戶端，供其他需要下載大量資料的模組使用。
func NewClient() *http.Client { return newClient(nil) }

// Exploited 判斷漏洞是否在「已遭利用」清單中。
func (m *Manager) Exploited(cve string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.exploited[cve]
}

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "動態名單" }

// Bundle 回傳目前的規則包，可能為 nil。
func (m *Manager) Bundle() *Bundle {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bundle
}

// Run 先載入磁碟快取，再依各來源的週期更新。
func (m *Manager) Run(ctx context.Context) error {
	next := make([]time.Time, len(m.sources))
	for i, s := range m.sources {
		if !s.loaded {
			m.loadCache(ctx, s)
		}
		next[i] = s.Updated.Add(s.period()) // 剛更新過就不重抓，尊重來源的頻率限制
	}
	for {
		wait := 24 * time.Hour
		for i, s := range m.sources {
			if d := time.Until(next[i]); d > 0 {
				wait = min(wait, d)
				continue
			}
			err := m.refresh(ctx, s)
			if ctx.Err() != nil {
				return nil
			}
			delay := s.period()
			s.fails++
			if err == nil {
				s.fails = 0
			} else {
				delay = min(delay, 15*time.Minute<<min(s.fails-1, 5)) // 15 分鐘起逐次加倍，最長 8 小時
				m.events.Add("warn", "feed", "更新 %s 失敗，沿用現有內容：%v", s.Name, err)
			}
			delay += rand.N(delay/10 + 1) // 加入亂數，避免許多節點同時下載
			next[i] = time.Now().Add(delay)
			wait = min(wait, delay)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		case <-m.kick:
			for i, s := range m.sources {
				// 手動更新仍遵守最短間隔，避免被來源封鎖。
				m.mu.RLock()
				at := s.Updated
				m.mu.RUnlock()
				if time.Since(at) > time.Hour {
					next[i] = time.Time{}
				}
			}
		}
	}
}

// Refresh 要求儘快更新；一小時內更新過的來源會略過。
func (m *Manager) Refresh() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// cachePath 回傳某來源的快取檔位置。名稱在設定驗證時已限制字元。
func (m *Manager) cachePath(s *source) string {
	return filepath.Join(m.dir, s.Kind+"-"+s.Name+".cache")
}

// period 是下次更新的間隔。使用備用來源時會提早重試，讓主要來源恢復後儘快切回。
func (s *source) period() time.Duration {
	if s.Backup {
		return min(s.every, backupRecheck)
	}
	return s.every
}

// loadCache 套用上次下載的內容，並回傳其更新時間。
func (m *Manager) loadCache(ctx context.Context, s *source) time.Time {
	path := m.cachePath(s)
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	b, err := os.ReadFile(path)
	if err == nil && s.sigKey != nil {
		var sig []byte
		if sig, err = os.ReadFile(path + ".sig"); err == nil {
			err = s.sigKey(b, string(sig))
		}
	}
	n := 0
	if err == nil {
		n, err = s.apply(ctx, b)
	}
	if err != nil {
		slog.Warn("快取無法使用，將重新下載", "source", s.Name, "err", err)
		return time.Time{}
	}
	// 記錄檔遺失只影響畫面顯示與切回主要來源的時機，視為主要來源即可。
	from, _ := os.ReadFile(path + ".src")
	m.setStatus(s, n, fi.ModTime(), max(slices.Index(s.urls, string(from)), 0))
	return fi.ModTime()
}

// setStatus 記錄一次成功的更新；which 是所用網址在 urls 中的位置。
func (m *Manager) setStatus(s *source, n int, at time.Time, which int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.Entries, s.Updated, s.Error, s.URL, s.Backup = n, at, "", s.urls[which], which > 0
}

// refresh 更新一個來源：先試主要網址，失敗時依序改用備用網址。
// 內容無法通過檢查也算失敗，因此主要來源給出錯誤內容時同樣會切換。
func (m *Manager) refresh(ctx context.Context, s *source) error {
	var errs []error
	wasBackup, age := s.Backup, time.Since(s.Updated)
	for i, addr := range s.urls {
		if i == 1 && !s.Updated.IsZero() && age < max(s.every, s.after) {
			break // 現有內容還夠新，等主要來源恢復
		}
		err := m.fetch(ctx, s, i)
		if err == nil {
			switch {
			case i > 0:
				m.events.Add("warn", "feed", "%s 的主要來源無法使用，已改用備用來源 %s：%v", s.Name, host(addr), errors.Join(errs...))
			case wasBackup:
				m.events.Add("info", "feed", "%s 已恢復使用主要來源 %s", s.Name, host(addr))
			}
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		errs = append(errs, fmt.Errorf("%s：%w", host(addr), err))
	}
	err := errors.Join(errs...)
	m.mu.Lock()
	s.Error = err.Error()
	m.mu.Unlock()
	return err
}

// host 取出網址的主機名稱，讓訊息簡短。
func host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Host
}

// fetch 從第 which 個網址下載、驗證並套用，成功後才寫入快取。
func (m *Manager) fetch(ctx context.Context, s *source, which int) error {
	dl, cancel := context.WithTimeout(ctx, s.wait) // 時限只管下載，套用到核心時不可被中斷
	defer cancel()
	b, err := m.get(dl, s.urls[which], s.limit)
	if err != nil {
		return err
	}
	var sig []byte
	if s.sigKey != nil {
		if sig, err = m.get(dl, s.urls[which]+".sig", 4096); err != nil {
			return err
		}
		if err = s.sigKey(b, string(sig)); err != nil {
			return err
		}
	}
	n, err := s.apply(ctx, b)
	if err != nil {
		return err
	}
	m.setStatus(s, n, time.Now(), which)
	// 以下只影響快取。內容已經生效，因此寫入失敗不可視為來源有問題而切換到備用。
	if err := m.saveCache(s, b, sig); err != nil {
		m.events.Add("warn", "feed", "%s 已更新，但快取無法寫入，重新啟動後需要重新下載：%v", s.Name, err)
	}
	return nil
}

// saveCache 保存已生效的內容與它的來源。
func (m *Manager) saveCache(s *source, b, sig []byte) error {
	if s.pack && !bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		w.Write(b) // 寫入記憶體不會失敗
		if err := w.Close(); err != nil {
			return err
		}
		b = z.Bytes()
	}
	if err := policy.WriteFileAtomic(m.cachePath(s)+".src", []byte(s.URL)); err != nil {
		return err
	}
	if s.sigKey != nil {
		if err := policy.WriteFileAtomic(m.cachePath(s)+".sig", sig); err != nil {
			return err
		}
	}
	return policy.WriteFileAtomic(m.cachePath(s), b)
}

var errTooLarge = errors.New("內容過大")

// get 下載網址內容，超過大小上限即視為錯誤。
func (m *Manager) get(ctx context.Context, addr string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "scrubd")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("伺服器回應 %s", resp.Status)
	}
	if resp.ContentLength > limit {
		return nil, errTooLarge
	}
	var buf bytes.Buffer
	if n := resp.ContentLength; n > 0 {
		buf.Grow(int(n) + bytes.MinRead) // 大型資料一次配置，避免反覆擴充時占用數倍記憶體
	}
	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, limit+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > limit {
		return nil, errTooLarge
	}
	return buf.Bytes(), nil
}

// applyList 更新一份 IP 名單，並把所有名單合併後套用。
func (m *Manager) applyList(ctx context.Context, name string, b []byte) (int, error) {
	ps, err := ParseIPList(b, m.cfg.MaxEntries)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	all := slices.Clone(ps)
	for n, l := range m.lists {
		if n != name {
			all = append(all, l...)
		}
	}
	m.mu.RUnlock()
	if len(all) > m.cfg.MaxEntries {
		return 0, fmt.Errorf("合併後共 %d 筆，超過 %d 筆上限", len(all), m.cfg.MaxEntries)
	}
	n, err := m.guard.SetFeed(ctx, all)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	m.lists[name] = ps
	m.mu.Unlock()
	m.events.Add("info", "feed", "名單 %s 已更新，%d 筆；合併後生效 %d 筆", name, len(ps), n)
	return len(ps), nil
}

// applyKEV 更新 CVE 清單，並提醒新出現且與自家產品有關的漏洞。
func (m *Manager) applyKEV(_ context.Context, b []byte) (int, error) {
	vs, err := ParseKEV(b)
	if err != nil {
		return 0, err
	}
	hits := MatchInventory(vs, m.cfg.KEV.Inventory)
	all := make(map[string]bool, len(vs))
	for _, v := range vs {
		all[v.CVE] = true
	}
	m.mu.Lock()
	m.exploited = all
	first := m.known == nil
	if first {
		m.known = map[string]bool{}
	}
	var fresh []string
	for _, v := range hits {
		if !m.known[v.CVE] {
			m.known[v.CVE] = true
			fresh = append(fresh, v.CVE)
		}
	}
	m.vulns = hits
	m.mu.Unlock()
	switch {
	case first:
		m.events.Add("info", "feed", "CVE 清單已載入 %d 筆，其中 %d 筆與你的產品有關", len(vs), len(hits))
	case len(fresh) > 0:
		m.events.Add("alert", "feed", "新增 %d 個與你的產品有關且已遭利用的漏洞：%s", len(fresh), strings.Join(fresh[:min(10, len(fresh))], "、"))
	}
	return len(vs), nil
}

// applyRules 套用已驗證簽章的規則包；拒絕比目前更舊的版本。
func (m *Manager) applyRules(_ context.Context, b []byte) (int, error) {
	x, err := ParseBundle(b)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	cur := m.bundle
	m.mu.RUnlock()
	if cur != nil && x.Version < cur.Version {
		return 0, fmt.Errorf("規則包版本 %d 比目前的 %d 舊，已拒絕", x.Version, cur.Version)
	}
	if cur != nil && x.Version == cur.Version {
		return len(cur.Rules), nil
	}
	if err := m.reload(x); err != nil {
		return 0, fmt.Errorf("規則無法載入，沿用舊版：%w", err)
	}
	m.mu.Lock()
	m.bundle = x
	m.mu.Unlock()
	m.events.Add("info", "feed", "過濾規則包已更新到版本 %d，共 %d 條", x.Version, len(x.Rules))
	return len(x.Rules), nil
}

// Statuses 回傳所有來源的狀態。
func (m *Manager) Statuses() []Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Status, 0, len(m.sources))
	for _, s := range m.sources {
		out = append(out, s.Status)
	}
	return out
}

// CVEs 回傳與自家產品有關的漏洞，最新的在前。
func (m *Manager) CVEs() []CVE {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rules := map[string][]int{}
	if m.bundle != nil {
		for _, r := range m.bundle.Rules {
			for _, c := range r.CVE {
				rules[c] = append(rules[c], r.ID)
			}
		}
	}
	out := make([]CVE, 0, len(m.vulns))
	for _, v := range m.vulns {
		out = append(out, CVE{Vuln: v, Rules: rules[v.CVE], CRS: m.crs[v.CVE]})
	}
	slices.SortStableFunc(out, func(a, b CVE) int { return strings.Compare(b.Added, a.Added) })
	return out
}
