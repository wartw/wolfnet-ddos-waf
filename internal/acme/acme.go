// Package acme 自動申請與續期 TLS 憑證（RFC 8555），並依憑證機構的建議時間更換（RFC 9773）。
//
// 每個網域各有一張憑證，一個網域出問題不會拖累其他網域。失敗時會逐次拉長重試間隔，
// 而且次數會寫入磁碟；服務反覆重新啟動也不會把憑證機構的額度用完。
package acme

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"

	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/httpx"
	"scrubd/internal/policy"
)

const (
	issueTimeout = 5 * time.Minute  // 單次申請的上限
	idleCheck    = time.Hour        // 沒有工作時多久檢查一次，避免系統時間跳動後漏掉
	dnsRetry     = 10 * time.Minute // 網域還沒設定 DNS 時的重試間隔；不會用到憑證機構的額度
	firstBackoff = 15 * time.Minute
	maxBackoff   = 24 * time.Hour
	manualGap    = time.Minute    // 手動重試的最短間隔
	manualRenew  = 24 * time.Hour // 憑證剛核發不久時，不接受手動更新
	maxHosts     = 1000
)

// record 是一個網域需要跨重新啟動保存的狀態。
type record struct {
	CA      string    `json:"ca,omitempty"`      // 目前憑證由哪個機構核發
	Fails   int       `json:"fails,omitempty"`   // 連續失敗次數
	Last    time.Time `json:"last,omitzero"`     // 上次向憑證機構申請的時間
	Next    time.Time `json:"next,omitzero"`     // 在這之前不再嘗試
	Error   string    `json:"error,omitempty"`   // 上次失敗的原因
	RenewAt time.Time `json:"renew_at,omitzero"` // 憑證機構建議的更換時間
	AskedAt time.Time `json:"asked_at,omitzero"` // 上次詢問建議時間
	Serial  string    `json:"serial,omitempty"`  // RenewAt 屬於哪一張憑證
	Alerted bool      `json:"alerted,omitempty"` // 已提出即將到期的警示
	Method  int       `json:"method,omitempty"`  // 下次使用第幾種驗證方式
	Profile string    `json:"profile,omitempty"` // 使用哪一份 ACME 設定；空白代表設定檔的預設值
}

// Manager 是自動憑證模組。
type Manager struct {
	cfg    config.ACME
	dir    string
	events *core.Events
	client *http.Client
	alpn   bool // 網站過濾是否聽在 443，決定能不能用 TLS-ALPN-01

	// Fallback 處理連到 HTTP 連接埠的其他請求，例如轉到 HTTPS；留空時回傳 404。
	Fallback http.Handler

	lookup func(context.Context, string) error // 確認網域已設定 DNS；測試時替換

	defaults []issuer // 設定檔的憑證機構

	mu       sync.Mutex
	profiles []Profile                    // 介面建立的 ACME 設定
	users    map[string]map[string]string // 用途 → 網域 → ACME 設定編號
	state    map[string]*record
	manual   map[string]bool // 管理者要求立即處理的網域
	busy     string          // 正在申請的網域
	wake     chan struct{}

	certs  atomic.Pointer[map[string]*tls.Certificate] // 每次變更都換上新的對照表，連線時不必上鎖
	tokens sync.Map                                    // HTTP-01：路徑 → 回應內容
	alpns  sync.Map                                    // TLS-ALPN-01：網域 → *tls.Certificate
}

// New 建立自動憑證模組並載入已有的憑證。alpn 代表網站過濾聽在 443 連接埠。
func New(cfg config.ACME, dataDir string, alpn bool, ev *core.Events) (*Manager, error) {
	m := &Manager{cfg: cfg, dir: filepath.Join(dataDir, "acme"), events: ev, alpn: alpn, lookup: lookupDNS,
		defaults: defaultIssuers(cfg), users: map[string]map[string]string{}, state: map[string]*record{}, manual: map[string]bool{}, wake: make(chan struct{}, 1)}
	for _, d := range []string{"accounts", "certs"} {
		if err := os.MkdirAll(filepath.Join(m.dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	for _, ca := range cfg.CAs {
		if ca.EABKeyFile != "" {
			if _, err := readEAB(ca); err != nil {
				return nil, err
			}
		}
	}
	err := m.loadProfiles()
	if err != nil {
		return nil, err
	}
	if m.client, err = newHTTPClient(cfg.CAFile); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(m.statePath())
	if err == nil {
		err = json.Unmarshal(b, &m.state)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// 狀態檔只影響重試時間，損壞時重新開始即可，不應讓整個服務無法啟動。
		ev.Add("warn", "acme", "自動憑證的狀態檔無法讀取，已重新建立：%v", err)
		m.state = map[string]*record{}
	}
	maps.DeleteFunc(m.state, func(_ string, r *record) bool { return r == nil })
	m.certs.Store(&map[string]*tls.Certificate{})
	return m, nil
}

// newHTTPClient 建立連往憑證機構的用戶端；caFile 為額外信任的內部根憑證。
func newHTTPClient(caFile string) (*http.Client, error) {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("acme.ca_file：%w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("acme.ca_file 裡沒有可用的憑證")
		}
		t.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: t, Timeout: 60 * time.Second}, nil
}

// lookupDNS 確認網域查得到位址。
func lookupDNS(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	return err
}

// statePath 是狀態檔位置。
func (m *Manager) statePath() string { return filepath.Join(m.dir, "state.json") }

// certPath 是某網域的憑證位置；網域在加入時已檢查過格式，不會跳出目錄。
func (m *Manager) certPath(host string) string { return filepath.Join(m.dir, "certs", host+".pem") }

// SetHosts 設定某個用途需要哪些網域的憑證，以及各自使用的 ACME 設定，取代該用途原本的清單。
func (m *Manager) SetHosts(user string, hosts map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ok := map[string]string{}
	for h, profile := range hosts {
		if config.IsDNSName(h) && len(ok) < maxHosts {
			ok[h] = profile
		}
	}
	m.users[user] = ok
	old, next := *m.certs.Load(), map[string]*tls.Certificate{}
	for h, profile := range m.hostsLocked() {
		if c := old[h]; c != nil {
			next[h] = c
		} else if c, err := loadPair(m.certPath(h), h); err == nil {
			next[h] = c
		} else if !errors.Is(err, fs.ErrNotExist) {
			m.events.Add("warn", "acme", "%s 的憑證無法讀取，將重新申請：%v", h, err)
		}
		if st := m.state[h]; st == nil {
			m.state[h] = &record{Profile: profile}
		} else if st.Profile != profile {
			m.resetLocked(h, profile) // 換了設定，不必等原本的重試時間
		}
	}
	m.certs.Store(&next)
	m.poke()
}

// hostsLocked 列出所有需要憑證的網域與使用的設定。同一個網域有多種用途時，以網站的選擇為準，
// 因為其他用途沒有自選的設定。呼叫者必須持有鎖。
func (m *Manager) hostsLocked() map[string]string {
	out := map[string]string{}
	for _, hs := range m.users {
		for h, profile := range hs {
			out[h] = cmp.Or(out[h], profile)
		}
	}
	return out
}

// poke 要求主迴圈立即重新檢查。
func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// loadPair 讀取憑證與私鑰，並確認確實屬於 host。過期的憑證也會回傳，由更新流程處理。
func loadPair(path, host string) (*tls.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair(b, b)
	if err != nil {
		return nil, err
	}
	return &c, c.Leaf.VerifyHostname(host)
}

// normalize 把 SNI 轉成設定使用的寫法。
func normalize(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// Certificate 依 SNI 找出有效的憑證；沒有時回傳 nil。
func (m *Manager) Certificate(hello *tls.ClientHelloInfo) *tls.Certificate {
	c := (*m.certs.Load())[normalize(hello.ServerName)]
	if c == nil || time.Now().After(c.Leaf.NotAfter) {
		return nil
	}
	return c
}

// Challenge 回傳 TLS-ALPN-01 驗證用的憑證；不是驗證連線時回傳 nil。
func (m *Manager) Challenge(hello *tls.ClientHelloInfo) *tls.Certificate {
	if len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != acme.ALPNProto {
		return nil
	}
	c, _ := m.alpns.Load(normalize(hello.ServerName))
	cert, _ := c.(*tls.Certificate)
	return cert
}

// Name 回傳模組名稱。
func (m *Manager) Name() string { return "自動憑證" }

// Run 啟動 HTTP 服務並持續檢查憑證，直到 ctx 結束。
func (m *Manager) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); m.loop(ctx) }()
	err := httpx.ServePlain(ctx, m.cfg.HTTPListen, m)
	cancel()
	<-done
	return err
}

// ServeHTTP 回應 HTTP-01 驗證，其他請求交給 Fallback。
func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		if v, ok := m.tokens.Load(r.URL.Path); ok {
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(v.(string)))
			return
		}
	}
	if m.Fallback != nil {
		m.Fallback.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

// loop 依序處理到期的網域，然後等到下一個時間點。同時只申請一張，避免瞬間用完額度。
func (m *Manager) loop(ctx context.Context) {
	for ctx.Err() == nil {
		wait := idleCheck
		m.mu.Lock()
		hosts := slices.Sorted(maps.Keys(m.hostsLocked()))
		m.mu.Unlock()
		for _, h := range hosts {
			if ctx.Err() != nil {
				return
			}
			wait = min(wait, m.check(ctx, h))
		}
		select {
		case <-ctx.Done():
		case <-m.wake:
		case <-time.After(max(wait, time.Second)):
		}
	}
}

// check 處理單一網域，回傳多久之後要再檢查。
func (m *Manager) check(ctx context.Context, host string) time.Duration {
	m.mu.Lock()
	st := m.state[host]
	profile, used := m.hostsLocked()[host]
	if st == nil || !used { // 等待期間已被移除
		m.mu.Unlock()
		return idleCheck
	}
	force := m.manual[host]
	delete(m.manual, host)
	rec, from := *st, m.issuersLocked(profile)
	m.mu.Unlock()

	cert, now := (*m.certs.Load())[host], time.Now()
	if cert != nil {
		m.refreshARI(ctx, host, cert.Leaf, &rec)
	}
	due := dueTime(host, cert, rec, from)
	if cert != nil {
		m.warnExpiry(host, cert.Leaf, &rec)
	}
	if !force {
		if at := later(due, rec.Next); now.Before(at) {
			m.save(host, rec)
			return at.Sub(now)
		}
	}
	m.setBusy(host)
	defer m.setBusy("")
	ictx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()
	m.attempt(ictx, host, from, &rec)
	if ctx.Err() != nil {
		return 0 // 服務正在停止，不把中斷算成失敗
	}
	m.save(host, rec)
	return time.Second
}

// later 回傳較晚的時間。
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// dueTime 決定何時該申請。零值代表現在就要。
func dueTime(host string, cert *tls.Certificate, rec record, from []issuer) time.Time {
	if cert == nil {
		return time.Time{}
	}
	// 更換過憑證機構（例如從測試環境改為正式環境）時要重新申請。
	if rec.CA != "" && !slices.ContainsFunc(from, func(x issuer) bool { return x.url == rec.CA }) {
		return time.Time{}
	}
	leaf := cert.Leaf
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	if rec.Serial == serial(leaf) && !rec.RenewAt.IsZero() {
		// 不論憑證機構怎麼建議，都要留下六分之一的時間處理失敗。
		if last := leaf.NotAfter.Add(-life / 6); rec.RenewAt.After(last) {
			return last
		}
		return rec.RenewAt
	}
	// 用掉三分之二就更換，不寫死天數；再依網域錯開，避免同時送出大量申請。
	return leaf.NotBefore.Add(life*2/3 - spread(host, life/30))
}

// spread 依網域名稱產生固定的錯開時間，範圍為 0 到 d。
func spread(host string, d time.Duration) time.Duration {
	h := uint32(2166136261)
	for _, c := range []byte(host) {
		h = (h ^ uint32(c)) * 16777619
	}
	return time.Duration(float64(d) * float64(h) / (1 << 32))
}

// serial 是憑證序號的文字形式。
func serial(c *x509.Certificate) string { return c.SerialNumber.Text(16) }

// warnExpiry 在續期一直失敗、憑證快要到期時提出一次警示。
func (m *Manager) warnExpiry(host string, leaf *x509.Certificate, rec *record) {
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	if rec.Fails > 0 && !rec.Alerted && time.Until(leaf.NotAfter) < life/6 {
		rec.Alerted = true
		m.events.Add("alert", "acme", "%s 的憑證將在 %s 到期，續期仍然失敗：%s", host, leaf.NotAfter.Local().Format("2006-01-02 15:04"), rec.Error)
	}
}

// attempt 申請一次並更新紀錄。
func (m *Manager) attempt(ctx context.Context, host string, from []issuer, rec *record) {
	if err := m.lookup(ctx, host); err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			// 還沒設定 DNS 就去申請一定失敗，而且會用掉憑證機構的額度。
			if msg := "網域沒有 DNS 紀錄，請先把它指向這台主機"; rec.Error != msg {
				rec.Error = msg
				m.events.Add("warn", "acme", "%s 尚未申請憑證：%s", host, msg)
			}
			rec.Next = time.Now().Add(dnsRetry)
			return
		}
		// 其他查詢錯誤可能只是本機 DNS 的問題，仍交由憑證機構判斷。
	}
	rec.Last = time.Now()
	c, ca, err := m.obtain(ctx, host, from, rec.Method)
	if err != nil {
		rec.Fails++
		rec.Method++ // 下次換另一種驗證方式
		rec.Error = shorten(err.Error())
		wait := min(firstBackoff<<min(rec.Fails-1, 10), maxBackoff)
		if unreachable(err) {
			// 例如剛開機、網路還沒就緒。沒有用到憑證機構的額度，可以早一點重試。
			wait = min(time.Minute<<min(rec.Fails-1, 10), time.Hour)
		}
		if d, limited := acme.RateLimit(err); limited {
			wait = max(wait, min(d, 7*24*time.Hour))
		}
		rec.Next = time.Now().Add(wait)
		if ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			m.events.Add("warn", "acme", "%s 申請憑證失敗，%s 後重試：%s", host, wait.Round(time.Minute), rec.Error)
		}
		return
	}
	// 至少間隔一小時，避免系統時間錯誤或憑證期限異常時不斷重新申請。
	*rec = record{CA: ca, Profile: rec.Profile, Last: rec.Last, Method: rec.Method, Next: time.Now().Add(time.Hour)}
	m.mu.Lock()
	if _, used := m.hostsLocked()[host]; used { // 申請期間可能已被移除
		next := maps.Clone(*m.certs.Load())
		next[host] = c
		m.certs.Store(&next)
	}
	m.mu.Unlock()
	m.events.Add("info", "acme", "%s 已取得憑證，由 %s 核發，有效至 %s", host, issuerName(c.Leaf), c.Leaf.NotAfter.Local().Format("2006-01-02"))
}

// unreachable 判斷失敗是否只是連不上憑證機構，而不是被拒絕。
func unreachable(err error) bool {
	var (
		ue *url.Error
		pe *acme.Error
		ae *acme.AuthorizationError
	)
	return errors.As(err, &ue) && !errors.As(err, &pe) && !errors.As(err, &ae)
}

// shorten 限制錯誤訊息長度；內容來自外部，不可無限制保存。
func shorten(s string) string {
	s = strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if r < ' ' {
			return ' '
		}
		return r
	}, s), "")
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "…"
	}
	return s
}

// issuerName 是核發者的名稱。
func issuerName(c *x509.Certificate) string {
	org := strings.Join(c.Issuer.Organization, " ")
	return strings.TrimSpace(cmp.Or(org, c.Issuer.CommonName))
}

// setBusy 標示正在申請的網域。
func (m *Manager) setBusy(host string) {
	m.mu.Lock()
	m.busy = host
	m.mu.Unlock()
}

// save 更新狀態；內容有變才寫入磁碟。
func (m *Manager) save(host string, rec record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.state[host]; old != nil {
		if old.Profile != rec.Profile { // 處理期間管理者換了設定，這次的結果不可蓋掉新的狀態
			rec = record{CA: rec.CA, Profile: old.Profile, Last: rec.Last, Next: rec.Last}
			if !rec.Last.IsZero() {
				rec.Next = rec.Last.Add(manualGap)
			}
		}
		if *old == rec {
			return
		}
	}
	m.state[host] = &rec
	b, err := json.MarshalIndent(m.state, "", " ")
	if err == nil {
		err = policy.WriteFileAtomic(m.statePath(), b)
	}
	if err != nil {
		m.events.Add("warn", "acme", "自動憑證的狀態無法寫入磁碟：%v", err)
	}
}

// Status 是一個網域的憑證狀態。
type Status struct {
	Host     string    `json:"host"`
	Profile  string    `json:"profile"` // ACME 設定的名稱；空白代表預設
	Users    []string  `json:"users"`
	State    string    `json:"state"` // valid、pending、error、busy
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"not_after,omitzero"`
	RenewAt  time.Time `json:"renew_at,omitzero"`
	NextTry  time.Time `json:"next_try,omitzero"`
	Error    string    `json:"error"`
}

// Statuses 列出所有網域的憑證狀態。
func (m *Manager) Statuses() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	certs, out := *m.certs.Load(), []Status{}
	hosts := m.hostsLocked()
	for _, h := range slices.Sorted(maps.Keys(hosts)) {
		s := Status{Host: h, State: "pending"}
		if p := m.profileLocked(hosts[h]); p != nil {
			s.Profile = p.Name
		}
		for u, hs := range m.users {
			if _, ok := hs[h]; ok {
				s.Users = append(s.Users, u)
			}
		}
		slices.Sort(s.Users)
		rec := record{}
		if r := m.state[h]; r != nil {
			rec = *r
		}
		c := certs[h]
		if c != nil && time.Now().Before(c.Leaf.NotAfter) {
			s.State, s.Issuer, s.NotAfter = "valid", issuerName(c.Leaf), c.Leaf.NotAfter
			s.RenewAt = dueTime(h, c, rec, m.issuersLocked(hosts[h]))
		}
		if rec.Error != "" {
			s.State, s.Error, s.NextTry = "error", rec.Error, rec.Next
		}
		if m.busy == h {
			s.State = "busy"
		}
		out = append(out, s)
	}
	return out
}

// Retry 立即重試或更新某個網域。為了保護憑證機構的額度，太頻繁時會拒絕。
func (m *Manager) Retry(host string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.hostsLocked()[host]; !ok {
		return errors.New("沒有這個網域")
	}
	rec, c := m.state[host], (*m.certs.Load())[host]
	switch {
	case m.busy == host || m.manual[host]:
		return errors.New("正在申請，請稍候")
	case rec != nil && time.Since(rec.Last) < manualGap:
		return errors.New("剛剛才申請過，請一分鐘後再試")
	case rec != nil && rec.Error == "" && c != nil && time.Since(c.Leaf.NotBefore) < manualRenew:
		return errors.New("這張憑證是 24 小時內核發的，不需要更新")
	}
	m.manual[host] = true
	m.poke()
	return nil
}

// HasBackup 回傳設定檔是否填寫了一個以上的憑證機構。
func (m *Manager) HasBackup() bool { return len(m.cfg.CAs) > 1 }

// Staging 回傳是否使用測試環境；測試環境的憑證不受瀏覽器信任。
func (m *Manager) Staging() bool { return m.cfg.Staging }
