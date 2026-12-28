// Package admin 是 WEB 管理介面：一律 HTTPS、密碼加動態碼登入，並把所有變更寫入稽核。
package admin

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"scrubd/internal/accel"
	"scrubd/internal/acme"
	"scrubd/internal/analysis"
	"scrubd/internal/appctl"
	"scrubd/internal/audit"
	"scrubd/internal/authn"
	"scrubd/internal/autoopen"
	"scrubd/internal/bastion"
	"scrubd/internal/cases"
	"scrubd/internal/certstore"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/dhcp"
	"scrubd/internal/dnsfilter"
	"scrubd/internal/edr"
	"scrubd/internal/engine"
	"scrubd/internal/feed"
	"scrubd/internal/geo"
	"scrubd/internal/httpx"
	"scrubd/internal/loginguard"
	"scrubd/internal/netguard"
	"scrubd/internal/notify"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
	"scrubd/internal/qos"
	"scrubd/internal/sample"
	"scrubd/internal/scrub"
	"scrubd/internal/sdwan"
	"scrubd/internal/settings"
	"scrubd/internal/syslogd"
	"scrubd/internal/tlsinspect"
	"scrubd/internal/vulnscan"
	"scrubd/internal/webfilter"
)

//go:embed web
var webFS embed.FS

// Deps 是管理介面需要存取的模組；未啟用的模組為 nil。
type Deps struct {
	Node     string
	Version  string
	Backend  platform.Backend
	Guard    *scrub.Guard
	Engine   *scrub.Engine
	Modes    *engine.Store // 清洗引擎的模式切換
	Policy   *policy.Store
	Feeds    *feed.Manager
	Web      *webfilter.Filter
	Certs    *acme.Manager
	Bastion  *bastion.Server
	DNS      *dnsfilter.Client
	DHCP     *dhcp.Manager
	Samples  *sample.Recorder
	Apps     *appctl.Engine
	Inspect  *tlsinspect.Proxy
	Geo      *geo.DB
	Analysis *analysis.Analyzer
	Syslog   *core.Ref[syslogd.Server]   // 可在執行中開關，因此每次使用都要以 Get 取得
	Vulns    *core.Ref[vulnscan.Scanner] // 同上
	Settings *settings.Store
	EDR      *edr.Server
	Cases    *cases.Manager
	Notify   *notify.Notifier
	SDWAN    *sdwan.Manager
	QoS      *qos.Manager
	Ports    *autoopen.Manager
	Netguard *netguard.Manager
	Gateway  bool
	Events   *core.Events
	Log      *audit.Log

	// 封包樣本掃描；兩者同時啟用或同時為 nil。
	Scans *sample.Scanner
	Accel *accel.Accel
}

// Server 是管理介面模組。
type Server struct {
	cfg      config.Admin
	d        Deps
	cert     tls.Certificate
	accounts atomic.Pointer[accounts] // 可在執行中修改
	sess     *httpx.Sessions[config.AdminUser]
	totp     *authn.TOTPVerifier
	fails    *authn.Failures   // 各帳號的動態碼錯誤次數
	gate     *loginguard.Store // 允許的來源與登入失敗封鎖
	logins   chan struct{}     // 同時處理的登入數，避免密碼雜湊計算被當成攻擊手段
	verify   chan struct{}
	started  time.Time
	handler  http.Handler
	Finger   string
}

// New 建立管理介面。
func New(cfg config.Admin, dataDir string, d Deps) (*Server, error) {
	s := &Server{cfg: cfg, d: d, sess: httpx.NewSessions[config.AdminUser]("scrubd"),
		totp: authn.NewTOTPVerifier(), fails: authn.NewFailures(5, 15*time.Minute),
		logins: make(chan struct{}, 8), verify: make(chan struct{}, 1), started: time.Now()}
	s.setUsers(cfg.Users)
	var err error
	if s.cert, s.Finger, err = httpx.LoadCert(cfg.TLSCert, cfg.TLSKey, dataDir, "admin", cfg.Listen); err != nil {
		return nil, err
	}
	if s.gate, err = loginguard.Open(filepath.Join(dataDir, "admin-access.json")); err != nil {
		d.Events.Add("alert", "admin", "%v", err) // 仍可從本機連入修正，不因此停止其他防護
	}
	s.handler = s.admitted(s.routes())
	return s, nil
}

// Name 回傳模組名稱。
func (s *Server) Name() string { return "管理介面" }

// Run 啟動 HTTPS 服務直到 ctx 結束。
func (s *Server) Run(ctx context.Context) error {
	s.d.Events.Add("info", "admin", "管理介面 https://%s 已啟動，憑證指紋 %s", s.cfg.Listen, s.Finger)
	return httpx.Serve(ctx, s.cfg.Listen, s.cert, s.auto(), s.gate.Admit, s.handler)
}

// auto 提供自動申請的憑證；沒有啟用時回傳 nil。
func (s *Server) auto() httpx.CertSource {
	if s.d.Certs == nil || s.cfg.ACMEHost == "" {
		return nil
	}
	return s.d.Certs.Certificate
}

// errOff 代表所需模組未啟用。
var errOff = httpx.APIError{Code: http.StatusNotFound, Msg: "這個功能沒有啟用"}

// call 是一次已通過驗證的 API 呼叫。
type call struct {
	w    http.ResponseWriter
	r    *http.Request
	sess httpx.Session[config.AdminUser]
}

// handlerFunc 處理 API 呼叫；回傳值會編碼成 JSON，回傳 nil, nil 代表已自行寫入回應。
type handlerFunc func(c call) (any, error)

// ok 是沒有內容可回傳時的回應。
var ok = map[string]bool{"ok": true}

// routes 建立所有路由。每條 API 都必須標明需要的角色，沒有預設值。
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	httpx.Static(mux, webFS, "web")
	mux.HandleFunc("POST /api/login", s.login)

	view := func(pattern string, h handlerFunc) { mux.Handle(pattern, s.guarded(roleViewer, h)) }
	admin := func(pattern string, h handlerFunc) { mux.Handle(pattern, s.guarded(roleAdmin, h)) }

	view("POST /api/logout", s.logout)
	view("GET /api/session", s.whoami)
	view("GET /api/overview", s.overview)
	view("GET /api/events", func(call) (any, error) { return s.d.Events.Recent(), nil })
	view("GET /api/blocks", func(call) (any, error) {
		list, suspects := s.d.Guard.List(), s.d.Guard.Suspects(100)
		var from []netip.Addr
		for _, e := range list {
			from = append(from, e.Prefix.Addr())
		}
		for _, e := range suspects {
			from = append(from, e.Prefix.Addr())
		}
		return map[string]any{"blocks": list, "suspects": suspects, "dry_run": s.d.Guard.DryRun(), "origins": s.origins(from)}, nil
	})
	view("GET /api/engine", s.getEngine)
	view("GET /api/policy", s.getPolicy)
	view("GET /api/ports", s.getPorts)
	view("GET /api/qos", s.getQoS)
	view("GET /api/feeds", s.getFeeds)
	view("GET /api/geo", s.getGeo)
	view("GET /api/geo/asns", s.searchASN)
	view("GET /api/geo/lookup", s.lookupGeo)
	view("GET /api/bastion", s.getBastion)
	view("GET /api/audit", s.getAudit)
	view("GET /api/dns", s.getDNS)
	view("GET /api/apps", s.getApps)
	view("GET /api/inspect", s.getInspect)
	view("GET /api/web", s.getWeb)
	view("GET /api/certs", s.getCerts)
	view("GET /api/inspect/ca.crt", s.downloadCA)
	view("GET /api/analysis", s.getAnalysis)
	view("GET /api/reports", s.listReports)
	view("GET /api/reports/{id}", s.getReport)
	view("GET /api/reports/{id}/{format}", s.downloadReport)
	view("GET /api/syslog", s.getSyslog)
	view("GET /api/syslog/server.crt", s.downloadSyslogCert)
	view("GET /api/sdwan", s.getSDWAN)
	s.netguardRoutes(view, admin)

	admin("POST /api/blocks", s.addBlock)
	admin("POST /api/blocks/remove", s.removeBlock)
	admin("POST /api/engine", s.tryEngine)
	admin("POST /api/engine/confirm", s.confirmEngine)
	admin("POST /api/engine/revert", s.revertEngine)
	admin("POST /api/policy", s.tryPolicy)
	admin("POST /api/qos", s.setQoS)
	admin("POST /api/policy/confirm", s.confirmPolicy)
	admin("POST /api/policy/revert", s.revertPolicy)
	admin("POST /api/sdwan", s.trySDWAN)
	admin("POST /api/sdwan/confirm", s.confirmSDWAN)
	admin("POST /api/sdwan/revert", s.revertSDWAN)
	admin("POST /api/feeds/refresh", s.refreshFeeds)
	admin("POST /api/bastion/kill", s.killSession)
	admin("POST /api/audit/verify", s.verifyAudit)
	admin("POST /api/dns/protection", s.setDNSProtection)
	admin("POST /api/dns/block", s.setDNSBlock)
	// 查詢紀錄會透露每台裝置去過哪些網站，只開放給管理員。
	admin("GET /api/dns/queries", s.dnsQueries)
	// 連線紀錄同樣會透露每台裝置使用的服務。
	admin("GET /api/apps/flows", s.appFlows)
	admin("POST /api/web/sites", s.setSites)
	admin("POST /api/certs/retry", s.retryCert)
	admin("POST /api/certs/files", s.putCertFile)
	admin("POST /api/certs/files/delete", s.deleteCertFile)
	admin("POST /api/certs/profiles", s.putProfile)
	admin("POST /api/certs/profiles/delete", s.deleteProfile)
	// 攻擊紀錄含有訪客的位址與請求內容。
	admin("GET /api/web/attacks", s.webAttacks)
	// 錄影與封包樣本可能含有機密內容，只開放給管理員。
	admin("GET /api/recordings", s.listRecordings)
	admin("GET /api/recordings/{name}", s.downloadRecording)
	admin("GET /api/samples", s.listSamples)
	admin("POST /api/analysis/run", s.runAnalysis)
	admin("POST /api/reports", s.createReport)
	// 其他設備的原始日誌可能含有帳號與內部資訊。
	admin("GET /api/syslog/search", s.searchSyslog)
	admin("GET /api/samples/{name}", s.downloadSample)
	admin("GET /api/scan", s.getScan)
	admin("POST /api/scan", s.startScan)
	admin("POST /api/scan/stop", s.stopScan)
	admin("POST /api/accel/test", s.testAccel)

	// 名單會透露管理者的所在位置，只開放給管理員。
	admin("GET /api/access", s.getAccess)
	admin("POST /api/access", s.setAccess)
	admin("POST /api/access/unban", s.unbanLogin)

	s.xdrRoutes(mux)
	s.dhcpRoutes(view, admin)
	s.settingsRoutes(view, admin)

	// 弱點清單等於攻擊指南，連檢視都只開放給管理員。
	admin("GET /api/vulns", s.getVulns)
	admin("GET /api/vulns/finding", s.getVuln)
	admin("GET /api/vulns/export.csv", s.exportVulns)
	admin("POST /api/vulns/scan", s.startVulnScan)
	admin("POST /api/vulns/cancel", s.cancelVulnScan)
	admin("POST /api/vulns/schedule", s.setVulnSchedule)
	admin("POST /api/vulns/accept", s.acceptVuln)
	admin("POST /api/vulns/forget", s.forgetVulnHost)
	admin("POST /api/vulns/refresh", s.refreshVulnDB)

	return httpx.Harden(mux)
}

// guarded 檢查登入狀態與角色，並統一處理回應與錯誤。need 是需要的最低角色。
func (s *Server) guarded(need int, h handlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x, loggedIn := s.sess.Get(r, r.Header.Get("X-Background") == "")
		if !loggedIn || !s.valid(x.User) {
			httpx.WriteError(w, httpx.APIError{Code: http.StatusUnauthorized, Msg: "請先登入"})
			return
		}
		if roleLevel(x.User.Role) < need {
			httpx.WriteError(w, httpx.APIError{Code: http.StatusForbidden, Msg: "你的帳號沒有這項權限"})
			return
		}
		v, err := h(call{w, r, x})
		if err != nil {
			httpx.WriteError(w, err)
		} else if v != nil {
			httpx.WriteJSON(w, http.StatusOK, v)
		}
	})
}

// audited 先寫入稽核再執行變更；稽核寫不進去就不執行，執行失敗也會留下紀錄。
func (s *Server) audited(c call, action, object, detail string, fn func() error) error {
	rec := audit.Record{Actor: c.sess.User.Name, Action: action, Object: object, Source: c.sess.Source, Detail: detail}
	if err := s.d.Log.Write(rec); err != nil {
		return err
	}
	if err := fn(); err != nil {
		rec.Action, rec.Detail = action+".failed", err.Error()
		return errors.Join(err, s.d.Log.Write(rec))
	}
	return nil
}

// login 驗證密碼與動態碼。所有失敗都回傳相同訊息。
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Password, Code string }
	if err := httpx.Decode(r, &in); err != nil {
		httpx.WriteError(w, err)
		return
	}
	src := httpx.Source(r)
	if s.gate.Paused(src) {
		httpx.WriteError(w, httpx.APIError{Code: http.StatusTooManyRequests, Msg: "失敗次數過多，請稍後再試"})
		return
	}
	select {
	case s.logins <- struct{}{}:
		defer func() { <-s.logins }()
	default:
		httpx.WriteError(w, httpx.APIError{Code: http.StatusTooManyRequests, Msg: "系統忙碌，請稍後再試"})
		return
	}
	u, known := s.accounts.Load().find(in.User)
	passed := authn.VerifyPassword(u.PasswordHash, in.Password) && known
	if passed {
		// 密碼正確但動態碼錯誤，代表密碼可能外洩；依帳號計數，換 IP 也躲不掉。
		tk := "totp:" + u.Name
		passed = !s.fails.Locked(tk) && s.totp.Verify(u.Name, u.TOTPSecret, in.Code)
		if passed {
			s.fails.Reset(tk)
		} else if s.fails.Add(tk) {
			s.d.Events.Add("alert", "admin", "管理帳號 %s 動態碼連續錯誤，暫時鎖定；其密碼可能已外洩", u.Name)
		}
	}
	if !passed {
		httpx.WriteError(w, s.loginFailed(r))
		return
	}
	s.gate.Succeed(src)
	if err := s.d.Log.Write(audit.Record{Actor: u.Name, Action: "admin.login", Source: src.String()}); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.d.Events.Incident(core.Incident{Source: platform.SourceOf(src), Kind: core.KindLoginOK, Module: "admin", Target: u.Name})
	s.sess.Create(w, u, src.String())
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"user": u.Name, "role": u.Role})
}

// logout 登出。
func (s *Server) logout(c call) (any, error) {
	s.sess.Drop(c.w, c.r)
	return ok, nil
}

// whoami 回傳目前登入者與已啟用的功能，供介面決定顯示哪些頁面。
func (s *Server) whoami(c call) (any, error) {
	return map[string]any{
		"user": c.sess.User.Name, "role": c.sess.User.Role, "node": s.d.Node, "version": s.d.Version,
		"backend": s.d.Backend.Name(), "caps": s.d.Backend.Caps(), "dry_run": s.d.Guard.DryRun(),
		"features": map[string]bool{"scrub": s.d.Engine != nil, "engine": s.d.Modes != nil, "policy": s.d.Policy != nil, "feeds": s.d.Feeds != nil,
			"web": s.d.Web != nil, "certs": s.d.Certs != nil || s.d.Web != nil, "bastion": s.d.Bastion != nil, "dns": s.d.DNS != nil, "dhcp": s.d.DHCP != nil, "samples": s.d.Samples != nil, "apps": s.d.Apps != nil, "inspect": s.d.Inspect != nil, "geo": s.d.Geo != nil,
			"cases": s.d.Cases != nil, "edr": s.d.EDR != nil, "notify": s.d.Notify != nil, "analysis": s.d.Analysis != nil, "vulns": s.d.Vulns.Get() != nil, "syslog": s.d.Syslog.Get() != nil, "settings": s.d.Settings != nil, "sdwan": s.d.SDWAN != nil, "qos": s.d.QoS != nil, "netguard": s.d.Netguard != nil},
	}, nil
}

// overview 回傳總覽頁資料。
func (s *Server) overview(call) (any, error) {
	out := map[string]any{"backend": s.d.Backend.Name(), "blocks": len(s.d.Guard.List()), "uptime": int(time.Since(s.started).Seconds()), "dry_run": s.d.Guard.DryRun()}
	if s.d.Engine != nil {
		snap, rate, hist := s.d.Engine.Status()
		out["rate"], out["history"], out["talkers"] = rate, hist, snap.Talkers
		from := make([]netip.Addr, len(snap.Talkers))
		for i, t := range snap.Talkers {
			from[i] = t.Addr
		}
		out["origins"] = s.origins(from)
		out["conns"], out["tracked"], out["track_max"] = snap.TotalConn, snap.Tracked, snap.TrackMax
	}
	if s.d.Web != nil {
		out["web"] = s.d.Web.Stats()
	}
	if s.d.Bastion != nil {
		out["sessions"] = len(s.d.Bastion.Sessions())
	}
	if s.d.Samples != nil {
		out["samples"] = s.d.Samples.Count()
	}
	return out, nil
}

// addBlock 手動封鎖。
func (s *Server) addBlock(c call) (any, error) {
	var in struct {
		Prefix  string `json:"prefix"`
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	p, err := netip.ParsePrefix(in.Prefix)
	if err != nil {
		a, aerr := netip.ParseAddr(in.Prefix)
		if aerr != nil {
			return nil, httpx.Bad(errors.New("請輸入正確的 IP 或網段"))
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if in.Minutes < 1 || in.Minutes > 525600 || len(in.Reason) > 200 {
		return nil, httpx.Bad(errors.New("時間或原因不合法"))
	}
	if policy.NormalizePrefix(p).Contains(httpx.Source(c.r)) {
		return nil, httpx.Bad(errors.New("這會封鎖你自己目前的連線"))
	}
	reason := "手動封鎖"
	if in.Reason != "" {
		reason += "：" + in.Reason
	}
	err = s.audited(c, "admin.block", p.String(), in.Reason, func() error {
		err := s.d.Guard.Block(c.r.Context(), p, time.Duration(in.Minutes)*time.Minute, "admin", reason)
		if errors.Is(err, scrub.ErrAllowlisted) || errors.Is(err, scrub.ErrTooWide) || errors.Is(err, scrub.ErrFull) {
			return httpx.Bad(err)
		}
		return err
	})
	return ok, err
}

// removeBlock 解除封鎖。
func (s *Server) removeBlock(c call) (any, error) {
	var in struct {
		Prefix netip.Prefix `json:"prefix"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if !in.Prefix.IsValid() {
		return nil, httpx.Bad(errors.New("網段不合法"))
	}
	if err := s.d.Guard.Unblock(c.r.Context(), in.Prefix, c.sess.User.Name); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// getPolicy 回傳目前的防火牆與轉發規則、各規則命中量，以及可選的網路介面。
func (s *Server) getPolicy(call) (any, error) {
	if s.d.Policy == nil {
		return nil, errOff
	}
	out := struct {
		policy.State
		Hits       []platform.RuleHit `json:"hits"`
		Interfaces []string           `json:"interfaces"`
		Gateway    bool               `json:"gateway"` // 目前是否為閘道模式，決定能不能使用轉送規則
	}{Gateway: s.d.Gateway, State: s.d.Policy.Get(), Interfaces: []string{}}
	if s.d.Engine != nil {
		snap, _, _ := s.d.Engine.Status()
		// 剛套用新規則時，觀測結果可能還是舊規則的，數量不符就先不顯示。
		if len(snap.RuleHits) == len(out.Policy.Rules) {
			out.Hits = snap.RuleHits
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 {
			out.Interfaces = append(out.Interfaces, i.Name)
		}
	}
	return out, nil
}

// tryPolicy 套用新規則並開始倒數確認。
func (s *Server) tryPolicy(c call) (any, error) {
	if s.d.Policy == nil {
		return nil, errOff
	}
	var p policy.Policy
	if err := httpx.Decode(c.r, &p); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	if err := s.checkGeo(p); err != nil {
		return nil, httpx.Bad(err)
	}
	if p.DNS.Enabled && s.d.DNS != nil && !s.d.Policy.Get().Policy.DNS.Enabled {
		if err := s.d.DNS.Ready(c.r.Context()); err != nil {
			return nil, httpx.Bad(err)
		}
	}
	detail, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	// 套用不隨瀏覽器斷線而中止，避免只做一半。
	ctx := context.WithoutCancel(c.r.Context())
	if err := s.audited(c, "policy.try", "", string(detail), func() error { return s.d.Policy.Try(ctx, p) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return s.d.Policy.Get(), nil
}

// checkGeo 在資料尚未就緒時拒絕使用國家與 ASN 的規則。
// 這時套用的話，封鎖規則不會生效，「只放行某國」則會把所有人擋在外面。
func (s *Server) checkGeo(p policy.Policy) error {
	country, asn := p.GeoUse()
	if !country && !asn {
		return nil
	}
	if s.d.Geo == nil {
		return errors.New("請先到「系統設定」啟用動態名單與國家資料，才能使用國家與 ASN")
	}
	haveCountry, haveASN := s.d.Geo.Ready()
	if (country && !haveCountry) || (asn && !haveASN) {
		return errors.New("國家或 ASN 資料尚未下載完成，請到「動態名單與 CVE」查看狀態")
	}
	return nil
}

// origins 查出位址的國家與 ASN，以位址為鍵；未啟用時回傳 nil。
func (s *Server) origins(from []netip.Addr) map[netip.Addr]geo.Info {
	if s.d.Geo == nil {
		return nil
	}
	out := make(map[netip.Addr]geo.Info, len(from))
	for _, a := range from {
		if i := s.d.Geo.Lookup(a); i != (geo.Info{}) {
			out[a] = i
		}
	}
	return out
}

// getGeo 列出可選的國家，以及 ids 指定的 ASN 名稱。
func (s *Server) getGeo(c call) (any, error) {
	if s.d.Geo == nil {
		return nil, errOff
	}
	var ids []uint32
	if q := c.r.URL.Query().Get("ids"); q != "" {
		for part := range strings.SplitSeq(q, ",") {
			n, err := strconv.ParseUint(part, 10, 32)
			if err != nil || len(ids) >= 1000 {
				return nil, httpx.Bad(errors.New("ASN 不合法或過多"))
			}
			ids = append(ids, uint32(n))
		}
	}
	country, asn := s.d.Geo.Ready()
	return map[string]any{"countries": s.d.Geo.Countries(), "asns": s.d.Geo.ASNs(ids), "country_ready": country, "asn_ready": asn}, nil
}

// searchASN 以編號或名稱搜尋 ASN。
func (s *Server) searchASN(c call) (any, error) {
	if s.d.Geo == nil {
		return nil, errOff
	}
	return s.d.Geo.SearchASN(c.r.URL.Query().Get("q"), 50), nil
}

// lookupGeo 查詢單一位址屬於哪個國家與 ASN。
func (s *Server) lookupGeo(c call) (any, error) {
	if s.d.Geo == nil {
		return nil, errOff
	}
	a, err := netip.ParseAddr(c.r.URL.Query().Get("ip"))
	if err != nil {
		return nil, httpx.Bad(errors.New("請輸入正確的 IP"))
	}
	return s.d.Geo.Lookup(a), nil
}

// confirmPolicy 確認保留新規則。
func (s *Server) confirmPolicy(c call) (any, error) {
	if s.d.Policy == nil {
		return nil, errOff
	}
	if err := s.audited(c, "policy.confirm", "", "", s.d.Policy.Confirm); err != nil {
		return nil, httpx.Bad(err)
	}
	return s.d.Policy.Get(), nil
}

// revertPolicy 放棄尚未確認的規則。
func (s *Server) revertPolicy(c call) (any, error) {
	if s.d.Policy == nil {
		return nil, errOff
	}
	if err := s.audited(c, "policy.revert", "", "", s.d.Policy.Revert); err != nil {
		return nil, httpx.Bad(err)
	}
	return s.d.Policy.Get(), nil
}

// getFeeds 回傳動態名單與 CVE 狀態。
func (s *Server) getFeeds(call) (any, error) {
	if s.d.Feeds == nil {
		return nil, errOff
	}
	return map[string]any{"sources": s.d.Feeds.Statuses(), "cves": s.d.Feeds.CVEs()}, nil
}

// refreshFeeds 要求立即更新名單。
func (s *Server) refreshFeeds(c call) (any, error) {
	if s.d.Feeds == nil {
		return nil, errOff
	}
	return ok, s.audited(c, "feeds.refresh", "", "", func() error { s.d.Feeds.Refresh(); return nil })
}

// getBastion 回傳堡壘機目標與進行中的工作階段。
func (s *Server) getBastion(call) (any, error) {
	if s.d.Bastion == nil {
		return nil, errOff
	}
	return map[string]any{"targets": s.d.Bastion.Targets(), "sessions": s.d.Bastion.Sessions(), "fingerprint": s.d.Bastion.Fingerprint()}, nil
}

// killSession 強制結束堡壘機工作階段。
func (s *Server) killSession(c call) (any, error) {
	if s.d.Bastion == nil {
		return nil, errOff
	}
	var in struct {
		ID string `json:"id"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.audited(c, "session.kill", in.ID, "", func() error { return s.d.Bastion.Kill(in.ID) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// getDNS 回傳 DNS 過濾的狀態、統計與封鎖網域。
func (s *Server) getDNS(c call) (any, error) {
	if s.d.DNS == nil {
		return nil, errOff
	}
	o, err := s.d.DNS.Overview(c.r.Context())
	if err != nil {
		return nil, err
	}
	out := struct {
		*dnsfilter.Overview
		Count    platform.DNSCount     `json:"count"`
		Attempts []platform.DNSAttempt `json:"attempts"` // 嘗試繞過的裝置；只提供給管理員
	}{Overview: o, Attempts: []platform.DNSAttempt{}}
	if s.d.Engine != nil {
		snap, _, _ := s.d.Engine.Status()
		out.Count = snap.DNS
	}
	if c.sess.User.Role == "admin" {
		if out.Attempts, err = s.d.Backend.DNSAttempts(c.r.Context()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// dnsQueries 回傳最近的 DNS 查詢，可用網域或用戶端搜尋。
func (s *Server) dnsQueries(c call) (any, error) {
	if s.d.DNS == nil {
		return nil, errOff
	}
	q := c.r.URL.Query()
	return s.d.DNS.Queries(c.r.Context(), q.Get("search"), q.Get("blocked") == "1")
}

// setDNSProtection 開啟 DNS 過濾，或暫停一段時間。
func (s *Server) setDNSProtection(c call) (any, error) {
	if s.d.DNS == nil {
		return nil, errOff
	}
	var in struct {
		Enabled bool `json:"enabled"`
		Minutes int  `json:"minutes"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	// 只允許暫停，不允許永久關閉，避免關掉之後忘了打開。
	if !in.Enabled && (in.Minutes < 1 || in.Minutes > 1440) {
		return nil, httpx.Bad(errors.New("暫停時間必須介於 1 與 1440 分鐘"))
	}
	action, detail := "dns.resume", ""
	if !in.Enabled {
		action, detail = "dns.pause", strconv.Itoa(in.Minutes)+" 分鐘"
	}
	return ok, s.audited(c, action, "", detail, func() error {
		return s.d.DNS.SetProtection(c.r.Context(), in.Enabled, time.Duration(in.Minutes)*time.Minute)
	})
}

// setDNSBlock 新增或移除封鎖網域。
func (s *Server) setDNSBlock(c call) (any, error) {
	if s.d.DNS == nil {
		return nil, errOff
	}
	var in struct {
		Domain string `json:"domain"`
		Block  bool   `json:"block"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	domain, err := dnsfilter.NormalizeDomain(in.Domain)
	if err != nil {
		return nil, httpx.Bad(err)
	}
	action := "dns.unblock"
	if in.Block {
		action = "dns.block"
	}
	return ok, s.audited(c, action, domain, "", func() error { return s.d.DNS.SetBlocked(c.r.Context(), domain, in.Block) })
}

// getApps 回傳應用目錄與使用量。
func (s *Server) getApps(call) (any, error) {
	if s.d.Apps == nil {
		return nil, errOff
	}
	return map[string]any{"categories": appctl.Categories, "apps": appctl.Apps(), "usage": s.d.Apps.Usage(), "domains": s.d.Apps.Domains()}, nil
}

// appFlows 回傳最近辨識的連線。
func (s *Server) appFlows(call) (any, error) {
	if s.d.Apps == nil {
		return nil, errOff
	}
	return s.d.Apps.Recent(), nil
}

// getInspect 回傳 SSL 解密檢查的狀態；不接受憑證的裝置清單只提供給管理員。
func (s *Server) getInspect(c call) (any, error) {
	if s.d.Inspect == nil {
		return nil, errOff
	}
	finger, expires := s.d.Inspect.Info()
	out := map[string]any{"stats": s.d.Inspect.Stats(), "fingerprint": finger, "expires": expires, "pinned": []tlsinspect.Pinned{}}
	if c.sess.User.Role == "admin" {
		out["pinned"] = s.d.Inspect.Pinned()
	}
	return out, nil
}

// downloadCA 下載要安裝到裝置的根憑證，不含私鑰。
func (s *Server) downloadCA(c call) (any, error) {
	if s.d.Inspect == nil {
		return nil, errOff
	}
	h := c.w.Header()
	h.Set("Content-Type", "application/x-x509-ca-cert")
	h.Set("Content-Disposition", `attachment; filename="scrubd-inspect-ca.crt"`)
	c.w.Write(s.d.Inspect.CertPEM())
	return nil, nil
}

// getWeb 回傳受保護的網站與統計。
func (s *Server) getWeb(call) (any, error) {
	if s.d.Web == nil {
		return nil, errOff
	}
	rev, sites := s.d.Web.Sites()
	return map[string]any{"rev": rev, "sites": sites, "info": s.d.Web.Info(), "stats": s.d.Web.Stats(), "site_stats": s.d.Web.SiteStats()}, nil
}

// setSites 儲存並立即套用網站清單。
func (s *Server) setSites(c call) (any, error) {
	if s.d.Web == nil {
		return nil, errOff
	}
	var in struct {
		Rev   int              `json:"rev"`
		Sites []webfilter.Site `json:"sites"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	detail, err := json.Marshal(in.Sites)
	if err != nil {
		return nil, err
	}
	if err := s.audited(c, "web.sites", "", string(detail), func() error { return s.d.Web.SetSites(in.Rev, in.Sites) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// webAttacks 回傳最近的攻擊紀錄。
func (s *Server) webAttacks(call) (any, error) {
	if s.d.Web == nil {
		return nil, errOff
	}
	list, dropped := s.d.Web.Attacks()
	return map[string]any{"attacks": list, "dropped": dropped}, nil
}

// getCerts 回傳上傳的憑證、自動憑證的狀態與 ACME 設定；不包含任何私鑰或 EAB 金鑰。
func (s *Server) getCerts(call) (any, error) {
	if s.d.Certs == nil && s.d.Web == nil {
		return nil, errOff
	}
	out := map[string]any{"acme": s.d.Certs != nil, "web": s.d.Web != nil, "certs": []acme.Status{}, "profiles": []acme.Profile{}, "files": []certstore.Info{}}
	if s.d.Certs != nil {
		out["certs"], out["profiles"] = s.d.Certs.Statuses(), s.d.Certs.Profiles()
		out["backup"], out["staging"] = s.d.Certs.HasBackup(), s.d.Certs.Staging()
	}
	if s.d.Web != nil {
		out["files"] = s.d.Web.Files()
	}
	return out, nil
}

// putCertFile 上傳或更換憑證。稽核只記錄名稱，不記錄內容。
func (s *Server) putCertFile(c call) (any, error) {
	if s.d.Web == nil {
		return nil, errOff
	}
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	var info certstore.Info
	err := s.audited(c, "cert.upload", in.Name, in.ID, func() (err error) {
		info, err = s.d.Web.PutFile(in.ID, in.Name, in.Cert, in.Key)
		return err
	})
	if err != nil {
		return nil, httpx.Bad(err)
	}
	return info, nil
}

// deleteCertFile 刪除上傳的憑證。
func (s *Server) deleteCertFile(c call) (any, error) {
	if s.d.Web == nil {
		return nil, errOff
	}
	return s.deleteByID(c, "cert.delete", s.d.Web.DeleteFile)
}

// deleteProfile 刪除 ACME 設定。
func (s *Server) deleteProfile(c call) (any, error) {
	if s.d.Certs == nil {
		return nil, errOff
	}
	del := s.d.Certs.DeleteProfile
	if s.d.Web != nil { // 由網站過濾確認沒有網址使用
		del = s.d.Web.DeleteProfile
	}
	return s.deleteByID(c, "acme.delete", del)
}

// deleteByID 讀取編號並執行刪除。
func (s *Server) deleteByID(c call, action string, fn func(string) error) (any, error) {
	var in struct {
		ID string `json:"id"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.audited(c, action, in.ID, "", func() error { return fn(in.ID) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// putProfile 新增或修改 ACME 設定。稽核不記錄 EAB 金鑰。
func (s *Server) putProfile(c call) (any, error) {
	if s.d.Certs == nil {
		return nil, errOff
	}
	var in acme.Profile
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.audited(c, "acme.save", in.Name, in.URL, func() error { return s.d.Certs.SaveProfile(in) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// retryCert 立即重試或更新一張憑證。
func (s *Server) retryCert(c call) (any, error) {
	if s.d.Certs == nil {
		return nil, errOff
	}
	var in struct {
		Host string `json:"host"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	if err := s.audited(c, "cert.retry", in.Host, "", func() error { return s.d.Certs.Retry(in.Host) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// getAudit 回傳最近的稽核紀錄。
func (s *Server) getAudit(c call) (any, error) {
	n, err := strconv.Atoi(c.r.URL.Query().Get("limit"))
	if err != nil || n < 1 || n > 1000 {
		n = 200
	}
	return s.d.Log.Tail(n)
}

// verifyAudit 驗證稽核日誌的雜湊鏈。檔案可能很大，同時間只允許一個。
func (s *Server) verifyAudit(call) (any, error) {
	select {
	case s.verify <- struct{}{}:
		defer func() { <-s.verify }()
	default:
		return nil, httpx.APIError{Code: http.StatusTooManyRequests, Msg: "已有驗證正在進行"}
	}
	last, n, err := audit.VerifyFile(s.d.Log.Path())
	res := map[string]any{"valid": err == nil, "count": n, "hash": last.Hash}
	if err != nil {
		res["error"] = err.Error()
	}
	return res, nil
}

// listRecordings 列出堡壘機錄影。
func (s *Server) listRecordings(call) (any, error) {
	if s.d.Bastion == nil {
		return nil, errOff
	}
	return s.d.Bastion.Recordings()
}

// downloadRecording 下載錄影檔；調閱行為本身也會留下稽核。
func (s *Server) downloadRecording(c call) (any, error) {
	if s.d.Bastion == nil {
		return nil, errOff
	}
	return nil, s.download(c, "recording.download", s.d.Bastion.OpenRecording)
}

// listSamples 列出攻擊封包樣本。
func (s *Server) listSamples(call) (any, error) {
	if s.d.Samples == nil {
		return nil, errOff
	}
	return s.d.Samples.List()
}

// downloadSample 下載封包樣本。
func (s *Server) downloadSample(c call) (any, error) {
	if s.d.Samples == nil {
		return nil, errOff
	}
	return nil, s.download(c, "sample.download", s.d.Samples.Open)
}

// download 以附件形式傳送檔案。open 必須自行驗證檔名。
func (s *Server) download(c call, action string, open func(string) (*os.File, error)) error {
	name := c.r.PathValue("name")
	f, err := open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return httpx.APIError{Code: http.StatusNotFound, Msg: "找不到檔案"}
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err := s.audited(c, action, name, "", func() error { return nil }); err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	h := c.w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	http.ServeContent(c.w, c.r, "", fi.ModTime(), f)
	return nil
}

// getEngine 回傳清洗引擎的模式、實際執行狀態，以及可選的網路介面。
func (s *Server) getEngine(call) (any, error) {
	if s.d.Modes == nil {
		return nil, errOff
	}
	ifs, err := engine.Interfaces()
	if err != nil {
		return nil, err
	}
	return struct {
		engine.State
		Interfaces []engine.Interface `json:"interfaces"`
		DryRun     bool               `json:"dry_run"`
	}{s.d.Modes.Get(), ifs, s.d.Guard.DryRun()}, nil
}

// tryEngine 切換清洗引擎並開始倒數確認。
func (s *Server) tryEngine(c call) (any, error) {
	if s.d.Modes == nil {
		return nil, errOff
	}
	var m platform.Mode
	if err := httpx.Decode(c.r, &m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, httpx.Bad(err)
	}
	// 切換不隨瀏覽器斷線而中止，避免只做一半。
	ctx := context.WithoutCancel(c.r.Context())
	if err := s.audited(c, "engine.try", m.Mode, strings.Join(m.Interfaces, "、"), func() error { return s.d.Modes.Try(ctx, m) }); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// confirmEngine 確認保留新的模式。
func (s *Server) confirmEngine(c call) (any, error) {
	if s.d.Modes == nil {
		return nil, errOff
	}
	if err := s.audited(c, "engine.confirm", "", "", s.d.Modes.Confirm); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}

// revertEngine 放棄尚未確認的切換。
func (s *Server) revertEngine(c call) (any, error) {
	if s.d.Modes == nil {
		return nil, errOff
	}
	if err := s.audited(c, "engine.revert", "", "", s.d.Modes.Revert); err != nil {
		return nil, httpx.Bad(err)
	}
	return ok, nil
}
