package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"scrubd/internal/accel"
	"scrubd/internal/acme"
	"scrubd/internal/adguard"
	"scrubd/internal/admin"
	"scrubd/internal/analysis"
	"scrubd/internal/appctl"
	"scrubd/internal/audit"
	"scrubd/internal/autoopen"
	"scrubd/internal/bastion"
	"scrubd/internal/cases"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/dhcp"
	"scrubd/internal/dnsfilter"
	"scrubd/internal/edr"
	"scrubd/internal/engine"
	"scrubd/internal/feed"
	"scrubd/internal/geo"
	"scrubd/internal/hostctl"
	"scrubd/internal/httpx"
	"scrubd/internal/netguard"
	"scrubd/internal/notify"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
	"scrubd/internal/qos"
	"scrubd/internal/sample"
	"scrubd/internal/scrub"
	"scrubd/internal/sdwan"
	"scrubd/internal/settings"
	"scrubd/internal/suricata"
	"scrubd/internal/syslogd"
	"scrubd/internal/tlsinspect"
	"scrubd/internal/vulnscan"
	"scrubd/internal/webfilter"
)

// start 依設定組裝所有模組並執行到結束。結束時一定會移除防火牆規則。
// 回傳 settings.ErrRestart 代表應該以新的（或復原後的）設定重新啟動。
func start(ctx context.Context, path string) (err error) {
	store, err := settings.Open(path) // 必須早於讀取設定：未確認的新設定會在這裡換回原本的內容
	if err != nil {
		return err
	}
	defer func() {
		if err != nil && ctx.Err() == nil && !errors.Is(err, settings.ErrRestart) && store.Failed(err) {
			err = errors.Join(settings.ErrRestart, err)
		}
	}()
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	dir := cfg.Node.DataDir
	if err := platform.SecureDir(dir); err != nil {
		return fmt.Errorf("資料目錄：%w", err)
	}
	log, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		return fmt.Errorf("稽核日誌：%w", err)
	}
	defer log.Close()
	if err := log.Write(audit.Record{Actor: "system", Action: "service.start", Detail: version}); err != nil {
		return err
	}
	events := core.NewEvents(500)
	if n := store.Announce(); n != nil {
		detail := fmt.Sprintf("%s；復原的項目：%s", n.Reason, strings.Join(n.Items, "、"))
		events.Add("alert", "settings", "已自動換回原本的設定。%s", detail)
		if err := log.Write(audit.Record{Actor: "system", Action: "settings.expired", Detail: detail}); err != nil {
			return err
		}
	}

	backend, err := platform.New()
	if err != nil {
		return err
	}
	caps := backend.Caps()
	sampling := cfg.Firewall.Sampling && caps.Sampling
	if cfg.Firewall.Sampling && !caps.Sampling {
		events.Add("warn", "main", "%s 不支援封包留樣，已略過", backend.Name())
	}
	allow := slices.Clone(cfg.Scrub.Allowlist)
	for i := range allow {
		allow[i] = policy.NormalizePrefix(allow[i])
	}
	// 封鎖也會由堡壘機、網站過濾與動態名單下達，因此即使關閉流量偵測也要建立清洗規則。
	limits := platform.Limits{}
	if cfg.Scrub.Enabled {
		l := cfg.Scrub.PerSource
		limits = platform.Limits{PPS: l.PPS, SYN: l.SYN, Mbps: l.Mbps, Conns: l.Conns}
	}
	opts := platform.Options{Gateway: cfg.Scrub.Mode == "gateway", DryRun: cfg.Scrub.DryRun, Scrub: true,
		Firewall: cfg.Firewall.Enabled, Sampling: sampling, Limits: limits, Allow: allow, StateDir: dir,
		AppControl: cfg.AppControl.Enabled, AppFailOpen: cfg.AppControl.FailOpen,
		MaxBlocks: cfg.Scrub.Block.MaxEntries, MaxFeed: cfg.Feeds.MaxEntries,
		Notify: func(level, text string) { events.Add(level, "engine", "%s", text) }}
	if cfg.TLSInspect.Enabled {
		opts.InspectPort = cfg.TLSInspect.ListenPort
	}
	opts.DNSPort = 53 // 由本系統管理的 AdGuard Home 固定使用 53；是否能啟用強制 DNS 由 dnsfilter.Ready 檢查
	if cfg.DNSFilter.Enabled {
		opts.DNSPort = cfg.DNSFilter.DNSPort
	}
	var places *geo.DB
	if *cfg.Feeds.Geo.Enabled {
		places = geo.New()
		opts.Geo = places
	}
	if err := backend.Setup(ctx, opts); err != nil {
		return fmt.Errorf("建立防護規則：%w", err)
	}
	defer func() { err = errors.Join(err, backend.Close()) }()

	// 本機位址永遠不封鎖：其他設備可能把本機的弱點掃描當成攻擊回報，而弱點掃描可以在執行中啟用。
	protected := append(slices.Clone(allow), ownAddresses()...)
	guard := scrub.NewGuard(scrub.GuardConfig{Allow: protected, DryRun: cfg.Scrub.DryRun, Duration: cfg.Scrub.Block.Duration,
		MaxDuration: cfg.Scrub.Block.MaxDuration, MaxEntries: cfg.Scrub.Block.MaxEntries}, backend, events, log)
	detect := scrub.NewEngine(backend, guard, events, cfg.Scrub.Interval, cfg.Scrub.TotalPPS, scrub.NewStrikeDetector(cfg.Scrub.Strikes))
	mods := []core.Module{detect, store}
	deps := admin.Deps{Settings: store, Syslog: new(core.Ref[syslogd.Server]), Vulns: new(core.Ref[vulnscan.Scanner]), Node: cfg.Node.Name, Version: version, Backend: backend, Guard: guard, Engine: detect, Events: events, Log: log, Geo: places, Gateway: opts.Gateway}

	onLog, err := addAnalysis(cfg, &deps, &mods)
	if err != nil {
		return err
	}
	needs := newPortNeeds(cfg, &deps) // 套用防火牆規則時就會用到，內容則在開始執行後才讀取
	// 下列功能可以在執行中開關或修改，不必重新啟動整個服務。
	onLine := liveSlots{store: store, needs: needs, mods: &mods}
	if err := onLine.add("Syslog 接收", "syslog.", cfg, func(c *config.Config) (core.Module, error) {
		if !c.Syslog.Enabled {
			deps.Syslog.Set(nil)
			return nil, nil
		}
		m, err := syslogd.New(c.Syslog, dir, guard, events, onLog)
		if err != nil {
			deps.Syslog.Set(nil)
			return nil, fmt.Errorf("Syslog：%w", err)
		}
		deps.Syslog.Set(m)
		return m, nil
	}); err != nil {
		return err
	}

	if sw, ok := backend.(platform.ModeSwitcher); ok {
		deps.Modes, err = engine.Open(ctx, filepath.Join(dir, "engine.json"), sw, func(err error) {
			if err != nil {
				events.Add("alert", "engine", "清洗引擎復原時發生錯誤，已改用 nftables：%v", err)
			} else {
				events.Add("warn", "engine", "切換清洗引擎後逾時未確認，已自動復原")
			}
			if err := log.Write(audit.Record{Actor: "system", Action: "engine.expired"}); err != nil {
				slog.Error("稽核寫入失敗", "err", err)
			}
		})
		if err != nil {
			events.Add("alert", "engine", "%v", err)
		}
		defer deps.Modes.Close()
	}
	if err := addXDR(cfg, &deps, &mods); err != nil {
		return err
	}
	var own func(context.Context, []autoopen.Port) ([]string, error)
	if cfg.Firewall.Enabled {
		own = needs.own
	}
	deps.Ports = autoopen.New(*cfg.AutoOpen.Enabled, needs.want, own, events)
	mods = append(mods, deps.Ports)
	if err := addApps(cfg, &deps, &mods); err != nil {
		return err
	}
	// 必須早於防火牆規則：套用既有規則時就會用到。設定檔沒有指定自行安裝的 AdGuard Home 時，由本系統管理。
	if cfg.DNSFilter.Enabled {
		if deps.DNS, err = dnsfilter.New(cfg.DNSFilter, events); err != nil {
			return fmt.Errorf("DNS 過濾：%w", err)
		}
	} else {
		deps.DNS = dnsfilter.NewManaged(adguard.NewLink(adguard.Socket), events, needs.dnsScope, deps.Ports.Kick)
	}
	mods = append(mods, deps.DNS)
	if err := backend.SetResolvers(ctx, new(dnsfilter.Resolvers).All()); err != nil {
		return fmt.Errorf("外部加密 DNS 名單：%w", err)
	}
	deps.SDWAN, err = sdwan.Open(dir, deps.Apps, events, func(err error) {
		if err != nil {
			events.Add("alert", "sdwan", "多線路設定復原失敗，稍後自動重試：%v", err)
		} else {
			events.Add("warn", "sdwan", "多線路設定逾時未確認，已自動復原")
		}
		if err := log.Write(audit.Record{Actor: "system", Action: "sdwan.expired"}); err != nil {
			slog.Error("稽核寫入失敗", "err", err)
		}
	})
	if err != nil {
		events.Add("alert", "sdwan", "%v", err)
	}
	defer func() { err = errors.Join(err, deps.SDWAN.Close()) }()
	mods = append(mods, deps.SDWAN)
	addQoS(cfg, &deps, &mods)
	addNetguard(cfg, allow, &deps, &mods)
	bundle, err := addFeeds(ctx, cfg, &deps, &mods)
	if err != nil {
		return err
	}
	if cfg.Firewall.Enabled {
		deps.Policy, err = policy.Open(ctx, filepath.Join(dir, "policy.json"), applier{backend, deps.Apps, deps.Inspect, deps.DNS, deps.Ports, deps.Netguard}, func(err error) {
			if err != nil {
				events.Add("alert", "policy", "規則復原失敗，請立即檢查：%v", err)
				return
			}
			events.Add("warn", "policy", "新規則逾時未確認，已自動復原")
			if err := log.Write(audit.Record{Actor: "system", Action: "policy.expired"}); err != nil {
				slog.Error("稽核寫入失敗", "err", err)
			}
		})
		if err != nil {
			return err
		}
		defer deps.Policy.Close()
		if deps.Gateway {
			edge := &edgeModule{needs: needs, backend: backend, events: events}
			edge.sync(ctx) // 先擋下外部連入，再開始提供服務
			mods = append(mods, edge)
		}
		warnGeo(&deps)
	}
	if sampling {
		if deps.Samples, err = sample.New(filepath.Join(dir, "samples"), int64(cfg.Firewall.SampleQuotaMB)<<20, backend); err != nil {
			return err
		}
		mods = append(mods, deps.Samples)
		deps.Accel = accel.New(cfg.Accel.GPU, accel.Socket, func(level, text string) { events.Add(level, "accel", "%s", text) })
		deps.Scans = sample.NewScanner(deps.Samples, deps.Accel)
	}
	exploited := func(string) bool { return false }
	if deps.Feeds != nil {
		exploited = deps.Feeds.Exploited
	}
	if err := onLine.add("弱點掃描", "vuln_scan.", cfg, func(c *config.Config) (core.Module, error) {
		deps.Vulns.Set(nil)
		if !c.VulnScan.Enabled {
			return nil, nil
		}
		m, err := vulnscan.New(c.VulnScan, filepath.Join(dir, "vulnscan"), events, feed.NewClient(), exploited)
		if err != nil {
			return nil, fmt.Errorf("弱點掃描：%w", err)
		}
		deps.Vulns.Set(m)
		return m, nil
	}); err != nil {
		return err
	}
	if err := addCerts(cfg, &deps, &mods); err != nil {
		return err
	}
	if err := addWeb(cfg, &deps, &mods, bundle); err != nil {
		return err
	}
	if err := onLine.add("Suricata 告警", "suricata.", cfg, func(c *config.Config) (core.Module, error) {
		if c.Suricata.EveFile == "" {
			return nil, nil
		}
		return suricata.New(c.Suricata.EveFile, guard, events), nil
	}); err != nil {
		return err
	}
	// DHCP 一律載入，是否發放由 WEB 介面的開關決定；預設關閉，不會開啟任何通訊端。
	if deps.DHCP, err = dhcp.New(dir, events); err != nil {
		events.Add("alert", "dhcp", "DHCP 無法使用：%v", err) // 不因此停止其他防護
	} else {
		mods = append(mods, deps.DHCP)
	}
	if cfg.Bastion.Enabled {
		if deps.Bastion, err = bastion.New(cfg.Bastion, dir, guard, events, log); err != nil {
			return err
		}
		mods = append(mods, deps.Bastion)
		if cfg.Bastion.Web.Enabled {
			mods = append(mods, deps.Bastion.NewPortal(autoCert(deps.Certs, cfg.Bastion.Web.ACMEHost)))
		}
		// 人員與目標可以在執行中修改；其他人進行中的工作階段不受影響。
		for _, k := range []string{"bastion.users", "bastion.targets"} {
			store.Live(k, func(c *config.Config) error { return deps.Bastion.Reload(c.Bastion) })
		}
	}
	if hostctl.Installed() {
		deps.Host = hostctl.NewClient(filepath.Join(dir, "host-journal"), events, log)
		mods = append(mods, deps.Host)
	}
	if cfg.Admin.Enabled {
		a, err := admin.New(cfg.Admin, dir, deps)
		if err != nil {
			return err
		}
		needs.admin = a
		mods = append(mods, a)
	}
	if cfg.Scrub.DryRun {
		events.Add("warn", "main", "目前為觀察模式，只記錄不阻擋；確認沒有誤判後，請到「系統設定」關閉觀察模式")
	}
	err = core.RunAll(ctx, mods...)
	return errors.Join(err, log.Write(audit.Record{Actor: "system", Action: "service.stop"}))
}

// liveSlots 登記可以在執行中開關或修改的模組。
type liveSlots struct {
	store *settings.Store
	needs *portNeeds
	mods  *[]core.Module
}

// add 依目前的設定建立模組，並登記 prefix 開頭的設定改變時如何更換。build 在功能停用時回傳 nil。
func (l liveSlots) add(name, prefix string, cfg *config.Config, build func(*config.Config) (core.Module, error)) error {
	m, err := build(cfg)
	if err != nil {
		return err
	}
	slot := core.NewSlot(name, m)
	*l.mods = append(*l.mods, slot)
	l.store.Live(prefix, func(c *config.Config) error {
		if err := slot.Swap(func() (core.Module, error) { return build(c) }); err != nil {
			return err
		}
		l.needs.update(c) // 連接埠可能改變，立即更新自動放行
		return nil
	})
	return nil
}

// addXDR 建立告警通知、事件案件與主機偵測。三者都在其他模組開始執行之前登記，才不會漏掉事件。
func addXDR(cfg *config.Config, deps *admin.Deps, mods *[]core.Module) error {
	var err error
	if deps.Notify, err = notify.New(cfg.Node.DataDir, cfg.Node.Name, deps.Events); err != nil {
		return fmt.Errorf("告警通知：%w", err)
	}
	var hosts cases.Responder
	if cfg.EDR.Enabled {
		if deps.EDR, err = edr.New(cfg.EDR, cfg.Node.DataDir, deps.Guard, deps.Events); err != nil {
			return fmt.Errorf("主機偵測：%w", err)
		}
		hosts = deps.EDR // 不可直接指定，否則介面值會是「非 nil 的空指標」
		*mods = append(*mods, deps.EDR)
	}
	deps.Cases, err = cases.New(cfg.Node.DataDir, deps.Notify, hosts, func(action, object, detail string) {
		if err := deps.Log.Write(audit.Record{Actor: "system", Action: action, Object: object, Detail: detail}); err != nil {
			slog.Error("稽核寫入失敗", "err", err)
		}
	})
	if err != nil {
		return fmt.Errorf("事件案件：%w", err)
	}
	deps.Events.Observe(deps.Notify)
	deps.Events.Observe(deps.Cases)
	*mods = append(*mods, deps.Notify, deps.Cases)
	return nil
}

// addAnalysis 建立日誌分析，並登記它需要的事件來源。必須在其他模組開始執行之前呼叫。
// 回傳統計外部日誌的函式；沒有啟用時為 nil。
func addAnalysis(cfg *config.Config, deps *admin.Deps, mods *[]core.Module) (func(string, int), error) {
	if !*cfg.Analysis.Enabled {
		return nil, nil
	}
	a, err := analysis.New(filepath.Join(cfg.Node.DataDir, "analysis"), analysis.Options{Node: cfg.Node.Name, Version: version, DryRun: cfg.Scrub.DryRun,
		Geo: deps.Geo, Retention: time.Duration(cfg.Analysis.RetentionDays) * 24 * time.Hour, Reports: cfg.Analysis.Reports, Events: deps.Events,
		Extra: func() []analysis.Finding { return exposure(deps.Vulns.Get()) }})
	if err != nil {
		return nil, fmt.Errorf("日誌分析：%w", err)
	}
	c := a.Collector()
	deps.Events.Observe(c)
	deps.Engine.OnRate(c.OnRate)
	deps.Log.Observe(c.OnRecord)
	deps.Analysis = a
	*mods = append(*mods, a)
	return c.OnLog, nil
}

// ownAddresses 回傳本機所有網路介面的位址。
func ownAddresses() []netip.Prefix {
	var out []netip.Prefix
	as, err := net.InterfaceAddrs()
	if err != nil {
		slog.Warn("無法讀取本機位址", "err", err)
	}
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			ip := p.Addr().Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out
}

// exposure 把尚未處理的弱點整理成日誌分析的發現，每個等級一項。
func exposure(v *vulnscan.Scanner) []analysis.Finding {
	if v == nil {
		return nil
	}
	group := map[string][]vulnscan.Row{}
	for _, r := range v.Open() {
		group[r.Level] = append(group[r.Level], r)
	}
	var out []analysis.Finding
	for _, level := range []string{vulnscan.Critical, vulnscan.High, vulnscan.Medium} {
		rs := group[level]
		if len(rs) == 0 {
			continue
		}
		f := analysis.Finding{ID: "vuln-" + level, Level: level, Title: fmt.Sprintf("自家設備有 %d 項%s風險弱點尚未處理", len(rs), vulnscan.LevelName[level]),
			Detail: "弱點掃描發現的已知漏洞與危險設定。", Advice: "到「弱點掃描」查看處理方式；評估後不需處理的項目可以標記為接受。", Page: "vuln"}
		for i, r := range rs {
			if i == 10 {
				f.Items = append(f.Items, fmt.Sprintf("另有 %d 項", len(rs)-i))
				break
			}
			f.Items = append(f.Items, fmt.Sprintf("%s:%d %s", r.Host, r.Port, r.Title))
		}
		out = append(out, f)
	}
	return out
}

// addApps 建立應用程式控制與 SSL 解密檢查；兩者共用同一個判定引擎。
func addApps(cfg *config.Config, deps *admin.Deps, mods *[]core.Module) error {
	if !cfg.AppControl.Enabled && !cfg.TLSInspect.Enabled {
		return nil
	}
	var err error
	if deps.Apps, err = appctl.NewEngine(deps.Events); err != nil {
		return fmt.Errorf("應用程式控制：%w", err)
	}
	if cfg.AppControl.Enabled {
		*mods = append(*mods, appctl.NewModule(deps.Apps, deps.Backend))
	}
	if cfg.TLSInspect.Enabled {
		if deps.Inspect, err = tlsinspect.New(cfg.TLSInspect, cfg.Node.DataDir, deps.Apps, deps.Guard, deps.Events); err != nil {
			return fmt.Errorf("SSL 解密檢查：%w", err)
		}
		*mods = append(*mods, deps.Inspect)
	}
	return nil
}

// applier 把一套規則同時套用到核心、應用程式控制、SSL 解密檢查與 DNS 過濾。
type applier struct {
	backend platform.Backend
	apps    *appctl.Engine
	inspect *tlsinspect.Proxy
	dns     *dnsfilter.Client
	ports   *autoopen.Manager
	guard   *netguard.Manager
}

// ApplyPolicy 先編譯所有規則，核心接受之後才一起生效；任何一步失敗都維持原本的規則。
func (a applier) ApplyPolicy(ctx context.Context, p policy.Policy) error {
	var rules *appctl.Compiled
	if p.Apps.Enabled {
		var err error
		if rules, err = appctl.Compile(p.Apps); err != nil {
			return err
		}
	}
	prepared, err := tlsinspect.Prepare(p.Inspect)
	if err != nil {
		return err
	}
	if err := a.backend.ApplyPolicy(ctx, p); err != nil {
		return err
	}
	if a.apps != nil {
		a.apps.SetRules(rules)
		a.apps.SetDNS(p.DNS)
	}
	if a.inspect != nil {
		a.inspect.SetPolicy(prepared)
	}
	if a.dns != nil {
		a.dns.SetForce(p.DNS.Enabled)
	}
	a.ports.Kick()
	if a.guard != nil {
		a.guard.SetNAT(p.NAT)
	}
	return nil
}

// addFeeds 建立動態名單。國家與 ASN 的快取會立刻載入，因為接下來套用防火牆規則就會用到。
func addFeeds(ctx context.Context, cfg *config.Config, deps *admin.Deps, mods *[]core.Module) (*feed.Bundle, error) {
	if !cfg.Feeds.Enabled {
		return nil, nil
	}
	crs, err := webfilter.CRSCoverage()
	if err != nil {
		return nil, err
	}
	reload := func(b *feed.Bundle) error {
		if deps.Web == nil {
			return nil
		}
		return deps.Web.Reload(b)
	}
	deps.Feeds, err = feed.New(cfg.Feeds, filepath.Join(cfg.Node.DataDir, "feeds"), deps.Guard, deps.Events, crs, reload)
	if err != nil {
		return nil, err
	}
	if deps.Apps != nil && cfg.AppControl.URL != "" {
		deps.Feeds.AddSource(feed.Source{Name: "app-signatures", Kind: "apps", URL: cfg.AppControl.URL, Backups: cfg.AppControl.Backups, Every: cfg.AppControl.Interval,
			Apply: func(_ context.Context, b []byte) (int, error) { return deps.Apps.Update(b) }})
	}
	if deps.Geo != nil {
		for _, x := range []struct {
			name   string
			src    config.GeoSource
			update func([]byte) (int, error)
		}{{"country", cfg.Feeds.Geo.Country, deps.Geo.UpdateCountry}, {"asn", cfg.Feeds.Geo.ASN, deps.Geo.UpdateASN}} {
			deps.Feeds.AddSource(feed.Source{Name: x.name, Kind: "geo", URL: x.src.URL, Backups: x.src.Backups, Every: x.src.Interval,
				BackupAfter: geo.MaxAge, MaxSize: geo.MaxSize, Timeout: 15 * time.Minute, Compress: true,
				Apply: func(ctx context.Context, b []byte) (int, error) {
					n, err := x.update(b)
					if err != nil {
						return 0, err
					}
					// 規則使用中的國家與 ASN 也要換成新資料，不必重新套用規則。
					return n, deps.Backend.RefreshGeo(ctx)
				}})
		}
		deps.Feeds.Preload(ctx, "geo")
	}
	if deps.DNS != nil && cfg.Firewall.Enabled && deps.Gateway {
		addResolvers(ctx, cfg.Feeds.Resolvers, deps)
	}
	*mods = append(*mods, deps.Feeds)
	return deps.Feeds.Bundle(), nil
}

// addResolvers 登記外部加密 DNS 的名單，供強制 DNS 使用。快取會立刻載入，重新啟動後不會有空窗。
func addResolvers(ctx context.Context, cfg config.Resolvers, deps *admin.Deps) {
	list := new(dnsfilter.Resolvers)
	ips := func(v6 bool) func(context.Context, []byte) (int, error) {
		return func(ctx context.Context, b []byte) (int, error) {
			n, err := list.Update(b, v6)
			if err != nil {
				return 0, err
			}
			return n, deps.Backend.SetResolvers(ctx, list.All())
		}
	}
	hosts := func(_ context.Context, b []byte) (int, error) {
		hs, err := dnsfilter.ParseHosts(b)
		if err != nil {
			return 0, err
		}
		deps.DNS.SetResolverHosts(hs)
		if deps.Apps != nil {
			deps.Apps.SetResolverHosts(hs)
		}
		return len(hs), nil
	}
	for _, x := range []struct {
		name  string
		src   config.GeoSource
		apply func(context.Context, []byte) (int, error)
	}{{"doh-ipv4", cfg.IPv4, ips(false)}, {"doh-ipv6", cfg.IPv6, ips(true)}, {"doh-domains", cfg.Domains, hosts}} {
		deps.Feeds.AddSource(feed.Source{Name: x.name, Kind: "dns", URL: x.src.URL, Backups: x.src.Backups, Every: x.src.Interval, Apply: x.apply})
	}
	deps.Feeds.Preload(ctx, "dns")
}

// warnGeo 在既有規則需要國家或 ASN、但資料還沒有載入時提出警告；這段期間相關條件不會符合任何連線。
func warnGeo(deps *admin.Deps) {
	p := deps.Policy.Get().Policy
	country, asn := p.GeoUse()
	haveCountry, haveASN := false, false
	if deps.Geo != nil {
		haveCountry, haveASN = deps.Geo.Ready()
	}
	if (country && !haveCountry) || (asn && !haveASN) {
		deps.Events.Add("alert", "policy", "防火牆規則用到國家或 ASN，但資料尚未載入；下載完成前，這些條件不會符合任何連線")
	}
}

// addCerts 建立自動憑證，並登記管理介面與 RDP 入口需要的網域；網站的網域由網站過濾登記。
func addCerts(cfg *config.Config, deps *admin.Deps, mods *[]core.Module) error {
	if !cfg.ACME.Enabled {
		return nil
	}
	_, port, _ := net.SplitHostPort(cfg.WebFilter.Listen)
	var err error
	if deps.Certs, err = acme.New(cfg.ACME, cfg.Node.DataDir, cfg.WebFilter.Enabled && port == "443", deps.Events); err != nil {
		return fmt.Errorf("自動憑證：%w", err)
	}
	if cfg.Admin.Enabled && cfg.Admin.ACMEHost != "" {
		deps.Certs.SetHosts("管理介面", map[string]string{cfg.Admin.ACMEHost: ""})
	}
	if w := cfg.Bastion.Web; cfg.Bastion.Enabled && w.Enabled && w.ACMEHost != "" {
		deps.Certs.SetHosts("RDP 入口", map[string]string{w.ACMEHost: ""})
	}
	*mods = append(*mods, deps.Certs)
	return nil
}

// autoCert 提供自動申請的憑證；沒有設定網域時回傳 nil，使用原本的憑證。
func autoCert(m *acme.Manager, host string) httpx.CertSource {
	if m == nil || host == "" {
		return nil
	}
	return m.Certificate
}

// addWeb 建立網站過濾；規則包更新時由動態名單通知重新載入。
func addWeb(cfg *config.Config, deps *admin.Deps, mods *[]core.Module, bundle *feed.Bundle) error {
	if !cfg.WebFilter.Enabled {
		return nil
	}
	var certs webfilter.Certs
	if deps.Certs != nil { // 不可直接指定，否則介面值會是「非 nil 的空指標」
		certs = deps.Certs
	}
	var err error
	if deps.Web, err = webfilter.New(cfg.WebFilter, cfg.Node.DataDir, certs, deps.Guard, deps.Events, bundle); err != nil {
		return fmt.Errorf("網站過濾：%w", err)
	}
	if deps.Certs != nil {
		deps.Certs.Fallback = http.HandlerFunc(deps.Web.ServePlain)
	} else if cfg.WebFilter.HTTPListen != "" { // 自動憑證啟用時，由它負責這個連接埠
		*mods = append(*mods, plainWeb{deps.Web, cfg.WebFilter.HTTPListen})
	}
	*mods = append(*mods, deps.Web)
	return nil
}

// plainWeb 在沒有啟用自動憑證時接受 HTTP 連線，把訪客轉到 HTTPS。
type plainWeb struct {
	web    *webfilter.Filter
	listen string
}

// Name 回傳模組名稱。
func (p plainWeb) Name() string { return "網站過濾（HTTP）" }

// Run 執行 HTTP 服務直到 ctx 結束。
func (p plainWeb) Run(ctx context.Context) error {
	return httpx.ServePlain(ctx, p.listen, http.HandlerFunc(p.web.ServePlain))
}

// addQoS 建立 QoS；線路與頻寬由多線路功能提供。只作用在轉送流量，因此需要閘道模式。
func addQoS(cfg *config.Config, deps *admin.Deps, mods *[]core.Module) {
	if !deps.Gateway {
		return
	}
	lines := func() []qos.Line {
		var out []qos.Line
		for _, l := range deps.SDWAN.Lines() {
			if l.Enabled {
				out = append(out, qos.Line{ID: l.ID, Name: l.Name, Iface: l.Iface, Phys: l.Phys, Down: l.DownMbps, Up: l.UpMbps})
			}
		}
		return out
	}
	deps.QoS = qos.New(filepath.Join(cfg.Node.DataDir, "qos.json"), qos.Source{Lines: lines, Quality: deps.SDWAN.Quality},
		func(level, text string) { deps.Events.Add(level, "qos", "%s", text) })
	deps.SDWAN.Watch(deps.QoS.Wake)
	*mods = append(*mods, deps.QoS)
}

// addNetguard 建立 DoS 與網路防護。對外線路由多線路功能提供，另外自動加上有預設路由的介面。
func addNetguard(cfg *config.Config, allow []netip.Prefix, deps *admin.Deps, mods *[]core.Module) {
	lines := func() []netguard.Line {
		var out []netguard.Line
		for _, n := range cfg.Firewall.WANIfaces { // 管理者指定的對外介面不一定有預設路由；排在前面，讓多線路的標記優先
			out = append(out, netguard.Line{Iface: n})
		}
		for _, l := range deps.SDWAN.Lines() {
			if l.Enabled {
				out = append(out, netguard.Line{Iface: l.Iface, Mark: sdwan.LineMark(l.ID)})
			}
		}
		return out
	}
	deps.Netguard = netguard.New(filepath.Join(cfg.Node.DataDir, "netguard.json"), netguard.Options{Gateway: deps.Gateway, DryRun: cfg.Scrub.DryRun, Allow: allow}, lines,
		func(level, text string) { deps.Events.Add(level, "netguard", "%s", text) })
	deps.SDWAN.Watch(deps.Netguard.Wake)
	*mods = append(*mods, deps.Netguard)
}
