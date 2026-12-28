package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// AppPolicy 是應用程式控制的規則，只作用在轉送流量。由上往下比對，沒有符合時放行。
type AppPolicy struct {
	Enabled   bool           `json:"enabled"`
	Src       []netip.Prefix `json:"src"`        // 要辨識的內部網段；空白代表所有轉送流量
	AllowQUIC bool           `json:"allow_quic"` // QUIC 看不到網站名稱，預設封鎖，讓瀏覽器改用 TCP
	Rules     []AppRule      `json:"rules"`
}

// AppRule 是一條應用規則；應用與網域任一符合就算符合。
type AppRule struct {
	Name    string         `json:"name"`
	Enabled bool           `json:"enabled"`
	Action  string         `json:"action"` // accept 或 drop
	Src     []netip.Prefix `json:"src"`
	Apps    []string       `json:"apps"`    // 應用代號、「cat:分類」或 all
	Domains []string       `json:"domains"` // 網域（含子網域），可加上路徑，例如 example.com/videos
}

// InspectPolicy 是 SSL 解密檢查的範圍與豁免。
type InspectPolicy struct {
	Enabled       bool           `json:"enabled"`
	Src           []netip.Prefix `json:"src"`            // 必填：只解密已安裝根憑證的裝置
	Ports         string         `json:"ports"`          // 空白代表 443
	ExemptDst     []netip.Prefix `json:"exempt_dst"`     // 完全不經過代理的目的位址
	ExemptApps    []string       `json:"exempt_apps"`    // 不解密的應用或分類
	ExemptDomains []string       `json:"exempt_domains"` // 不解密的網域（含子網域）
	BlockFiles    bool           `json:"block_files"`    // 封鎖下載執行檔與安裝檔
}

// PortRanges 回傳要檢查的連接埠。必須已通過驗證。
func (i InspectPolicy) PortRanges() []PortRange {
	ports, _ := ParsePorts(i.Ports)
	if ports == nil {
		return []PortRange{{443, 443}}
	}
	return ports
}

const (
	maxAppRules   = 200
	maxAppEntries = 500
)

var (
	appIDRE  = regexp.MustCompile(`^(cat:)?[a-z0-9][a-z0-9-]{0,40}$`)
	domainRE = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$`)
	pathRE   = regexp.MustCompile(`^/[A-Za-z0-9._~/@%+-]{0,200}$`)
)

// checkApps 檢查應用代號格式；代號是否存在由應用程式控制模組檢查。
func checkApps(ids []string) error {
	if len(ids) > maxAppEntries {
		return errors.New("應用數量過多")
	}
	for _, id := range ids {
		if !appIDRE.MatchString(id) {
			return fmt.Errorf("應用代號 %q 不合法", id)
		}
	}
	return nil
}

// checkDomains 正規化並檢查網域；allowPath 決定是否可以帶路徑。
func checkDomains(ds []string, allowPath bool) error {
	if len(ds) > maxAppEntries {
		return errors.New("網域數量過多")
	}
	for i, d := range ds {
		host, path, hasPath := strings.Cut(strings.TrimSpace(d), "/")
		host = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(host, "."), "*."))
		if len(host) > 253 || !domainRE.MatchString(host) {
			return fmt.Errorf("網域 %q 不合法；請填網域名稱，不含 https:// 或 IP", d)
		}
		ds[i] = host
		if !hasPath || path == "" {
			continue
		}
		if !allowPath {
			return fmt.Errorf("%q 不可包含路徑", d)
		}
		if !pathRE.MatchString("/" + path) {
			return fmt.Errorf("路徑 %q 不合法", path)
		}
		ds[i] = host + "/" + path
	}
	return nil
}

// CheckDomains 正規化並檢查不帶路徑的網域清單。
func CheckDomains(ds []string) error { return checkDomains(ds, false) }

// validate 檢查應用程式控制規則。
func (a *AppPolicy) validate() error {
	if len(a.Rules) > maxAppRules {
		return fmt.Errorf("規則數量上限為 %d", maxAppRules)
	}
	if err := checkPrefixes(a.Src); err != nil {
		return err
	}
	for i := range a.Rules {
		r := &a.Rules[i]
		err := errors.Join(checkPrefixes(r.Src), checkApps(r.Apps), checkDomains(r.Domains, true))
		switch {
		case err != nil:
		case len(r.Name) > maxNameLen:
			err = errors.New("名稱過長")
		case r.Action != "accept" && r.Action != "drop":
			err = errors.New("動作只能是 accept 或 drop")
		case len(r.Apps) == 0 && len(r.Domains) == 0:
			err = errors.New("請至少選擇一個應用或填寫一個網域")
		}
		if err != nil {
			return fmt.Errorf("第 %d 條：%w", i+1, err)
		}
	}
	return nil
}

// validate 檢查 SSL 解密檢查設定。
func (p *InspectPolicy) validate() error {
	if err := errors.Join(checkPrefixes(p.Src), checkPrefixes(p.ExemptDst), checkApps(p.ExemptApps), checkDomains(p.ExemptDomains, false)); err != nil {
		return err
	}
	if _, err := ParsePorts(p.Ports); err != nil {
		return err
	}
	if p.Enabled && len(p.Src) == 0 {
		return errors.New("請填寫已安裝根憑證的來源網段")
	}
	if slices.ContainsFunc(p.Src, func(x netip.Prefix) bool { return x.Bits() == 0 }) {
		return errors.New("來源不可為整個網際網路，否則外部訪客也會收到本系統簽發的憑證")
	}
	return nil
}
