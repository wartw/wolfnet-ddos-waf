package dnsfilter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// 本檔負責強制 DNS 在 AdGuard Home 端的部分：讓裝置查不到外部加密 DNS 的網域。
// 規則寫在自訂規則中兩行標記之間，標記以外的內容一律保留。

const (
	markBegin = "! scrubd 強制 DNS：開始（自動產生，請勿修改）"
	markEnd   = "! scrubd 強制 DNS：結束"
	// recheck 是重新核對規則的間隔；有人在 AdGuard Home 刪除規則時會補回。
	recheck = 10 * time.Minute
)

// split 把自訂規則分成使用者的部分與本系統的部分。找不到結束標記時，只移除標記本身，不刪除任何規則。
func split(rules []string) (user, forced []string) {
	i := slices.Index(rules, markBegin)
	if i < 0 {
		return rules, nil
	}
	n := slices.Index(rules[i:], markEnd)
	if n < 0 {
		return slices.Concat(rules[:i], rules[i+1:]), nil
	}
	return slices.Concat(rules[:i], rules[i+n+1:]), rules[i+1 : i+n]
}

// join 是 split 的反向操作。
func join(user, forced []string) []string {
	out := slices.Clone(user)
	if len(forced) > 0 {
		out = append(append(append(out, markBegin), forced...), markEnd)
	}
	if out == nil {
		out = []string{} // API 不接受 null
	}
	return out
}

// SetForce 開啟或關閉強制 DNS；規則由 Run 在背景寫入。
func (c *Client) SetForce(on bool) {
	c.want.Lock()
	c.force = on
	c.want.Unlock()
	c.wake()
}

// SetResolverHosts 更新要封鎖的外部加密 DNS 網域。
func (c *Client) SetResolverHosts(hosts []string) {
	c.want.Lock()
	c.hosts = hosts
	c.want.Unlock()
	c.wake()
}

// wake 要求 Run 立即核對規則。
func (c *Client) wake() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// syncForced 讓 AdGuard Home 的規則與目前設定一致；內容相同時不寫入。
func (c *Client) syncForced(ctx context.Context) error {
	c.want.Lock()
	on, hosts := c.force, c.hosts
	c.want.Unlock()
	var rules []string
	if on {
		var err error
		if rules, err = forcedRules(hosts); err != nil {
			return err
		}
	}
	c.rules.Lock()
	defer c.rules.Unlock()
	var f filtering
	if err := c.do(ctx, "filtering/status", nil, &f); err != nil {
		return err
	}
	user, have := split(f.Rules)
	if slices.Equal(have, rules) && (on || !slices.Contains(f.Rules, markBegin)) {
		return nil
	}
	return c.do(ctx, "filtering/set_rules", map[string]any{"rules": join(user, rules)}, nil)
}

// Ready 在啟用強制 DNS 之前確認 AdGuard Home 真的能回答內部裝置的查詢；否則一套用就會全部斷線。
func (c *Client) Ready(ctx context.Context) error {
	if !c.Enabled() {
		return errors.New("請先啟用 DNS 過濾，再啟用強制 DNS")
	}
	var s status
	if err := c.do(ctx, "status", nil, &s); err != nil {
		return fmt.Errorf("強制 DNS 需要 AdGuard Home 正常運作：%w", err)
	}
	if !s.Running {
		return errors.New("AdGuard Home 的 DNS 服務沒有執行，啟用強制 DNS 會讓內部裝置無法上網")
	}
	if s.Port != c.cfg.DNSPort {
		return fmt.Errorf("AdGuard Home 的 DNS 連接埠是 %d，但設定檔的 dns_filter.dns_port 是 %d，請改成一致", s.Port, c.cfg.DNSPort)
	}
	if len(s.Addrs) > 0 && !slices.ContainsFunc(s.Addrs, reachable) {
		if c.managed != nil {
			return errors.New("沒有找到內部網路介面，DNS 目前只回答本機。請先確認內網介面已設定 IP")
		}
		return errors.New("AdGuard Home 只在本機位址回答 DNS，內部裝置連不到；請把它的 DNS 監聽介面改為內部網路介面或所有介面")
	}
	return nil
}

// reachable 判斷 AdGuard Home 列出的 DNS 位址是否可由其他裝置連入。無法解析的寫法不當成問題。
func reachable(s string) bool {
	if strings.Contains(s, "://") { // 加密 DNS 的網址不算一般 DNS
		return false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return true
		}
		a = ap.Addr()
	}
	return !a.IsLoopback()
}
