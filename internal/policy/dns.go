package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// DNSPolicy 是「強制 DNS」：內部裝置的 DNS 查詢一律由本機的 DNS 過濾回答，並封鎖改用其他 DNS 的方式。
//
// 建議以網路介面指定範圍：它同時涵蓋 IPv4 與 IPv6，也涵蓋使用者自行更改的位址。
// 只填 IPv4 網段時，裝置改走 IPv6 就能繞過。
type DNSPolicy struct {
	Enabled   bool           `json:"enabled"`
	IfIn      []string       `json:"if_in"`      // 內部網路介面；與 src 任一符合即可
	Src       []netip.Prefix `json:"src"`        // 內部網段
	ExemptSrc []netip.Prefix `json:"exempt_src"` // 不受管制的裝置，例如內部自己的 DNS 伺服器
	ExemptDst []netip.Prefix `json:"exempt_dst"` // 允許直接查詢的 DNS 伺服器
}

// validate 檢查強制 DNS 設定。介面名稱會寫進核心規則，必須符合嚴格格式。
func (d *DNSPolicy) validate() error {
	if err := errors.Join(checkPrefixes(d.Src), checkPrefixes(d.ExemptSrc), checkPrefixes(d.ExemptDst)); err != nil {
		return err
	}
	if len(d.IfIn) > maxIfaces {
		return fmt.Errorf("網路介面最多 %d 個", maxIfaces)
	}
	for _, n := range d.IfIn {
		if !ifaceRE.MatchString(n) {
			return fmt.Errorf("網路介面名稱 %q 不合法", n)
		}
	}
	if d.Enabled && len(d.IfIn) == 0 && len(d.Src) == 0 {
		return errors.New("請選擇內部網路介面，或填寫內部網段")
	}
	whole := func(p netip.Prefix) bool { return p.Bits() == 0 }
	if slices.ContainsFunc(d.Src, whole) {
		return errors.New("內部網段不可為整個網際網路，請改用網路介面指定")
	}
	if slices.ContainsFunc(d.ExemptSrc, whole) || slices.ContainsFunc(d.ExemptDst, whole) {
		return errors.New("例外不可為整個網際網路，否則強制 DNS 等於沒有作用")
	}
	return nil
}
