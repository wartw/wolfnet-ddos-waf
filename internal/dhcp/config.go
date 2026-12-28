package dhcp

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Config 是整份 DHCP 設定，由 WEB 介面編輯。
type Config struct {
	Enabled bool    `json:"enabled"` // 總開關；關閉時不開啟任何通訊端
	Scopes  []Scope `json:"scopes"`
}

// Scope 是一個網路介面上的發放設定。每個介面最多一份。
type Scope struct {
	Enabled      bool          `json:"enabled"`
	Interface    string        `json:"interface"`
	Start        netip.Addr    `json:"start"`
	End          netip.Addr    `json:"end"`
	Router       netip.Addr    `json:"router,omitzero"` // 留空為本機在這個介面的位址
	DNS          []netip.Addr  `json:"dns"`             // 留空為本機在這個介面的位址
	Domain       string        `json:"domain"`
	NTP          []netip.Addr  `json:"ntp"`
	LeaseMinutes int           `json:"lease_minutes"`
	KnownOnly    bool          `json:"known_only"` // 只發給固定 IP 清單內的裝置
	Reservations []Reservation `json:"reservations"`
	Options      []CustomOpt   `json:"options"`
}

// Reservation 讓指定的裝置固定取得同一個 IP。
type Reservation struct {
	MAC  hwAddr     `json:"mac"`
	IP   netip.Addr `json:"ip"`
	Name string     `json:"name"`
}

// CustomOpt 是額外的 DHCP 選項，例如網路電話或網路開機需要的設定。
type CustomOpt struct {
	Code  int    `json:"code"`
	Type  string `json:"type"` // ip、text 或 hex
	Value string `json:"value"`
}

const (
	maxScopes       = 64
	maxPool         = 65536
	maxReservations = 4096
	maxOptions      = 16
	maxOptionBytes  = 200 // 網域與自訂選項合計；回應長度有限，超過會放不下
)

var (
	ifaceRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)
	domainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// managedOpts 是由系統管理、不可自訂的選項；自訂後會造成互相矛盾的回應。
var managedOpts = map[int]bool{optMask: true, optRouter: true, optDNS: true, optHostname: true, optDomain: true, optNTP: true,
	50: true, 51: true, 52: true, 53: true, 54: true, 55: true, 56: true, 57: true, 58: true, 59: true, 61: true, optRelayInfo: true}

// encode 把自訂選項轉成封包內容。
func (o CustomOpt) encode() ([]byte, error) {
	if o.Code < 1 || o.Code > 254 || managedOpts[o.Code] {
		return nil, fmt.Errorf("選項 %d 不可自訂", o.Code)
	}
	var b []byte
	var err error
	switch o.Type {
	case "ip":
		for f := range strings.FieldsFuncSeq(o.Value, func(r rune) bool { return r == ',' || r == ' ' }) {
			a, e := netip.ParseAddr(f)
			if e != nil || !a.Is4() {
				return nil, fmt.Errorf("選項 %d 的內容必須是 IPv4 位址", o.Code)
			}
			b = append(b, ip4s(a)...)
		}
	case "text":
		b = []byte(o.Value)
	case "hex":
		if b, err = hex.DecodeString(strings.NewReplacer(":", "", " ", "").Replace(o.Value)); err != nil {
			return nil, fmt.Errorf("選項 %d 的內容必須是十六進位", o.Code)
		}
	default:
		return nil, fmt.Errorf("選項 %d 的類型只能是 ip、text 或 hex", o.Code)
	}
	if len(b) == 0 || len(b) > 255 {
		return nil, fmt.Errorf("選項 %d 的內容長度不正確", o.Code)
	}
	return b, nil
}

// host4 判斷是否為可以分配給主機的 IPv4 位址。
func host4(a netip.Addr) bool {
	return a.Is4() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast() && a.As4()[0] < 224 && a.As4()[0] != 0
}

// num 把 IPv4 位址轉成整數，方便計算範圍。
func num(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// addrOf 是 num 的反向。
func addrOf(n uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// Validate 檢查與網路介面無關的部分；網段是否相符在啟用時檢查。
func (c Config) Validate() error {
	if len(c.Scopes) > maxScopes {
		return fmt.Errorf("最多 %d 個介面", maxScopes)
	}
	seen := map[string]bool{}
	for _, s := range c.Scopes {
		if !ifaceRE.MatchString(s.Interface) || seen[s.Interface] {
			return fmt.Errorf("網路介面 %q 不正確或重複，每個介面只能有一份設定", s.Interface)
		}
		seen[s.Interface] = true
		if err := s.validate(); err != nil {
			return fmt.Errorf("%s：%w", s.Interface, err)
		}
	}
	return nil
}

// validate 檢查一份發放設定。
func (s Scope) validate() error {
	if !host4(s.Start) || !host4(s.End) || s.End.Less(s.Start) {
		return errors.New("起始與結束位址必須是 IPv4，且結束不可小於起始")
	}
	if num(s.End)-num(s.Start) >= maxPool {
		return fmt.Errorf("位址範圍最多 %d 個", maxPool)
	}
	if s.Router.IsValid() && !host4(s.Router) {
		return errors.New("閘道必須是 IPv4 位址")
	}
	if len(s.DNS) > 4 || len(s.NTP) > 4 {
		return errors.New("DNS 與 NTP 伺服器各最多 4 個")
	}
	for _, a := range s.DNS {
		if !host4(a) {
			return errors.New("DNS 伺服器必須是 IPv4 位址")
		}
	}
	for _, a := range s.NTP {
		if !host4(a) {
			return errors.New("NTP 伺服器必須是 IPv4 位址")
		}
	}
	if s.Domain != "" && (len(s.Domain) > 100 || !domainRE.MatchString(s.Domain)) {
		return errors.New("網域名稱格式不正確")
	}
	if s.LeaseMinutes < 5 || s.LeaseMinutes > 365*24*60 {
		return errors.New("租約時間必須介於 5 分鐘與 365 天")
	}
	if len(s.Reservations) > maxReservations {
		return fmt.Errorf("固定 IP 最多 %d 筆", maxReservations)
	}
	macs, ips := map[hwAddr]bool{}, map[netip.Addr]bool{}
	for _, r := range s.Reservations {
		if !r.MAC.unicast() || !host4(r.IP) {
			return errors.New("固定 IP 必須填寫 MAC 與 IPv4 位址")
		}
		if macs[r.MAC] || ips[r.IP] {
			return fmt.Errorf("固定 IP %s（%s）重複", r.IP, r.MAC)
		}
		macs[r.MAC], ips[r.IP] = true, true
		if r.Name != cleanName([]byte(r.Name)) {
			return fmt.Errorf("固定 IP %s 的名稱只能用英文、數字、點、底線與連字號，最多 63 字", r.IP)
		}
	}
	if len(s.Options) > maxOptions {
		return fmt.Errorf("自訂選項最多 %d 個", maxOptions)
	}
	total, codes := len(s.Domain), map[int]bool{}
	for _, o := range s.Options {
		b, err := o.encode()
		if err != nil {
			return err
		}
		if codes[o.Code] {
			return fmt.Errorf("選項 %d 重複", o.Code)
		}
		codes[o.Code] = true
		total += len(b) + 2
	}
	if total > maxOptionBytes {
		return fmt.Errorf("網域與自訂選項合計不可超過 %d 位元組", maxOptionBytes)
	}
	return nil
}

// fit 確認設定符合介面目前的網段。self 是本機在這個介面的位址與網段。
func (s Scope) fit(self netip.Prefix) error {
	if self.Bits() < 16 || self.Bits() > 30 {
		return fmt.Errorf("介面網段 %s 的大小不支援，必須介於 /16 與 /30", self)
	}
	usable := func(a netip.Addr) bool {
		n, mask := num(a), ^uint32(0)>>self.Bits()
		return self.Contains(a) && n&mask != 0 && n&mask != mask
	}
	if !usable(s.Start) || !usable(s.End) {
		return fmt.Errorf("位址範圍不在介面的網段 %s 內", self.Masked())
	}
	if s.Router.IsValid() && !usable(s.Router) {
		return fmt.Errorf("閘道 %s 不在介面的網段 %s 內", s.Router, self.Masked())
	}
	for _, r := range s.Reservations {
		if !usable(r.IP) || r.IP == self.Addr() || r.IP == s.Router {
			return fmt.Errorf("固定 IP %s 不在介面的網段內，或與本機、閘道相同", r.IP)
		}
	}
	return nil
}

// lease 回傳租約長度。
func (s Scope) lease() time.Duration { return time.Duration(s.LeaseMinutes) * time.Minute }
