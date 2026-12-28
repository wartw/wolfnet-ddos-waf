// Package sdwan 管理多條對外線路：健康檢查、斷線自動切換、負載平衡、
// 依來源、目的與應用程式選路，以及依線路品質自動選擇較好的線路。
//
// 選路由核心完成：nftables 為每條新連線選定線路並寫在連線標記，再由政策路由送到該線路的路由表。
// 程式只負責量測與更新選擇，因此程式短暫停止時既有連線不受影響。這個套件不更動 main 路由表；由本系統設定的線路，其預設路由由 wan 套件加入。
package sdwan

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"scrubd/internal/appctl"
	"scrubd/internal/policy"
	"scrubd/internal/wan"
)

const (
	// MaxLines 是線路數上限，也是線路編號的最大值。
	MaxLines = 16
	// Mark 是連線標記與封包標記中代表線路編號的位元，其餘位元屬於其他功能，不可更動。
	Mark = 0x001f0000

	maxRules   = 100
	maxTargets = 4
	maxPrefix  = 1000
	maxName    = 100
)

// Line 是一條對外線路。QoS 也使用這份設定。
type Line struct {
	ID      int    `json:"id"` // 1 到 16，建立後不變；寫在連線標記，因此不隨排序改變
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`

	Type string `json:"type"` // 見 wan.TypeSystem 等常數
	// Iface 是實際收送 IP 封包的介面。pppoe 由系統命名為 wan<ID>，重撥後名稱不變。
	Iface string `json:"iface"`
	// Parent 是 pppoe 撥號使用的網卡。多條 pppoe 線路可以使用同一張，各自取得位址。
	Parent    string         `json:"parent"`
	Addresses []netip.Prefix `json:"addresses"` // static 的位址，可以有多個
	User      string         `json:"user"`      // pppoe 帳號
	Password  string         `json:"password"`  // 只寫不讀；對外提供設定時一律清空

	// Phys 是底層的實體介面，由程式推算、不會保存。相同代表共用同一條實體線路：
	// 會一起中斷，也共用 DownMbps 與 UpMbps。
	Phys string `json:"phys,omitempty"`

	// Gateway4、Gateway6 留空時採用系統、DHCP 或 PPPoE 取得的預設閘道。
	Gateway4 netip.Addr `json:"gateway4"`
	Gateway6 netip.Addr `json:"gateway6"`

	DownMbps float64 `json:"down_mbps"` // 整條實體線路的下載速率；0 代表沒有填
	UpMbps   float64 `json:"up_mbps"`
	Weight   int     `json:"weight"` // 負載平衡的權重；0 代表依下載速率自動分配

	NAT4 bool `json:"nat4"` // 把內部來源轉換成線路的位址
	NAT6 bool `json:"nat6"`

	Targets []Target `json:"targets"` // 專用的檢查目標；空白時使用共用的檢查目標
}

// Target 是一個健康檢查目標。只接受 IP，避免 DNS 故障被誤判為線路故障。
type Target struct {
	Type string     `json:"type"` // ping 或 tcp
	Addr netip.Addr `json:"addr"`
	Port uint16     `json:"port"` // tcp 才需要
}

// Check 是健康檢查的設定。
type Check struct {
	IntervalMS int      `json:"interval_ms"`
	TimeoutMS  int      `json:"timeout_ms"`
	Fail       int      `json:"fail"`    // 連續失敗幾次判定斷線
	Recover    int      `json:"recover"` // 連續成功幾次判定恢復
	Targets    []Target `json:"targets"`
	// HoldSec 與 MarginPct 避免頻繁切換：另一條線路必須持續較好這麼久，且至少好這個比例，才會改用。
	HoldSec   int `json:"hold_sec"`
	MarginPct int `json:"margin_pct"`
}

// 選擇線路的方式。
const (
	ModeFailover = "failover" // 依順序使用第一條正常的線路
	ModeBalance  = "balance"  // 依權重分散到所有正常的線路
	ModeQuality  = "quality"  // 自動使用目前品質最好的線路
)

// 負載平衡時，哪些連線必須走同一條線路。
const (
	StickSource  = "source"  // 同一個內部來源走同一條；相容性最好
	StickPair    = "pair"    // 同一組來源與目的走同一條
	StickSession = "session" // 每條連線各自分配；最平均，但部分網站會因來源位址改變而登出
)

// Strategy 描述如何從一組線路中選出一條。
type Strategy struct {
	Mode  string `json:"mode"`
	Lines []int  `json:"lines"` // 線路編號，依優先順序；空白代表所有啟用的線路
	Stick string `json:"stick"` // 只用於負載平衡；空白等同 source
	// 品質門檻；0 代表不檢查。超過門檻的線路會暫時不使用，除非沒有其他選擇。
	MaxLatencyMS int `json:"max_latency_ms"`
	MaxJitterMS  int `json:"max_jitter_ms"`
	MaxLossPct   int `json:"max_loss_pct"`
}

// Rule 是一條選路規則，由上往下比對，先符合的先生效。空白的條件代表不限制。
type Rule struct {
	Name    string         `json:"name"`
	Enabled bool           `json:"enabled"`
	IfIn    []string       `json:"if_in"`
	Src     []netip.Prefix `json:"src"`
	Dst     []netip.Prefix `json:"dst"`
	Proto   string         `json:"proto"` // any、tcp、udp、tcp+udp、icmp
	Ports   string         `json:"ports"`
	Apps    []string       `json:"apps"`    // 應用代號或「cat:分類」，與網域任一符合即可
	Domains []string       `json:"domains"` // 含子網域
	Use     Strategy       `json:"use"`
	// Strict 為 true 時，指定的線路全部中斷就丟棄，不改走其他線路。
	Strict bool `json:"strict"`
}

// ByApp 回報規則是否需要應用程式辨識。
func (r *Rule) ByApp() bool { return len(r.Apps) > 0 || len(r.Domains) > 0 }

// Config 是整份多線路設定。
type Config struct {
	Enabled bool     `json:"enabled"` // 關閉時線路設定仍保留，供 QoS 使用
	Lines   []Line   `json:"lines"`
	Check   Check    `json:"check"`
	Rules   []Rule   `json:"rules"`
	Default Strategy `json:"default"` // 沒有符合任何規則時
}

// Defaults 是第一次使用時的設定：雙線備援的一般建議值。
func Defaults() Config {
	return Config{Lines: []Line{}, Rules: []Rule{}, Default: Strategy{Mode: ModeFailover, Lines: []int{}, Stick: StickSource},
		Check: Check{IntervalMS: 1000, TimeoutMS: 1000, Fail: 3, Recover: 5, HoldSec: 30, MarginPct: 20, Targets: []Target{
			{Type: "ping", Addr: netip.MustParseAddr("1.1.1.1")}, {Type: "ping", Addr: netip.MustParseAddr("8.8.8.8")}}}}
}

// ifaceRE 是允許的介面名稱。名稱會寫進核心規則，只接受不需要跳脫的字元。
var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)

// line 依編號尋找線路；找不到時回傳 nil。
func (c *Config) line(id int) *Line {
	for i := range c.Lines {
		if c.Lines[i].ID == id {
			return &c.Lines[i]
		}
	}
	return nil
}

// Validate 正規化並檢查整份設定。所有會送進系統的內容都必須先通過這裡。
func (c *Config) Validate() error {
	if len(c.Lines) > MaxLines || len(c.Rules) > maxRules {
		return fmt.Errorf("線路最多 %d 條，選路規則最多 %d 條", MaxLines, maxRules)
	}
	ids, names, ifs, enabled := map[int]bool{}, map[string]bool{}, map[string]bool{}, 0
	speed := map[string][2]float64{}
	for i := range c.Lines {
		l := &c.Lines[i]
		if err := l.validate(); err != nil {
			return fmt.Errorf("線路 %q：%w", l.Name, err)
		}
		if ids[l.ID] || names[l.Name] {
			return fmt.Errorf("線路 %q 的編號或名稱重複", l.Name)
		}
		if ifs[l.Iface] {
			return fmt.Errorf("網路介面 %s 已由另一條線路使用；多條線路接在同一張網卡時，請先建立 VLAN 介面", l.Iface)
		}
		ids[l.ID], names[l.Name], ifs[l.Iface] = true, true, true
		if l.Type == wan.TypePPPoE {
			v := [2]float64{l.DownMbps, l.UpMbps}
			if old, ok := speed[l.Parent]; ok && old != v {
				return fmt.Errorf("線路 %q 與其他 PPPoE 線路共用 %s，速率請填相同的數值（整條實體線路的速率）", l.Name, l.Parent)
			}
			speed[l.Parent] = v
		}
		if l.Enabled {
			enabled++
		}
	}
	if c.Enabled && enabled == 0 {
		return errors.New("請至少啟用一條線路")
	}
	if err := c.Check.validate(); err != nil {
		return fmt.Errorf("健康檢查：%w", err)
	}
	if err := c.Default.validate(ids); err != nil {
		return fmt.Errorf("預設選路：%w", err)
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		err := r.validate(ids)
		if err == nil && slices.ContainsFunc(r.IfIn, func(n string) bool { return ifs[n] }) {
			err = errors.New("進入介面是對外線路；從外部連入的流量固定由原線路回覆，不適用選路規則")
		}
		if err != nil {
			return fmt.Errorf("選路規則第 %d 條：%w", i+1, err)
		}
	}
	return nil
}

// validate 檢查單一線路。
func (l *Line) validate() error {
	if l.ID < 1 || l.ID > MaxLines {
		return fmt.Errorf("編號必須介於 1 與 %d", MaxLines)
	}
	if l.Name == "" || l.Name != strings.TrimSpace(l.Name) || len(l.Name) > maxName {
		return errors.New("名稱不可空白或過長，前後也不可有空格")
	}
	if l.Type == "" {
		l.Type = wan.TypeSystem
	}
	if l.Type == wan.TypePPPoE {
		l.Iface = wan.PPPName(l.ID)
		if !ifaceRE.MatchString(l.Parent) || l.Parent == "lo" {
			return fmt.Errorf("撥號網卡 %q 不合法", l.Parent)
		}
	} else { // 不保存用不到的內容，避免舊密碼留在設定檔
		l.Parent, l.User, l.Password = "", "", ""
	}
	if l.Type != wan.TypeStatic {
		l.Addresses = nil
	}
	l.Phys = ""
	if !ifaceRE.MatchString(l.Iface) || l.Iface == "lo" {
		return fmt.Errorf("網路介面 %q 不合法", l.Iface)
	}
	if g := l.Gateway4; g.IsValid() && (!g.Is4() || g.IsUnspecified() || g.IsMulticast() || g.IsLoopback()) {
		return errors.New("IPv4 閘道不合法")
	}
	if g := l.Gateway6; g.IsValid() && (!g.Is6() || g.Is4In6() || g.Zone() != "" || g.IsUnspecified() || g.IsMulticast() || g.IsLoopback()) {
		return errors.New("IPv6 閘道不合法；請不要包含 % 與介面名稱")
	}
	if l.Type == wan.TypeDHCP || l.Type == wan.TypePPPoE {
		// 這兩種方式的 IPv4 閘道由對方提供。
		l.Gateway4 = netip.Addr{}
	}
	if err := l.spec().Validate(); err != nil {
		return err
	}
	// 反向條件可同時擋下 NaN。
	if !(l.DownMbps >= 0 && l.DownMbps <= 1e6 && l.UpMbps >= 0 && l.UpMbps <= 1e6) {
		return errors.New("速率必須介於 0 與 1000000 Mbps")
	}
	if l.Weight < 0 || l.Weight > 100 {
		return errors.New("權重必須介於 0 與 100")
	}
	return checkTargets(l.Targets)
}

// spec 是交給連線程式的內容；它只需要知道如何建立連線。
func (l *Line) spec() wan.Spec {
	return wan.Spec{ID: l.ID, Type: l.Type, Iface: l.Iface, Parent: l.Parent, Addresses: l.Addresses,
		Gateway4: l.Gateway4, Gateway6: l.Gateway6, User: l.User, Password: l.Password}
}

// checkTargets 檢查健康檢查目標。
func checkTargets(ts []Target) error {
	if len(ts) > maxTargets {
		return fmt.Errorf("檢查目標最多 %d 個", maxTargets)
	}
	for i, t := range ts {
		a := t.Addr
		if !a.IsValid() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return errors.New("檢查目標必須是一般的 IP 位址")
		}
		switch t.Type {
		case "ping":
			ts[i].Port = 0
		case "tcp":
			if t.Port == 0 {
				return errors.New("tcp 檢查必須填寫連接埠")
			}
		default:
			return errors.New("檢查方式只能是 ping 或 tcp")
		}
		if slices.Contains(ts[:i], ts[i]) {
			return fmt.Errorf("檢查目標 %s 重複", a)
		}
	}
	return nil
}

// validate 檢查健康檢查設定。
func (c *Check) validate() error {
	switch {
	case c.IntervalMS < 200 || c.IntervalMS > 60000:
		return errors.New("間隔必須介於 200 與 60000 毫秒")
	case c.TimeoutMS < 50 || c.TimeoutMS > 10000:
		return errors.New("逾時必須介於 50 與 10000 毫秒")
	case c.Fail < 1 || c.Fail > 100 || c.Recover < 1 || c.Recover > 1000:
		return errors.New("判定次數不合理")
	case c.HoldSec < 1 || c.HoldSec > 3600 || c.MarginPct < 0 || c.MarginPct > 500:
		return errors.New("切換條件不合理")
	case len(c.Targets) == 0:
		return errors.New("請至少填寫一個檢查目標")
	}
	return checkTargets(c.Targets)
}

// validate 檢查選擇方式；ids 是已定義的線路編號。
func (s *Strategy) validate(ids map[int]bool) error {
	if s.Mode != ModeFailover && s.Mode != ModeBalance && s.Mode != ModeQuality {
		return errors.New("選路方式只能是 failover、balance 或 quality")
	}
	if s.Stick == "" {
		s.Stick = StickSource
	}
	if s.Stick != StickSource && s.Stick != StickPair && s.Stick != StickSession {
		return errors.New("連線分配方式只能是 source、pair 或 session")
	}
	for i, id := range s.Lines {
		if !ids[id] {
			return fmt.Errorf("找不到編號 %d 的線路", id)
		}
		if slices.Contains(s.Lines[:i], id) {
			return errors.New("線路重複")
		}
	}
	if s.MaxLatencyMS < 0 || s.MaxLatencyMS > 60000 || s.MaxJitterMS < 0 || s.MaxJitterMS > 60000 || s.MaxLossPct < 0 || s.MaxLossPct > 99 {
		return errors.New("品質門檻不合理")
	}
	return nil
}

// validate 檢查單條選路規則。
func (r *Rule) validate(ids map[int]bool) error {
	if len(r.Name) > maxName {
		return errors.New("名稱過長")
	}
	if len(r.IfIn) > MaxLines {
		return errors.New("網路介面過多")
	}
	for _, n := range r.IfIn {
		if !ifaceRE.MatchString(n) {
			return fmt.Errorf("網路介面 %q 不合法", n)
		}
	}
	for _, ps := range [][]netip.Prefix{r.Src, r.Dst} {
		if len(ps) > maxPrefix {
			return errors.New("網段過多")
		}
		for i, p := range ps {
			if !p.IsValid() || p.Addr().Zone() != "" {
				return errors.New("網段不合法")
			}
			ps[i] = policy.NormalizePrefix(p)
		}
	}
	if len(r.Src) > 0 && len(r.Dst) > 0 {
		s4, s6 := policy.Split(r.Src)
		d4, d6 := policy.Split(r.Dst)
		if (len(s4) == 0 || len(d4) == 0) && (len(s6) == 0 || len(d6) == 0) {
			return errors.New("來源與目的沒有共同的 IP 版本，這條規則永遠不會符合")
		}
	}
	ports, err := policy.ParsePorts(r.Ports)
	if err != nil {
		return err
	}
	switch r.Proto {
	case "tcp", "udp", "tcp+udp":
	case "any", "icmp":
		if ports != nil {
			return errors.New("指定連接埠時，協定必須是 tcp、udp 或 tcp+udp")
		}
	default:
		return errors.New("協定不合法")
	}
	if r.ByApp() {
		if r.Proto == "icmp" {
			return errors.New("ICMP 無法依應用程式選路")
		}
		if _, err := appctl.NewMatcher(r.Apps, r.Domains); err != nil {
			return err
		}
	}
	if r.Strict && len(r.Use.Lines) == 0 {
		return errors.New("只允許走指定線路時，請選擇線路")
	}
	return r.Use.validate(ids)
}
