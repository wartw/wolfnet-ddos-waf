// Package netguard 補上閘道的基本網路防護：DoS 門檻、偽造來源、異常封包、路由與 NAT 迴圈，
// 以及依線路 MTU 自動調整 TCP MSS。
//
// 使用獨立的規則表 inet scrubd_guard，不影響清洗、防火牆、多線路與 QoS 的規則。
// 對外介面、內部網段與 MTU 都自動偵測，使用者不設定也能運作。
package netguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"

	"scrubd/internal/policy"
)

// 每項防護的動作。
const (
	ActBlock = "block" // 丟棄
	ActWatch = "watch" // 只計數，不丟棄
	ActOff   = "off"   // 不檢查
)

// 防護項目的代碼；同時用於計數器與集合的名稱。
const (
	Malformed = "malformed"
	State     = "state"
	Spoof     = "spoof"
	Amp       = "amp"
	ICMP      = "icmp"
	Frag      = "frag"
	Scan      = "scan"
	Service   = "service"
	Target    = "target"
	Loop      = "loop"
)

// Item 說明一項防護。
type Item struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Desc string `json:"desc"`
	src  bool   // 是否記錄來源；來源容易偽造的項目不記錄，以免誤導
}

// Items 是所有防護項目，依介面顯示順序排列。
var Items = []Item{
	{Malformed, "異常封包", "不合理的 TCP 旗標組合、連接埠 0、過小的 MSS，以及 ICMP 重新導向。", false},
	{State, "無連線狀態的封包", "ACK、RST 洪水，以及不屬於任何連線的轉送封包。", false},
	{Spoof, "偽造來源", "從外部進來卻自稱是本機或內部網段，以及從內部送出不屬於自己網段的來源。", false},
	{Amp, "反射放大攻擊", "沒有查詢過，卻從 NTP、SSDP、Memcached 等常被濫用的連接埠送來的 UDP 回應。", false},
	{ICMP, "Ping 洪水", "單一來源或整體的 ping 超過上限。", true},
	{Frag, "分段封包洪水", "單一來源的分段封包超過上限，避免耗盡重組資源。", true},
	{Scan, "連接埠掃描", "外部來源在一分鐘內嘗試太多不同的連接埠；之後 5 分鐘不接受它連到其他連接埠。", true},
	{Service, "服務連線速率", "外部來源對指定服務（例如 SSH、RDP）建立連線過快。", true},
	{Target, "單一服務洪水", "所有外部來源合計，對同一個位址與連接埠的新連線超過上限；可擋偽造來源的 SYN 洪水。", false},
	{Loop, "路由與 NAT 迴圈", "剛從上游（或內部路由器）送來，又會送回同一個地方的封包。", true},
}

// Rate 是對一項服務的新連線上限，只套用在外部來源。
type Rate struct {
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Proto     string `json:"proto"`      // tcp、udp 或 tcp+udp
	Ports     string `json:"ports"`      // 轉送前的目的連接埠，例如 22,3389
	PerSource int    `json:"per_source"` // 單一來源每分鐘的新連線數；0 代表不檢查
	Total     int    `json:"total"`      // 所有來源合計每秒的新連線數；0 代表不檢查
}

// MSS 是自動調整 TCP MSS 的設定。
type MSS struct {
	Enabled bool           `json:"enabled"`
	Probe   bool           `json:"probe"`  // 定期測試對外路徑實際能通過的大小
	Manual  map[string]int `json:"manual"` // 介面 → 指定的 MTU；優先於自動偵測
}

// Settings 是使用者可以調整的內容。
type Settings struct {
	Actions   map[string]string `json:"actions"`    // 項目 → 動作；沒有列出的項目為 block
	ICMPRate  int               `json:"icmp_rate"`  // 單一來源每秒的 ping 數
	FragRate  int               `json:"frag_rate"`  // 單一來源每秒的分段封包數
	ScanPorts int               `json:"scan_ports"` // 單一來源每分鐘可嘗試的不同連接埠數
	TargetCPS int               `json:"target_cps"` // 單一位址與連接埠每秒的新連線數
	Services  []Rate            `json:"services"`
	WANs      []string          `json:"wans"` // 自動偵測以外，另外視為對外的介面
	MSS       MSS               `json:"mss"`
}

const (
	maxServices = 64
	maxIfaces   = 64
	minMTU      = 576
	maxMTU      = 65535
)

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)

// Defaults 是第一次使用時的設定；正常使用不需要更改。
func Defaults() Settings {
	return Settings{Actions: map[string]string{}, ICMPRate: 100, FragRate: 5000, ScanPorts: 60, TargetCPS: 20000,
		Services: []Rate{{Name: "遠端登入（SSH、RDP）", Enabled: true, Proto: "tcp", Ports: "22,3389", PerSource: 60}},
		WANs:     []string{}, MSS: MSS{Enabled: true, Probe: true, Manual: map[string]int{}}}
}

// action 回傳項目的動作。
func (s Settings) action(id string) string {
	if a, ok := s.Actions[id]; ok {
		return a
	}
	return ActBlock
}

// Validate 檢查設定。所有會寫入規則的內容都必須先通過這裡。
func (s *Settings) Validate() error {
	for id, a := range s.Actions {
		if !slices.ContainsFunc(Items, func(i Item) bool { return i.ID == id }) {
			return fmt.Errorf("沒有 %q 這項防護", id)
		}
		if a != ActBlock && a != ActWatch && a != ActOff {
			return errors.New("動作只能是 block、watch 或 off")
		}
	}
	for _, x := range []struct {
		name     string
		v        int
		low, max int
	}{{"ping 上限", s.ICMPRate, 1, 1_000_000}, {"分段封包上限", s.FragRate, 10, 10_000_000}, {"掃描連接埠數", s.ScanPorts, 5, 10_000}, {"單一服務新連線上限", s.TargetCPS, 100, 10_000_000}} {
		if x.v < x.low || x.v > x.max {
			return fmt.Errorf("%s必須介於 %d 到 %d", x.name, x.low, x.max)
		}
	}
	if len(s.Services) > maxServices {
		return fmt.Errorf("服務上限最多 %d 筆", maxServices)
	}
	for i, r := range s.Services {
		if err := r.validate(); err != nil {
			return fmt.Errorf("服務第 %d 筆：%w", i+1, err)
		}
	}
	if len(s.WANs) > maxIfaces || len(s.MSS.Manual) > maxIfaces {
		return errors.New("介面過多")
	}
	for _, n := range s.WANs {
		if !ifaceRE.MatchString(n) || n == "lo" {
			return fmt.Errorf("網路介面 %q 不合法", n)
		}
	}
	for n, mtu := range s.MSS.Manual {
		if !ifaceRE.MatchString(n) {
			return fmt.Errorf("網路介面 %q 不合法", n)
		}
		if mtu < minMTU || mtu > maxMTU {
			return fmt.Errorf("%s 的 MTU 必須介於 %d 到 %d", n, minMTU, maxMTU)
		}
	}
	return nil
}

// validate 檢查單筆服務上限。
func (r Rate) validate() error {
	if len(r.Name) > 100 {
		return errors.New("名稱過長")
	}
	if r.Proto != "tcp" && r.Proto != "udp" && r.Proto != "tcp+udp" {
		return errors.New("協定只能是 tcp、udp 或 tcp+udp")
	}
	ports, err := policy.ParsePorts(r.Ports)
	if err != nil {
		return err
	}
	if ports == nil {
		return errors.New("請填寫連接埠")
	}
	if r.PerSource < 0 || r.PerSource > 1_000_000 || r.Total < 0 || r.Total > 10_000_000 {
		return errors.New("上限不合法")
	}
	if r.Enabled && r.PerSource == 0 && r.Total == 0 {
		return errors.New("單一來源與合計上限至少要填一項")
	}
	return nil
}

// load 讀取設定；檔案不存在時使用預設值，內容有問題時也使用預設值並回報，防護不會因此關閉。
func load(path string) (Settings, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Defaults(), nil
	}
	s := Defaults()
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	if err == nil {
		err = s.Validate()
	}
	if err != nil {
		return Defaults(), fmt.Errorf("%s 無法使用，網路防護改用預設值：%w", path, err)
	}
	return s, nil
}
