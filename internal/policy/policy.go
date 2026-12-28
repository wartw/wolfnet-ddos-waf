// Package policy 定義防火牆規則與 NAT 轉發規則，並負責驗證、保存與「限時確認」套用。
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Policy 是一整套防火牆與轉發規則。規則由上往下比對，先符合者先生效。
type Policy struct {
	Default string `json:"default"` // 沒有符合任何規則時：accept 或 drop
	Rules   []Rule `json:"rules"`
	NAT     []NAT  `json:"nat"`

	Addrs    []AddrGroup `json:"addrs"`    // 位址群組
	Services []Service   `json:"services"` // 自訂服務

	Apps    AppPolicy     `json:"apps"`
	Inspect InspectPolicy `json:"inspect"`
	DNS     DNSPolicy     `json:"dns"`
}

// Rule 是一條 ACL 規則；空白的條件代表不限制，所有條件都符合才算符合。
type Rule struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Action 是 accept、drop（不回應）或 reject（告知對方被拒絕）。
	Action    string         `json:"action"`
	Direction string         `json:"direction"` // 見 DirAny 等常數
	IfIn      []string       `json:"if_in"`     // 進入的網路介面
	IfOut     []string       `json:"if_out"`    // 送出的網路介面
	Proto     string         `json:"proto"`     // any、tcp、udp、tcp+udp、icmp
	Src       []netip.Prefix `json:"src"`
	SrcGroups []string       `json:"src_groups"`       // 位址群組名稱，與 src 任一符合即可
	SrcGeo    Geo            `json:"src_geo,omitzero"` // 來源國家與 ASN，與 src、src_groups 任一符合即可
	SrcPorts  string         `json:"src_ports"`
	Dst       []netip.Prefix `json:"dst"`
	DstGroups []string       `json:"dst_groups"`
	DstGeo    Geo            `json:"dst_geo,omitzero"`
	Ports     string         `json:"ports"`    // 目的連接埠，例如 80,443,8000-8100
	Services  []string       `json:"services"` // 服務名稱；使用時取代 proto 與 ports
	Sample    bool           `json:"sample"`   // 符合時是否保留封包樣本
}

// NAT 是一條連接埠轉發規則。
type NAT struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Mode 決定轉換方式：
	//   dnat     只改目的位址，後端看得到真實來源 IP。
	//   full     來源與目的都轉換（DNAT 加 SNAT），後端回程不必經過本機預設路由。
	//   fullcone 固定把一段對外連接埠對應到一台內部主機，任何外部來源都能連入，
	//            該主機從這些連接埠主動連出時，對外也維持同一個連接埠（遊戲主機、P2P 適用）。
	Mode       string         `json:"mode"`
	Proto      string         `json:"proto"`  // tcp、udp、tcp+udp
	Listen     netip.Addr     `json:"listen"` // 空白代表本機所有位址
	Ports      string         `json:"ports"`  // 單一連接埠或一段範圍
	Target     netip.Addr     `json:"target"`
	TargetPort uint16         `json:"target_port"` // 範圍轉發時必須為 0（沿用原連接埠）
	SNAT       netip.Addr     `json:"snat"`        // full、fullcone 的對外來源位址；空白時自動採用出口位址
	Src        []netip.Prefix `json:"src"`         // 限制可使用此轉發的來源
}

// PortRange 是一段連接埠；單一連接埠時 Lo 等於 Hi。
type PortRange struct{ Lo, Hi uint16 }

// String 以 nftables 接受的格式輸出。
func (r PortRange) String() string {
	if r.Lo == r.Hi {
		return strconv.Itoa(int(r.Lo))
	}
	return fmt.Sprintf("%d-%d", r.Lo, r.Hi)
}

// ParsePorts 解析連接埠字串，並合併重疊的範圍。空字串回傳 nil。
func ParsePorts(s string) ([]PortRange, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []PortRange
	for part := range strings.SplitSeq(s, ",") {
		lo, hi, ranged := strings.Cut(strings.TrimSpace(part), "-")
		if !ranged {
			hi = lo
		}
		a, err1 := strconv.ParseUint(lo, 10, 16)
		b, err2 := strconv.ParseUint(hi, 10, 16)
		if err1 != nil || err2 != nil || a == 0 || a > b {
			return nil, fmt.Errorf("連接埠 %q 不合法", part)
		}
		out = append(out, PortRange{uint16(a), uint16(b)})
	}
	slices.SortFunc(out, func(x, y PortRange) int { return int(x.Lo) - int(y.Lo) })
	merged := out[:1]
	for _, r := range out[1:] {
		if last := &merged[len(merged)-1]; r.Lo <= last.Hi {
			last.Hi = max(last.Hi, r.Hi)
		} else {
			merged = append(merged, r)
		}
	}
	return merged, nil
}

// MergePrefixes 正規化網段並移除已被其他網段涵蓋的項目。
func MergePrefixes(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		ps = append(ps, p.Masked())
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := ps[:0]
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Split 把網段依 IPv4、IPv6 分開。
func Split(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

// NormalizePrefix 把 IPv4-mapped IPv6 網段轉回 IPv4，並清掉主機位元。
func NormalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

const (
	maxRules    = 1000
	maxPrefixes = 1000
	maxNameLen  = 100
)

// checkPrefixes 檢查網段數量與內容。
func checkPrefixes(ps []netip.Prefix) error {
	if len(ps) > maxPrefixes {
		return errors.New("單一規則的網段過多")
	}
	for i, p := range ps {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return errors.New("網段不可空白或帶有介面名稱")
		}
		ps[i] = NormalizePrefix(p)
	}
	return nil
}

// Validate 檢查整套規則。所有會送進系統指令的內容都必須先通過這裡。
func (p *Policy) Validate() error {
	if p.Default != "accept" && p.Default != "drop" {
		return errors.New("預設動作只能是 accept 或 drop")
	}
	if len(p.Rules) > maxRules || len(p.NAT) > maxRules {
		return fmt.Errorf("規則數量上限為 %d", maxRules)
	}
	if err := errors.Join(p.validateGroups(), p.validateRules()); err != nil {
		return err
	}
	if err := p.Apps.validate(); err != nil {
		return fmt.Errorf("應用程式控制：%w", err)
	}
	if err := p.Inspect.validate(); err != nil {
		return fmt.Errorf("SSL 解密檢查：%w", err)
	}
	if err := p.DNS.validate(); err != nil {
		return fmt.Errorf("強制 DNS：%w", err)
	}
	for i := range p.NAT {
		if err := p.NAT[i].validate(); err != nil {
			return fmt.Errorf("轉發第 %d 條：%w", i+1, err)
		}
		for j := range i {
			if p.NAT[i].conflicts(p.NAT[j]) {
				return fmt.Errorf("轉發第 %d 條與第 %d 條的監聽連接埠重疊", i+1, j+1)
			}
		}
	}
	return nil
}

// validate 檢查單條轉發規則。
func (n *NAT) validate() error {
	if len(n.Name) > maxNameLen {
		return errors.New("名稱過長")
	}
	if n.Mode != "dnat" && n.Mode != "full" && n.Mode != "fullcone" {
		return errors.New("模式只能是 dnat、full 或 fullcone")
	}
	if n.Proto != "tcp" && n.Proto != "udp" && n.Proto != "tcp+udp" {
		return errors.New("協定只能是 tcp、udp 或 tcp+udp")
	}
	ports, err := ParsePorts(n.Ports)
	if err != nil {
		return err
	}
	if len(ports) != 1 {
		return errors.New("請填一個連接埠或一段連續範圍")
	}
	if ports[0].Lo != ports[0].Hi && n.TargetPort != 0 {
		return errors.New("轉發一段範圍時不可指定目標連接埠")
	}
	if n.Mode == "fullcone" && n.TargetPort != 0 {
		return errors.New("fullcone 模式內外連接埠相同，不可指定目標連接埠")
	}
	t := n.Target
	if !t.IsValid() || t.Zone() != "" || t.Is4In6() || t.IsUnspecified() || t.IsMulticast() || t.IsLoopback() {
		return errors.New("目標位址不合法")
	}
	for _, a := range []netip.Addr{n.Listen, n.SNAT} {
		if a.IsValid() && (a.Is4() != t.Is4() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified()) {
			return errors.New("監聽位址、來源位址必須與目標使用相同的 IP 版本；不限制時請留空")
		}
	}
	if n.Mode == "dnat" && n.SNAT.IsValid() {
		return errors.New("dnat 模式不可指定來源位址")
	}
	if err := checkPrefixes(n.Src); err != nil {
		return err
	}
	for _, p := range n.Src {
		if p.Addr().Is4() != t.Is4() {
			return errors.New("來源限制必須與目標使用相同的 IP 版本")
		}
	}
	return nil
}

// conflicts 判斷兩條已驗證的轉發規則是否搶用同一個入口。
func (n NAT) conflicts(o NAT) bool {
	if !n.Enabled || !o.Enabled || n.Target.Is4() != o.Target.Is4() {
		return false
	}
	if n.Listen.IsValid() && o.Listen.IsValid() && n.Listen != o.Listen {
		return false
	}
	if (n.Proto == "tcp" && o.Proto == "udp") || (n.Proto == "udp" && o.Proto == "tcp") {
		return false
	}
	a, _ := ParsePorts(n.Ports)
	b, _ := ParsePorts(o.Ports)
	return a[0].Lo <= b[0].Hi && b[0].Lo <= a[0].Hi
}

// Applier 是能把規則套用到作業系統的後端。
type Applier interface {
	// ApplyPolicy 以整套取代的方式套用；失敗時必須維持原本的規則。
	ApplyPolicy(ctx context.Context, p Policy) error
}

// ConfirmWindow 是套用後必須確認的時間；逾時自動復原，避免改錯規則把自己鎖在外面。
const ConfirmWindow = 60 * time.Second

// Store 管理目前生效的規則。只有確認過的規則才會寫入磁碟。
type Store struct {
	mu        sync.Mutex
	path      string
	backend   Applier
	confirmed Policy
	pending   *Policy
	deadline  time.Time
	timer     *time.Timer
	window    time.Duration
	onRevert  func(error)
}

// Open 載入已確認的規則並套用。沒有檔案時使用「全部放行、無規則」。
func Open(ctx context.Context, path string, b Applier, onRevert func(error)) (*Store, error) {
	s := &Store{path: path, backend: b, window: ConfirmWindow, onRevert: onRevert,
		confirmed: Policy{Default: "accept", Rules: []Rule{}, NAT: []NAT{}}}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &s.confirmed); err != nil {
			return nil, fmt.Errorf("%s 內容損壞：%w", path, err)
		}
		if err := s.confirmed.Validate(); err != nil {
			return nil, fmt.Errorf("%s：%w", path, err)
		}
	}
	if err := b.ApplyPolicy(ctx, s.confirmed); err != nil {
		return nil, fmt.Errorf("套用既有規則失敗：%w", err)
	}
	return s, nil
}

// State 是提供給管理介面的目前狀態。
type State struct {
	Policy   Policy    `json:"policy"`
	Pending  bool      `json:"pending"`
	Deadline time.Time `json:"deadline,omitzero"`
}

// Get 回傳目前生效的規則，以及是否正在等待確認。
func (s *Store) Get() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		return State{*s.pending, true, s.deadline}
	}
	return State{Policy: s.confirmed}
}

// Try 立即套用新規則並開始倒數；期限內沒有呼叫 Confirm 就自動復原。
func (s *Store) Try(ctx context.Context, p Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		return errors.New("上一次變更尚未確認，請先確認或復原")
	}
	if err := s.backend.ApplyPolicy(ctx, p); err != nil {
		return err
	}
	s.pending, s.deadline = &p, time.Now().Add(s.window)
	mine := s.pending
	s.timer = time.AfterFunc(s.window, func() { s.expire(mine) })
	return nil
}

// expire 在倒數結束時復原；只處理自己那一次變更，避免誤復原之後的新變更。
func (s *Store) expire(which *Policy) {
	s.mu.Lock()
	if s.pending != which {
		s.mu.Unlock()
		return
	}
	err := s.revertLocked()
	s.mu.Unlock()
	s.onRevert(err)
}

// revertLocked 恢復已確認的規則。呼叫者必須持有鎖。
func (s *Store) revertLocked() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	s.timer.Stop()
	s.pending = nil
	return s.backend.ApplyPolicy(ctx, s.confirmed)
}

// Revert 立即放棄尚未確認的變更。
func (s *Store) Revert() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return errors.New("沒有待確認的變更")
	}
	return s.revertLocked()
}

// Confirm 確認目前的變更並寫入磁碟。
func (s *Store) Confirm() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return errors.New("沒有待確認的變更，可能已逾時復原")
	}
	b, err := json.MarshalIndent(s.pending, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(s.path, b); err != nil {
		return err
	}
	s.timer.Stop()
	s.confirmed, s.pending = *s.pending, nil
	return nil
}

// Close 停止倒數，並復原尚未確認的變更。
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return nil
	}
	return s.revertLocked()
}

// WriteFileAtomic 先寫暫存檔再改名，斷電也不會留下半份檔案。
func WriteFileAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // CreateTemp 建立的檔案權限為 0600
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	err = errors.Join(werr, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
