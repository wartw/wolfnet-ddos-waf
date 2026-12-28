package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// AddrGroup 是可重複使用的一組位址，讓多條規則共用同一份清單。
type AddrGroup struct {
	Name     string         `json:"name"`
	Prefixes []netip.Prefix `json:"prefixes"`
	Geo      Geo            `json:"geo,omitzero"` // 國家與 ASN，與網段任一符合即可
}

// Service 是一種服務：協定加上目的連接埠。
type Service struct {
	Name  string `json:"name"`
	Proto string `json:"proto"` // any、tcp、udp、tcp+udp、icmp
	Ports string `json:"ports"`
}

// 規則的方向。本機主動送出的流量必須明確指定才會受管制，
// 避免既有規則在升級後意外擋住本機自己的更新、DNS 與 SSL 解密代理。
const (
	DirAny     = ""        // 進入本機與轉送
	DirIn      = "in"      // 只有進入本機
	DirForward = "forward" // 只有經過本機轉送
	DirOut     = "out"     // 本機主動送出
)

const (
	maxGroups   = 200
	maxIfaces   = 16
	maxRefs     = 50    // 單一規則引用的群組或服務數
	maxExpanded = 50000 // 群組展開後所有規則合計的網段數，避免套用時間過長
	maxMatches  = 5000  // 服務展開後所有規則合計的比對條件數
)

// ifaceRE 是允許的網路介面名稱。名稱會寫進核心規則，因此只接受不需要跳脫的字元；
// Linux 的上限是 15 個字元。
var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)

// checkService 檢查協定與連接埠的組合。
func checkService(proto, ports string) error {
	rs, err := ParsePorts(ports)
	if err != nil {
		return err
	}
	switch proto {
	case "tcp", "udp", "tcp+udp":
	case "any", "icmp":
		if rs != nil {
			return errors.New("指定連接埠時，協定必須是 tcp、udp 或 tcp+udp")
		}
	default:
		return errors.New("協定不合法")
	}
	return nil
}

// checkGroupName 檢查群組名稱，並確認沒有重複。
func checkGroupName(name string, seen map[string]bool) error {
	switch {
	case name == "" || name != strings.TrimSpace(name):
		return errors.New("名稱不可空白，前後也不可有空格")
	case len(name) > maxNameLen:
		return errors.New("名稱過長")
	case seen[name]:
		return fmt.Errorf("名稱 %q 重複", name)
	}
	seen[name] = true
	return nil
}

// validateGroups 檢查位址群組與服務。空的群組會讓規則變成「不限制」，因此一律拒絕。
func (p *Policy) validateGroups() error {
	if len(p.Addrs) > maxGroups || len(p.Services) > maxGroups {
		return fmt.Errorf("位址群組與服務的數量上限各為 %d", maxGroups)
	}
	seen := map[string]bool{}
	for i := range p.Addrs {
		g := &p.Addrs[i]
		err := errors.Join(checkGroupName(g.Name, seen), checkPrefixes(g.Prefixes), g.Geo.validate())
		if len(g.Prefixes) == 0 && g.Geo.Empty() {
			err = errors.Join(err, errors.New("請至少填寫一個網段、國家或 ASN"))
		}
		if err != nil {
			return fmt.Errorf("位址群組第 %d 組：%w", i+1, err)
		}
	}
	clear(seen)
	for i, s := range p.Services {
		if err := errors.Join(checkGroupName(s.Name, seen), checkService(s.Proto, s.Ports)); err != nil {
			return fmt.Errorf("服務第 %d 項：%w", i+1, err)
		}
	}
	return nil
}

// Resolved 是展開群組後的規則條件。同一側的網段與 Geo 任一符合即可；兩者都空白代表不限制。
type Resolved struct {
	Src, Dst       []netip.Prefix
	SrcGeo, DstGeo Geo
	Services       []Service
}

// Resolve 展開一條規則引用的位址群組與服務。
// 引用不存在的群組必須回報錯誤；若當成空清單，規則會變成對所有人生效。
func (p *Policy) Resolve(r Rule) (Resolved, error) {
	out := Resolved{Services: []Service{{Proto: r.Proto, Ports: r.Ports}}}
	for _, side := range []struct {
		own    []netip.Prefix
		geo    Geo
		groups []string
		to     *[]netip.Prefix
		toGeo  *Geo
	}{{r.Src, r.SrcGeo, r.SrcGroups, &out.Src, &out.SrcGeo}, {r.Dst, r.DstGeo, r.DstGroups, &out.Dst, &out.DstGeo}} {
		*side.to, *side.toGeo = slices.Clone(side.own), side.geo
		for _, name := range side.groups {
			i := slices.IndexFunc(p.Addrs, func(g AddrGroup) bool { return g.Name == name })
			if i < 0 {
				return out, fmt.Errorf("找不到位址群組 %q", name)
			}
			*side.to = append(*side.to, p.Addrs[i].Prefixes...)
			*side.toGeo = side.toGeo.merge(p.Addrs[i].Geo)
		}
	}
	if len(r.Services) > 0 {
		out.Services = nil
	}
	for _, name := range r.Services {
		i := slices.IndexFunc(p.Services, func(s Service) bool { return s.Name == name })
		if i < 0 {
			return out, fmt.Errorf("找不到服務 %q", name)
		}
		out.Services = append(out.Services, p.Services[i])
	}
	return out, nil
}

// validateRules 檢查所有防火牆規則，以及展開群組後的總量。
func (p *Policy) validateRules() error {
	prefixes, matches := 0, 0
	for i := range p.Rules {
		r := &p.Rules[i]
		err := r.validate()
		var x Resolved
		if err == nil {
			x, err = p.Resolve(*r)
		}
		if err == nil {
			err = r.checkResolved(x)
		}
		if err == nil && r.Enabled && p.Inspect.Enabled && r.Direction != DirOut && len(r.IfOut) > 0 {
			// 被解密的連線會先進入本機代理，核心在那個階段不知道送出的介面；
			// 若照樣接受，這條規則會對被解密的連線默默失效。
			err = errors.New("啟用 SSL 解密檢查時，轉送規則不可指定送出介面，請改用目的網段")
		}
		if err != nil {
			return fmt.Errorf("防火牆第 %d 條：%w", i+1, err)
		}
		if r.Enabled {
			prefixes += (len(x.Src) + len(x.Dst)) * len(x.Services)
			matches += len(x.Services)
		}
	}
	if prefixes > maxExpanded || matches > maxMatches {
		return errors.New("所有規則展開群組後的內容過多，請合併網段或減少規則")
	}
	return nil
}

// validate 檢查單條規則本身的欄位。
func (r *Rule) validate() error {
	if len(r.Name) > maxNameLen {
		return errors.New("名稱過長")
	}
	if r.Action != "accept" && r.Action != "drop" && r.Action != "reject" {
		return errors.New("動作只能是 accept、drop 或 reject")
	}
	if err := checkService(r.Proto, r.Ports); err != nil {
		return err
	}
	if len(r.Services) > 0 && (r.Proto != "any" || r.Ports != "") {
		return errors.New("已選擇服務時，協定請選全部，目的連接埠請留空")
	}
	if len(r.SrcGroups) > maxRefs || len(r.DstGroups) > maxRefs || len(r.Services) > maxRefs {
		return fmt.Errorf("單一規則最多引用 %d 個群組或服務", maxRefs)
	}
	if _, err := ParsePorts(r.SrcPorts); err != nil {
		return fmt.Errorf("來源%w", err)
	}
	if err := errors.Join(checkPrefixes(r.Src), checkPrefixes(r.Dst), r.SrcGeo.validate(), r.DstGeo.validate()); err != nil {
		return err
	}
	switch r.Direction {
	case DirAny, DirIn, DirForward, DirOut:
	default:
		return errors.New("方向只能是 in、forward、out 或留空")
	}
	if len(r.IfIn) > 0 && r.Direction == DirOut {
		return errors.New("本機送出的流量沒有進入介面")
	}
	if len(r.IfOut) > 0 && r.Direction != DirForward && r.Direction != DirOut {
		return errors.New("指定送出介面時，方向必須是轉送或本機送出")
	}
	if len(r.IfIn) > maxIfaces || len(r.IfOut) > maxIfaces {
		return errors.New("網路介面過多")
	}
	for _, n := range slices.Concat(r.IfIn, r.IfOut) {
		if !ifaceRE.MatchString(n) {
			return fmt.Errorf("網路介面 %q 不合法", n)
		}
	}
	return nil
}

// checkResolved 檢查展開群組後才看得出來的矛盾。
func (r *Rule) checkResolved(x Resolved) error {
	if r.SrcPorts != "" {
		for _, s := range x.Services {
			if s.Proto == "any" || s.Proto == "icmp" {
				return errors.New("指定來源連接埠時，協定必須是 tcp、udp 或 tcp+udp")
			}
		}
	}
	// 國家與 ASN 同時涵蓋 IPv4 與 IPv6，不會造成版本衝突。
	if len(x.Src) > 0 && len(x.Dst) > 0 && x.SrcGeo.Empty() && x.DstGeo.Empty() {
		s4, s6 := Split(x.Src)
		d4, d6 := Split(x.Dst)
		if (len(s4) == 0 || len(d4) == 0) && (len(s6) == 0 || len(d6) == 0) {
			return errors.New("來源與目的沒有共同的 IP 版本，這條規則永遠不會符合")
		}
	}
	return nil
}
