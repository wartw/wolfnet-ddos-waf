package autoopen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// nftables 處理使用者自行撰寫的 nftables 規則，例如 /etc/nftables.conf。
type nftables struct{}

// nftMark 是規則註解的開頭，用來辨識本系統加入的規則；後面接內容的雜湊值。
const nftMark = "scrubd-auto-"

// name 回傳顯示名稱。
func (nftables) name() string { return "nftables 設定檔" }

// nftChain 是一條掛載在封包路徑上的鏈。
type nftChain struct {
	Family, Table, Name, Type, Hook, Policy string
}

// ref 回傳 nft 指令使用的寫法。名稱取自核心，可能含特殊字元，呼叫前必須先通過 nftName。
func (c nftChain) ref() string { return c.Family + " " + c.Table + " " + c.Name }

// nftName 限制可處理的名稱，避免奇怪的名稱被當成指令的一部分。
var nftName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// parseChains 從 nft -j list chains 挑出需要處理的鏈。
func parseChains(out string) ([]nftChain, error) {
	var doc struct {
		Nftables []struct {
			Chain *nftChain `json:"chain"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, err
	}
	var cs []nftChain
	for _, x := range doc.Nftables {
		c := x.Chain
		if c == nil || c.Type != "filter" || (c.Hook != "input" && c.Hook != "forward") || !slices.Contains([]string{"ip", "ip6", "inet"}, c.Family) {
			continue
		}
		switch {
		case strings.HasPrefix(c.Table, "scrubd"), c.Table == "firewalld": // 前者是本系統，後者另外處理
			continue
		case c.Name == strings.ToUpper(c.Hook): // 由 iptables 管理，混入 nft 規則會讓 iptables 無法讀取
			continue
		case !nftName.MatchString(c.Table) || !nftName.MatchString(c.Name):
			continue
		}
		cs = append(cs, *c)
	}
	return cs, nil
}

// sync 實作 firewall。
func (n nftables) sync(ctx context.Context, w Want) (kept, bool, error) {
	bin := find("nft")
	if bin == "" {
		return nil, false, nil
	}
	out, err := run(ctx, "", bin, "-j", "list", "chains")
	if err != nil {
		return nil, false, err
	}
	cs, err := parseChains(out)
	if err != nil {
		return nil, false, fmt.Errorf("無法解讀 nft 的輸出：%w", err)
	}
	k, active := kept{}, false
	var errs []error
	for _, c := range cs {
		text, err := run(ctx, "", bin, "-n", "-a", "list", "chain", c.Family, c.Table, c.Name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		st := parseChain(text)
		blocks := c.Policy == "drop" || st.tail != ""
		var rules []string
		if blocks && len(w.Ports)+len(w.Forwards)+len(w.Inside) > 0 {
			active = true
			if c.Hook == "input" {
				// 規則可能寫在同一張表的其他鏈，所以要看整張表；-t 不列出名單內容，避免資料過大。
				table, err := run(ctx, "", bin, "-n", "-t", "list", "table", c.Family, c.Table)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				rules = nftPorts(w.Ports, c.Family, table, k)
			} else {
				rules = append(nftForwards(w.Forwards, c.Family), nftInside(w.Inside, c.Family)...)
			}
		}
		if script := st.script(c, rules); script != "" {
			if _, err := run(ctx, script, bin, "-f", "-"); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return k, active, errors.Join(errs...)
}

// chainState 是一條鏈目前的內容。
type chainState struct {
	ours []string // 本系統規則的編號
	hash string   // 本系統規則的內容雜湊；不一致時為空白
	tail string   // 最後一條無條件封鎖規則的編號
}

// noise 是不影響判斷的動作：計數與記錄。
var noise = regexp.MustCompile(`counter packets \d+ bytes \d+|log (prefix "[^"]*" ?|level \S+ ?|flags [a-z ]+ ?|group \d+ ?)*|comment "[^"]*"`)

// tailVerdict 是不帶條件的封鎖。
var tailVerdict = regexp.MustCompile(`^(drop|reject( with .+)?)$`)

// handleRE 取出規則的編號。
var handleRE = regexp.MustCompile(` # handle (\d+)$`)

// markRE 取出本系統規則的雜湊值。
var markRE = regexp.MustCompile(`comment "` + nftMark + `([0-9a-f]+)"`)

// parseChain 解析 nft -a list chain 的輸出。
func parseChain(text string) chainState {
	var st chainState
	mixed := false
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		h := handleRE.FindStringSubmatch(line)
		if h == nil || strings.HasPrefix(line, "chain ") || strings.HasPrefix(line, "table ") || strings.HasPrefix(line, "type ") {
			continue
		}
		body := strings.TrimSuffix(line, h[0])
		if m := markRE.FindStringSubmatch(body); m != nil {
			if len(st.ours) > 0 && st.hash != m[1] {
				mixed = true
			}
			st.ours, st.hash = append(st.ours, h[1]), m[1]
			continue
		}
		st.tail = ""
		if tailVerdict.MatchString(strings.Join(strings.Fields(noise.ReplaceAllString(body, "")), " ")) {
			st.tail = h[1]
		}
	}
	if mixed {
		st.hash = ""
	}
	return st
}

// script 產生讓這條鏈符合 rules 的交易；已經一致時回傳空字串。
func (st chainState) script(c nftChain, rules []string) string {
	h := fnv.New64a()
	h.Write([]byte(strings.Join(rules, "\n")))
	sum := fmt.Sprintf("%x", h.Sum64())
	if len(st.ours) == len(rules) && (len(rules) == 0 || st.hash == sum) {
		return ""
	}
	var b strings.Builder
	for _, x := range st.ours {
		fmt.Fprintf(&b, "delete rule %s handle %s\n", c.ref(), x)
	}
	for _, r := range rules {
		if st.tail != "" { // 排在使用者的規則之後、最後的全部封鎖之前
			fmt.Fprintf(&b, "insert rule %s handle %s %s comment \"%s%s\"\n", c.ref(), st.tail, r, nftMark, sum)
		} else {
			fmt.Fprintf(&b, "add rule %s %s comment \"%s%s\"\n", c.ref(), r, nftMark, sum)
		}
	}
	return b.String()
}

// dportRE 找出規則指名的目的連接埠。
var dportRE = regexp.MustCompile(`(tcp|udp|th) dport (\{[^}]*\}|[0-9-]+)`)

// daddrRE 找出規則指定的單一目的位址或網段。
var daddrRE = regexp.MustCompile(`\bdaddr ([0-9a-fA-F:.]+)`)

// nftMentions 回報使用者的規則是否已指名這個連接埠。
func nftMentions(table, proto string, port uint16) bool {
	for line := range strings.Lines(table) {
		if m := daddrRE.FindStringSubmatch(line); markRE.MatchString(line) || m != nil && multicast(m[1]) {
			continue
		}
		for _, m := range dportRE.FindAllStringSubmatch(line, -1) {
			if (m[1] == proto || m[1] == "th") && portIn(strings.Trim(m[2], "{} "), "-", port) {
				return true
			}
		}
	}
	return false
}

// nftFamilies 列出一張表需要處理的 IP 版本。
func nftFamilies(family string) []string {
	if family == "inet" {
		return []string{"ip", "ip6"}
	}
	return []string{family}
}

// nftPorts 產生放行規則。
func nftPorts(ports []Port, family, table string, k kept) []string {
	var out []string
	for _, p := range ports {
		if nftMentions(table, p.Proto, p.Port) {
			k[Key(p)] = true
			continue
		}
		for _, f := range nftFamilies(family) {
			for _, a := range p.atoms(f == "ip6") {
				s := ""
				if a.iface != "" {
					s += fmt.Sprintf("iifname %q ", a.iface)
				}
				if a.src != "" {
					s += f + " saddr " + a.src + " "
				}
				if a.dst != "" {
					s += f + " daddr " + a.dst + " "
				}
				if r := s + fmt.Sprintf("%s dport %d accept", p.Proto, p.Port); !slices.Contains(out, r) {
					out = append(out, r)
				}
			}
		}
	}
	return out
}

// nftForwards 產生連接埠轉送的放行規則，去程與回程各一條。
func nftForwards(fs []Forward, family string) []string {
	var out []string
	for _, x := range fs {
		f := "ip"
		if x.Target.Is6() {
			f = "ip6"
		}
		if !slices.Contains(nftFamilies(family), f) {
			continue
		}
		ports := fmt.Sprint(x.Lo)
		if x.Hi != x.Lo {
			ports += fmt.Sprintf("-%d", x.Hi)
		}
		out = append(out, fmt.Sprintf("ct status dnat %s daddr %s %s dport %s accept", f, x.Target, x.Proto, ports),
			fmt.Sprintf("ct status dnat %s saddr %s %s sport %s accept", f, x.Target, x.Proto, ports))
	}
	return out
}

// nftInside 產生內部網路對外連線的放行規則，以及這些連線的回程。
func nftInside(in []Inside, family string) []string {
	var out []string
	for _, f := range nftFamilies(family) {
		for _, a := range insideAtoms(in, f == "ip6") {
			s := fmt.Sprintf("iifname %q ", a.iface)
			if a.src != "" {
				s += f + " saddr " + a.src + " "
			}
			if s += "accept"; !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	if len(out) > 0 {
		out = append(out, "ct state established,related accept")
	}
	return out
}

// Private 是只會出現在內部網路的位址範圍。
var Private = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10")}
