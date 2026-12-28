package autoopen

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// 本系統在 iptables 建立的鏈。
const (
	chainIn  = "SCRUBD-IN"
	chainFwd = "SCRUBD-FWD"
)

// iptables 處理 iptables 管理的規則，包含 ufw 與 iptables-services。
type iptables struct {
	fam    string // ip 或 ip6
	legacy bool   // 使用舊版核心介面的 iptables-legacy
	bin    string
}

// newIPTables 建立以 nftables 為底層的 iptables 處理者，這是目前各發行版的預設。
func newIPTables(fam string) *iptables { return &iptables{fam: fam} }

// newLegacy 建立 iptables-legacy 的處理者。
func newLegacy(fam string) *iptables { return &iptables{fam: fam, legacy: true} }

// name 回傳顯示名稱。
func (t *iptables) name() string { return "iptables／ufw" }

// locate 找出對應的執行檔。
func (t *iptables) locate(ctx context.Context) string {
	base, kind := map[string]string{"ip": "iptables", "ip6": "ip6tables"}[t.fam], "-nft"
	if t.legacy {
		kind = "-legacy"
	}
	if b := find(base + kind); b != "" {
		return b
	}
	b := find(base)
	if b == "" {
		return ""
	}
	v, err := run(ctx, "", b, "-V")
	if err != nil || strings.Contains(v, "nf_tables") == t.legacy {
		return ""
	}
	return b
}

// present 回報核心內是否已有 filter 表。先確認才呼叫 iptables，避免只是查詢就載入模組或建立空表。
func (t *iptables) present(ctx context.Context) bool {
	if t.legacy {
		b, err := os.ReadFile("/proc/net/" + t.fam + "_tables_names")
		return err == nil && slices.Contains(strings.Fields(string(b)), "filter")
	}
	nft := find("nft")
	if nft == "" {
		return false
	}
	out, err := run(ctx, "", nft, "list", "tables", t.fam)
	return err == nil && slices.Contains(strings.Split(out, "\n"), "table "+t.fam+" filter")
}

// sync 實作 firewall。
func (t *iptables) sync(ctx context.Context, w Want) (kept, bool, error) {
	if !t.present(ctx) {
		return nil, false, nil
	}
	if t.bin == "" {
		if t.bin = t.locate(ctx); t.bin == "" {
			return nil, false, nil
		}
	}
	out, err := run(ctx, "", t.bin, "-w", "5", "-S")
	if err != nil {
		return nil, true, err
	}
	rs := parseSave(out)
	k := kept{}
	in, fwd := t.inRules(w.Ports, rs, k), append(t.fwdRules(w.Forwards), t.insideRules(w.Inside)...)
	activeIn, err1 := t.place(ctx, rs, "INPUT", chainIn, "ufw-before-input", in)
	activeFwd, err2 := t.place(ctx, rs, "FORWARD", chainFwd, "ufw-before-forward", fwd)
	return k, activeIn || activeFwd, errors.Join(err1, err2)
}

// ruleset 是 iptables -S 的內容。
type ruleset struct {
	policy map[string]string
	chains map[string][]string // 每條鏈的規則，不含「-A 鏈名」
}

// parseSave 解析 iptables -S 的輸出。
func parseSave(s string) ruleset {
	r := ruleset{map[string]string{}, map[string][]string{}}
	for line := range strings.Lines(s) {
		f := strings.SplitN(strings.TrimSpace(line), " ", 3)
		switch {
		case len(f) == 3 && f[0] == "-P":
			r.policy[f[1]], r.chains[f[1]] = f[2], []string{}
		case len(f) == 2 && f[0] == "-N":
			r.chains[f[1]] = []string{}
		case len(f) == 3 && f[0] == "-A":
			r.chains[f[1]] = append(r.chains[f[1]], f[2])
		}
	}
	return r
}

// terminal 回報規則是否不帶任何條件就丟棄或拒絕。
func terminal(rule string) bool {
	return rule == "-j DROP" || rule == "-j REJECT" || strings.HasPrefix(rule, "-j REJECT --reject-with ")
}

// mentions 回報使用者的規則是否已指名這個連接埠。
func (r ruleset) mentions(proto string, port uint16) bool {
	for chain, rules := range r.chains {
		if chain == chainIn || chain == chainFwd || r.forwardOnly(chain) {
			continue
		}
		for _, rule := range rules {
			f := strings.Fields(rule)
			if i := slices.Index(f, "-p"); i < 0 || i+1 >= len(f) || f[i+1] != proto {
				continue
			}
			if i := slices.Index(f, "-d"); i >= 0 && i+1 < len(f) && (i == 0 || f[i-1] != "!") && multicast(f[i+1]) {
				continue // 例如 ufw 內建的 mDNS 規則，與連到本機位址的服務無關
			}
			for i, x := range f[:len(f)-1] {
				if (x == "--dport" || x == "--dports") && (i == 0 || f[i-1] != "!") && portIn(f[i+1], ":", port) {
					return true
				}
			}
		}
	}
	return false
}

// multicast 回報目的位址或網段是否為群播。
func multicast(s string) bool {
	addr, _, _ := strings.Cut(s, "/")
	a, err := netip.ParseAddr(addr)
	return err == nil && a.IsMulticast()
}

// forwardOnly 回報這條鏈是否與本機服務無關，例如 Docker 替容器建立的轉送規則。
func (r ruleset) forwardOnly(chain string) bool {
	return chain == "FORWARD" || chain == "OUTPUT" || strings.HasPrefix(chain, "DOCKER") || strings.HasSuffix(chain, "-forward") || strings.HasSuffix(chain, "-output")
}

// portIn 判斷連接埠是否在「80,443,8000:8100」這類清單內。
func portIn(list, dash string, port uint16) bool {
	for part := range strings.SplitSeq(list, ",") {
		lo, hi, ranged := strings.Cut(strings.TrimSpace(part), dash)
		if !ranged {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 == nil && err2 == nil && a <= int(port) && int(port) <= b {
			return true
		}
	}
	return false
}

// inRules 產生放行規則，寫法與 iptables -S 的輸出一致，才能直接比對。
func (t *iptables) inRules(ports []Port, rs ruleset, k kept) []string {
	var out []string
	for _, p := range ports {
		if rs.mentions(p.Proto, p.Port) {
			k[Key(p)] = true
			continue
		}
		for _, a := range p.atoms(t.fam == "ip6") {
			s := ""
			if a.src != "" {
				s += "-s " + a.src + " "
			}
			if a.dst != "" {
				s += "-d " + a.dst + map[string]string{"ip": "/32 ", "ip6": "/128 "}[t.fam]
			}
			if a.iface != "" {
				s += "-i " + a.iface + " "
			}
			if r := s + fmt.Sprintf("-p %s -m %s --dport %d -j ACCEPT", p.Proto, p.Proto, p.Port); !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// fwdRules 產生連接埠轉送的放行規則，去程與回程各一條。
func (t *iptables) fwdRules(fs []Forward) []string {
	var out []string
	for _, f := range fs {
		if f.Target.Is6() != (t.fam == "ip6") {
			continue
		}
		ports, addr := strconv.Itoa(int(f.Lo)), f.Target.String()+map[string]string{"ip": "/32", "ip6": "/128"}[t.fam]
		if f.Hi != f.Lo {
			ports += ":" + strconv.Itoa(int(f.Hi))
		}
		for _, x := range [][2]string{{"-d", "--dport"}, {"-s", "--sport"}} {
			r := fmt.Sprintf("%s %s -p %s -m %s %s %s -m conntrack --ctstate DNAT -j ACCEPT", x[0], addr, f.Proto, f.Proto, x[1], ports)
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// insideRules 產生內部網路對外連線的放行規則，以及這些連線的回程。
func (t *iptables) insideRules(in []Inside) []string {
	var out []string
	for _, a := range insideAtoms(in, t.fam == "ip6") {
		s := ""
		if a.src != "" {
			s = "-s " + a.src + " "
		}
		out = append(out, s+"-i "+a.iface+" -j ACCEPT")
	}
	if len(out) > 0 {
		out = append(out, "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
	}
	return out
}

// place 建立或更新 chain，並讓 base 在正確的位置跳到它。base 不會擋下流量時不需要放行，回傳 false。
func (t *iptables) place(ctx context.Context, rs ruleset, base, chain, ufw string, rules []string) (bool, error) {
	jump := "-j " + chain
	cur := rs.chains[base]
	clean := slices.DeleteFunc(slices.Clone(cur), func(r string) bool { return r == jump })
	// 找出應該插入的位置（從 0 起算）；使用者的規則一律在前面。
	pos, blocks := len(clean), rs.policy[base] == "DROP"
	if i := slices.Index(clean, "-j "+ufw); i >= 0 {
		pos = i + 1
	} else if i := slices.IndexFunc(clean, terminal); i >= 0 {
		pos, blocks = i, true
	}
	var warn error
	if !blocks {
		// 有些工具把所有規則放在自己的鏈，並在鏈的最後全部封鎖；排在它後面沒有作用，排在前面又會蓋過使用者的封鎖。
		for _, r := range clean {
			name, ok := strings.CutPrefix(r, "-j ")
			if sub := rs.chains[name]; ok && len(sub) > 0 && slices.ContainsFunc(sub, terminal) {
				warn = fmt.Errorf("%s 由自訂的鏈 %s 封鎖，請在該鏈自行放行", base, name)
			}
		}
	}
	_, exists := rs.chains[chain]
	if len(rules) == 0 || !blocks {
		if len(rules) == 0 {
			warn = nil
		}
		return blocks || warn != nil, errors.Join(warn, t.remove(ctx, chain, base, len(cur)-len(clean), exists))
	}
	if !exists || !slices.Equal(rs.chains[chain], rules) {
		var b strings.Builder
		fmt.Fprintf(&b, "*filter\n:%s - [0:0]\n", chain) // 搭配 --noflush 時只清空這一條鏈
		for _, r := range rules {
			fmt.Fprintf(&b, "-A %s %s\n", chain, r)
		}
		b.WriteString("COMMIT\n")
		if _, err := run(ctx, b.String(), t.restore(), "-w", "5", "--noflush"); err != nil {
			return true, err
		}
	}
	if len(cur) == len(clean)+1 && cur[pos] == jump {
		return true, nil // 位置正確，不必更動
	}
	if err := t.remove(ctx, chain, base, len(cur)-len(clean), false); err != nil {
		return true, err
	}
	_, err := run(ctx, "", t.bin, "-w", "5", "-I", base, strconv.Itoa(pos+1), "-j", chain)
	return true, err
}

// restore 回傳對應的 iptables-restore。
func (t *iptables) restore() string {
	if base, ok := strings.CutSuffix(t.bin, "-nft"); ok {
		return base + "-nft-restore"
	}
	if base, ok := strings.CutSuffix(t.bin, "-legacy"); ok {
		return base + "-legacy-restore"
	}
	return t.bin + "-restore"
}

// remove 移除 base 內的 jumps 個跳轉；drop 為 true 時一併刪除整條鏈。
func (t *iptables) remove(ctx context.Context, chain, base string, jumps int, drop bool) error {
	for range jumps {
		if _, err := run(ctx, "", t.bin, "-w", "5", "-D", base, "-j", chain); err != nil {
			return err
		}
	}
	if !drop {
		return nil
	}
	if _, err := run(ctx, "", t.bin, "-w", "5", "-F", chain); err != nil {
		return err
	}
	_, err := run(ctx, "", t.bin, "-w", "5", "-X", chain)
	return err
}
