package qos

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// 本檔只產生 tc 與 nft 的指令文字，不執行。內容只有數字、位址，以及通過檢查的介面名稱。

const (
	table   = "scrubd_qos"
	ifbName = "scrubdqos" // 整形用虛擬介面的名稱開頭
	ifbDown = ifbName     // 下載方向；所有內網介面共用，才能算出整條線路的總量
	ifbUp   = ifbName + "up"
	major   = 0x5c  // 本功能的 qdisc 編號，也用來辨認是不是自己建立的
	pref    = 49820 // 過濾器的優先順序，刪除時只刪這一個

	// markBit 標示需要整形的封包，其他流量（例如內網之間）不必繞經整形介面。
	// 其他位元由應用程式控制（0x07000000）與多線路（0x001f0000）使用。
	markBit = 0x00800000

	slotBits = 11 // 類別編號的低位是使用者名額，高位是線路編號（1–16）
	sysSlot  = 1<<slotBits - 1
	maxSlots = 2000 // 每條線路同時分類的使用者數；超過的共用系統類別
	maxLine  = 16
)

// Line 是一條對外線路；由多線路功能提供。
type Line struct {
	ID       int
	Name     string
	Iface    string
	Phys     string  // 實體線路；相同時共用頻寬，例如同一條線路上的多個 PPPoE 撥號
	Down, Up float64 // Mbps，整條實體線路的速率；0 代表沒有填寫
}

// pipe 是一份獨立計算的頻寬：一條實體線路，以及使用它的所有線路。
type pipe struct {
	id       int // 成員中最小的線路編號
	names    []string
	ifaces   []string
	ids      []int
	down, up float64 // 每秒位元數
}

// groupLines 把線路依實體線路分組，並略過沒有填寫任何頻寬的線路。
func groupLines(lines []Line) []pipe {
	lines = slices.Clone(lines)
	slices.SortFunc(lines, func(a, b Line) int { return a.ID - b.ID })
	var out []pipe
	at := map[string]int{}
	for _, l := range lines {
		if l.ID < 1 || l.ID > maxLine || !ifaceRE.MatchString(l.Iface) || !(l.Down > 0 || l.Up > 0) {
			continue
		}
		key := l.Phys
		if key == "" {
			key = l.Iface
		}
		i, seen := at[key]
		if !seen {
			i = len(out)
			at[key] = i
			out = append(out, pipe{id: l.ID, down: max(l.Down, 0) * mbit, up: max(l.Up, 0) * mbit})
		}
		p := &out[i]
		p.ids = append(p.ids, l.ID)
		p.names = append(p.names, l.Name)
		if !slices.Contains(p.ifaces, l.Iface) {
			p.ifaces = append(p.ifaces, l.Iface)
		}
	}
	return out
}

// quantum 是借用頻寬時每輪送出的位元組數；每位使用者相同，借到的頻寬才會相同。
// 核心會把封包合併到最大約 64 KB，低於這個值時會變成按封包數輪流，大封包的人就會分到比較多。
// 額度大不會拖慢小流量：保底內的封包一律先送，不必參加輪流。
const quantum = 70000

// minor 是某條線路某個名額的類別編號；名額 0 是整條線路。
func minor(line, slot int) int { return line<<slotBits | slot }

// classID 是 tc 與 nft 共用的類別寫法。
func classID(line, slot int) string { return fmt.Sprintf("%x:%x", major, minor(line, slot)) }

// burst 是允許瞬間送出的位元組數：10 毫秒的量，且至少能容納幾個封包。
func burst(rate float64) int { return max(int(rate/8*0.01), 15000) }

// classLine 產生建立或修改一個 HTB 類別的指令。verb 是 add 或 change。
func classLine(verb, dev, parent, id string, rate, ceil float64, prio int) string {
	return fmt.Sprintf("class %s dev %s parent %s classid %s htb rate %dbit ceil %dbit burst %db cburst %db prio %d quantum %d\n",
		verb, dev, parent, id, int64(rate), int64(ceil), burst(rate), burst(ceil), prio, quantum)
}

// leafLine 在類別底下加上 fq_codel：同一位使用者的多條連線公平排隊，小封包（語音、遊戲、DNS）不必等大量下載。
func leafLine(dev, parent string) string {
	return fmt.Sprintf("qdisc add dev %s parent %s fq_codel flows 256 limit 2048 memory_limit 8Mb\n", dev, parent)
}

// lineClasses 產生一條線路其中一個方向的線路類別與系統類別。
func lineClasses(verb, dev string, line int, p plan) string {
	top := fmt.Sprintf("%x:", major)
	s := classLine(verb, dev, top, classID(line, 0), p.total, p.total, 0)
	// 系統類別的優先順序較高：本機送出的流量、線路偵測與新使用者的第一批封包不受大量流量影響。
	// 上限是總速率的一半，避免它反過來壓過使用者。
	s += classLine(verb, dev, classID(line, 0), classID(line, sysSlot), p.system, max(p.total/2, p.system), 0)
	if verb == "add" {
		s += leafLine(dev, classID(line, sysSlot))
	}
	return s
}

// userClass 產生一位使用者的類別。
func userClass(verb, dev string, line, slot int, p plan) string {
	s := classLine(verb, dev, classID(line, 0), classID(line, slot), p.guarantee, p.ceil, 1)
	if verb == "add" {
		s += leafLine(dev, classID(line, slot))
	}
	return s
}

// families 是兩種 IP 版本在 nftables 內的寫法。
var families = []struct{ n, typ, proto string }{{"4", "ipv4_addr", "ip"}, {"6", "ipv6_addr", "ip6"}}

// quoted 把介面名稱寫成 nft 的集合。
func quoted(names []string) string { return `{ "` + strings.Join(names, `", "`) + `" }` }

// tableScript 產生分類用的規則表。這張表只標示封包屬於哪個類別，不丟棄任何封包。
//
// 掛在 forward：這裡同時知道進出介面，而且來源還沒被 NAT 改寫、回程目的已經還原，看得到真正的內網 IP。
// 尚未分類的使用者先用系統類別，並記到 seen 集合，由程式在下一輪替他建立自己的類別。
// 本機自己送往線路的流量一律使用系統類別。
func tableScript(lans []string, pipes []pipe) string {
	var b, fwd, out strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table inet %s\ndelete table inet %s\ntable inet %s {", table, table, table)
	for _, p := range pipes {
		for _, f := range families {
			w(" map user%d_%s { type %s : classid; }", p.id, f.n, f.typ)
			w(" set seen%d_%s { type %s; size 4096; flags dynamic, timeout; timeout 30s; }", p.id, f.n, f.typ)
		}
		wan := quoted(p.ifaces)
		for _, d := range []struct {
			name, key, in, out string
			rate               float64
		}{{"up", "saddr", quoted(lans), wan, p.up}, {"down", "daddr", wan, quoted(lans), p.down}} {
			if d.rate == 0 {
				continue
			}
			w(" chain %s%d {\n  meta mark set meta mark | 0x%08x", d.name, p.id, markBit)
			for _, f := range families {
				w("  meta priority set %s %s map @user%d_%s accept", f.proto, d.key, p.id, f.n)
			}
			w("  meta priority set %s", classID(p.id, sysSlot))
			for _, f := range families {
				w("  add @seen%d_%s { %s %s }", p.id, f.n, f.proto, d.key)
			}
			w(" }")
			fmt.Fprintf(&fwd, "  iifname %s oifname %s goto %s%d\n", d.in, d.out, d.name, p.id)
			if d.name == "up" {
				fmt.Fprintf(&out, "  oifname %s meta mark set meta mark | 0x%08x meta priority set %s\n", wan, markBit, classID(p.id, sysSlot))
			}
		}
	}
	w(" chain forward {\n  type filter hook forward priority filter + 20; policy accept;\n%s }", fwd.String())
	w(" chain output {\n  type filter hook output priority filter + 20; policy accept;\n%s }\n}", out.String())
	return b.String()
}

// filterLine 讓一個介面送出、帶有標記的封包先經過整形介面。clsact 不影響介面原有的佇列設定。
func filterLine(dev, ifb string) string {
	return fmt.Sprintf("filter add dev %s egress protocol all pref %d handle 0x%x/0x%x fw action mirred egress redirect dev %s\n",
		dev, pref, markBit, markBit, ifb)
}

// elemScript 產生新增或刪除使用者對應的指令。verb 是 add 或 delete。
func elemScript(verb string, line int, users map[netip.Addr]int) string {
	var parts [2][]string
	for a, slot := range users {
		i := 0
		if a.Is6() {
			i = 1
		}
		e := a.String()
		if verb == "add" {
			e += " : " + classID(line, slot)
		}
		parts[i] = append(parts[i], e)
	}
	s := ""
	for i, p := range parts {
		if len(p) > 0 {
			s += fmt.Sprintf("%s element inet %s user%d_%s { %s }\n", verb, table, line, families[i].n, strings.Join(p, ", "))
		}
	}
	return s
}
