package analysis

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/geo"
)

// 風險等級，由高到低。
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
	Info     = "info"
	OK       = "ok"
)

// rank 是等級的排序，數字越小越嚴重。
var rank = map[string]int{Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4, OK: 5}

// Finding 是一項分析結果：發生什麼事、依據是什麼、建議怎麼處理。
type Finding struct {
	ID     string   `json:"id"` // 同一種狀況與對象固定不變，用來避免重複警示
	Level  string   `json:"level"`
	Title  string   `json:"title"`
	Detail string   `json:"detail"`
	Advice string   `json:"advice"`
	Items  []string `json:"items"` // 相關的來源、規則或網站
	Page   string   `json:"page"`  // 管理介面中可以處理的頁面
}

const (
	maxItems      = 10
	bruteFails    = 20   // 單一來源登入失敗達到這個次數視為暴力破解
	bruteSources  = 20   // 分散式暴力破解的最少來源數
	bruteTotal    = 100  // 分散式暴力破解的最少失敗次數
	detectHits    = 20   // 觀察中的網站遭攻擊達到這個次數才提醒
	repeatBans    = 3    // 被封鎖達到這個次數視為累犯
	floodDropPPS  = 5000 // 每秒丟棄這麼多封包視為 DDoS 攻擊
	scanDenies    = 100  // 單一來源被其他設備拒絕連線的次數
	silentAfter   = 2 * time.Hour
	silentMinHour = 6 // 至少有這麼多小時送過日誌，才判斷是否停止
)

// input 是分析所需的資料。
type input struct {
	h        *Hour
	prev     *Hour     // 前一段相同長度的期間；沒有資料時為 nil
	to       time.Time // 期間結尾；尚未結束時為現在
	coverage float64
	dryRun   bool
	geo      *geo.DB
}

// hit 是符合條件的來源。
type hit struct {
	p netip.Prefix
	s *Source
	n int
}

// top 找出 measure 大於等於 least 的來源，由多到少。
func (in input) top(least int, measure func(*Source) int) []hit {
	var out []hit
	for p, s := range in.h.Sources {
		if n := measure(s); n >= least {
			out = append(out, hit{p, s, n})
		}
	}
	slices.SortFunc(out, func(a, b hit) int { return cmp.Or(b.n-a.n, a.p.Compare(b.p)) })
	return out
}

// list 把前幾名整理成文字。
func list[T any](xs []T, text func(T) string) []string {
	out := make([]string, 0, min(len(xs), maxItems)+1)
	for _, x := range xs[:min(len(xs), maxItems)] {
		out = append(out, text(x))
	}
	if n := len(xs) - maxItems; n > 0 {
		out = append(out, fmt.Sprintf("另有 %d 個", n))
	}
	return out
}

// place 描述來源，附上國家與 ASN。
func (in input) place(p netip.Prefix) string {
	s := show(p)
	if in.geo == nil {
		return s
	}
	i := in.geo.Lookup(p.Addr())
	var parts []string
	if i.Country != "" {
		parts = append(parts, i.Country)
	}
	if i.ASN != 0 {
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("AS%d %s", i.ASN, i.Name)))
	}
	if len(parts) > 0 {
		s += "（" + strings.Join(parts, "，") + "）"
	}
	return s
}

// logins 是登入失敗的次數。
func logins(s *Source) int {
	return s.Kinds[core.KindSSHLogin] + s.Kinds[core.KindAdminLogin] + s.Kinds[core.KindHostLogin] + s.Kinds[core.KindADLogin]
}

// analyze 依序執行所有分析規則，結果由嚴重到輕微。
func analyze(in input) []Finding {
	out := []Finding{}
	for _, fn := range []func(input) []Finding{
		findLogins, findAD, findFlood, findObserving, findBrute, findCampaign, findWeb, findIDS,
		findRepeat, findCluster, findScan, findGrowth, findSilent, findHealth, findGaps,
	} {
		out = append(out, fn(in)...)
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return rank[a.Level] - rank[b.Level] })
	return out
}

// findLogins 找出可疑的成功登入。
func findLogins(in input) []Finding {
	var broken, fresh []Suspicious
	for _, s := range in.h.Suspicious {
		if s.Reason == "failures" {
			broken = append(broken, s)
		} else {
			fresh = append(fresh, s)
		}
	}
	text := func(s Suspicious) string { return s.Last.Local().Format("01/02 15:04 ") + suspiciousText(s) }
	var out []Finding
	if len(broken) > 0 {
		out = append(out, Finding{ID: "login-broken", Level: Critical, Title: fmt.Sprintf("%d 次登入成功之前有大量失敗", len(broken)),
			Detail: "同一來源連續登入失敗後又成功，可能是密碼已被猜中，也可能只是使用者忘記密碼。",
			Advice: "立刻向本人確認。若不是本人，請更換密碼與動態碼、中斷進行中的連線，並檢查這段期間的操作記錄。",
			Items:  list(broken, text), Page: "audit"})
	}
	if len(fresh) > 0 {
		out = append(out, Finding{ID: "login-new", Level: Medium, Title: fmt.Sprintf("%d 次登入來自沒有出現過的位置", len(fresh)),
			Detail: "這些帳號過去 90 天沒有從這些來源登入過。", Advice: "確認是否為本人更換網路或出差；不認得時請停用帳號並更換密碼。",
			Items: list(fresh, text), Page: "audit"})
	}
	return out
}

// lockedAccounts 是視為大量鎖定的帳號數。
const lockedAccounts = 5

// findAD 整理 Active Directory 的入侵跡象、高風險操作、帳號鎖定與一般變更。
func findAD(in input) []Finding {
	group := map[string][]*Note{}
	for _, n := range in.h.Notes {
		k := n.Kind
		if k == core.KindADAlert && n.Severity == 1 {
			k = "critical"
		}
		group[k] = append(group[k], n)
	}
	text := func(n *Note) string {
		s := n.Last.Local().Format("01/02 15:04 ") + n.Host + "：" + n.Text
		if n.Count > 1 {
			s += fmt.Sprintf("（%d 次）", n.Count)
		}
		return s
	}
	var out []Finding
	add := func(kind string, f Finding) {
		ns := group[kind]
		if len(ns) == 0 {
			return
		}
		slices.SortFunc(ns, func(a, b *Note) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Text, b.Text)) })
		f.Title, f.Items, f.Page = fmt.Sprintf(f.Title, len(ns)), list(ns, text), "syslog"
		out = append(out, f)
	}
	add("critical", Finding{ID: "ad-critical", Level: Critical, Title: "AD 出現 %d 項入侵跡象",
		Detail: "包含竊取網域密碼、離線破解服務帳號、清除日誌，或多次失敗後登入成功等行為，正常維運很少出現。",
		Advice: "立刻確認是否為已知的維護或同步作業。若不是，請隔離來源電腦、停用相關帳號並更換密碼；確定密碼資料外洩時，krbtgt 的密碼需要重設兩次。合法的同步帳號請加入 syslog.ad_sync_accounts。"})
	add(core.KindADAlert, Finding{ID: "ad-risk", Level: High, Title: "AD 有 %d 項高風險操作",
		Detail: "包含高權限群組異動、稽核原則變更、密碼噴灑，或帳號沒有要求預先驗證。",
		Advice: "向執行的人員確認是否為本人操作；不應存在的群組成員請立即移除。同一來源的使用者很多時（例如遠端桌面主機或郵件伺服器），密碼噴灑可能是誤判。"})
	if n := len(group[core.KindADLockout]); n >= lockedAccounts {
		add(core.KindADLockout, Finding{ID: "ad-lockout", Level: High, Title: "AD 有 %d 組帳號被鎖定",
			Detail: "短期間內多個帳號被鎖定，可能有人正在大量嘗試密碼。", Advice: "依下方的電腦名稱找出來源，檢查是否遭到入侵，或有服務仍在使用舊密碼。"})
	} else {
		add(core.KindADLockout, Finding{ID: "ad-lockout", Level: Low, Title: "AD 有 %d 組帳號被鎖定",
			Detail: "因多次密碼錯誤而鎖定。", Advice: "通常是使用者忘記密碼，或裝置仍在使用舊密碼。"})
	}
	add(core.KindADChange, Finding{ID: "ad-change", Level: Low, Title: "AD 有 %d 項帳號與群組變更",
		Detail: "包含建立或刪除帳號、重設密碼與加入一般群組。", Advice: "確認這些變更都有對應的申請。"})
	return out
}

// findFlood 找出 DDoS 攻擊與流量暴增。
func findFlood(in input) []Finding {
	t := in.h.Traffic
	if t.PeakDropPPS >= floodDropPPS {
		return []Finding{{ID: "flood", Level: High, Title: "發生 DDoS 等級的攻擊流量",
			Detail: fmt.Sprintf("最高每秒丟棄 %s 個封包（%s），出現在 %s；期間共丟棄 %s。", number(t.PeakDropPPS), rate(t.PeakDropBPS), t.PeakAt.Local().Format("2006-01-02 15:04"), volume(t.DropBytes)),
			Advice: "確認攻擊期間服務是否正常。若總流量接近線路頻寬，本機無法單獨處理，請向上游業者申請清洗；來源集中時可依國家或 ASN 封鎖。", Page: "engine"}}
	}
	if p := in.prev; p != nil && p.Traffic.PeakInBPS > 0 && t.PeakInBPS >= 1e8 && t.PeakInBPS >= 3*p.Traffic.PeakInBPS {
		return []Finding{{ID: "surge", Level: Medium, Title: "尖峰流量明顯高於前一期",
			Detail: fmt.Sprintf("尖峰由 %s 增加到 %s，但沒有大量封包被丟棄。", rate(p.Traffic.PeakInBPS), rate(t.PeakInBPS)),
			Advice: "若不是活動或備份造成，請檢查是否為未達門檻的攻擊，並考慮調低 scrub.per_source 的上限。", Page: "overview"}}
	}
	return nil
}

// findObserving 提醒仍在觀察模式，攻擊沒有真的被擋下。
func findObserving(in input) []Finding {
	if n := in.h.attacks(); in.dryRun && n >= detectHits {
		return []Finding{{ID: "dry-run", Level: High, Title: "系統仍在觀察模式，攻擊來源沒有被封鎖",
			Detail: fmt.Sprintf("期間偵測到 %s 次攻擊事件，但自動封鎖只有記錄、沒有生效。", comma(n)),
			Advice: "確認封鎖清單沒有誤判後，到「系統設定」的流量清洗關閉觀察模式。", Page: "blocks"}}
	}
	return nil
}

// findBrute 找出暴力破解，分成單一來源與分散式兩種。
func findBrute(in input) []Finding {
	var out []Finding
	if hs := in.top(bruteFails, logins); len(hs) > 0 {
		level := Medium
		if slices.ContainsFunc(hs, func(h hit) bool { return h.s.Bans == 0 }) {
			level = High // 還有來源沒被封鎖過
		}
		out = append(out, Finding{ID: "brute", Level: level, Title: fmt.Sprintf("%d 個來源在嘗試破解登入密碼", len(hs)),
			Detail: fmt.Sprintf("每個來源登入失敗 %d 次以上。", bruteFails),
			Advice: "把管理介面與堡壘機限制為只有固定 IP 或 VPN 能連入。還沒被封鎖的來源，可以在「封鎖與可疑來源」手動封鎖。",
			Items: list(hs, func(h hit) string {
				state := "未封鎖"
				if h.s.Bans > 0 {
					state = "已封鎖過"
				}
				return fmt.Sprintf("%s：失敗 %s 次，%s", in.place(h.p), comma(h.n), state)
			}), Page: "blocks"})
	}
	slow := in.top(1, func(s *Source) int {
		if n := logins(s); n < bruteFails {
			return n
		}
		return 0
	})
	total := 0
	for _, h := range slow {
		total += h.n
	}
	if len(slow) >= bruteSources && total >= bruteTotal {
		out = append(out, Finding{ID: "brute-spread", Level: High, Title: "疑似分散式的密碼破解",
			Detail: fmt.Sprintf("%s 個來源合計登入失敗 %s 次，但每個來源的次數都很少，可能刻意避開封鎖門檻。", comma(len(slow)), comma(total)),
			Advice: "依來源封鎖的效果有限。請限制可以連入的網段，並確認所有帳號都有啟用動態碼或只允許金鑰登入。",
			Items:  list(slow, func(h hit) string { return fmt.Sprintf("%s：%d 次", in.place(h.p), h.n) }), Page: "firewall"})
	}
	return out
}

// findCampaign 找出同時從多個面向攻擊的來源。
func findCampaign(in input) []Finding {
	hs := in.top(2, func(s *Source) int {
		seen := map[string]bool{}
		for k := range s.Kinds {
			if c := category(k); c != "" {
				seen[c] = true
			}
		}
		return len(seen)
	})
	if len(hs) == 0 {
		return nil
	}
	return []Finding{{ID: "campaign", Level: High, Title: fmt.Sprintf("%d 個來源同時攻擊多種服務", len(hs)),
		Detail: "同一來源在網站、登入與封包偵測等不同面向都有攻擊紀錄，通常代表針對性的攻擊，而不是隨機掃描。",
		Advice: "建議以防火牆規則長期封鎖，並檢查這些來源是否有任何成功的連線。",
		Items: list(hs, func(h hit) string {
			return in.place(h.p) + "：" + kindsText(h.s.Kinds)
		}), Page: "firewall"}}
}

// findWeb 提醒仍在觀察模式、但已遭攻擊的網站。
func findWeb(in input) []Finding {
	var ts []*Target
	for _, t := range in.h.Targets {
		if t.Kind == "web" && t.Blocked == 0 && t.Count >= detectHits {
			ts = append(ts, t)
		}
	}
	if len(ts) == 0 {
		return nil
	}
	slices.SortFunc(ts, func(a, b *Target) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Name, b.Name)) })
	return []Finding{{ID: "waf-detect", Level: High, Title: fmt.Sprintf("%d 個網站遭到攻擊，但只記錄沒有阻擋", len(ts)),
		Detail: "這些網站的防護模式是「觀察」，攻擊請求仍會送到後端。",
		Advice: "到「攻擊紀錄」確認沒有正常請求被誤判，必要時加入例外，再把防護模式改為「阻擋」。",
		Items:  list(ts, func(t *Target) string { return fmt.Sprintf("%s：%s 次", t.Name, comma(t.Count)) }), Page: "web"}}
}

// findIDS 列出最高等級的入侵偵測告警。
func findIDS(in input) []Finding {
	var rs []*Rule
	for _, r := range in.h.Rules {
		if category(r.Kind) == "ids" && r.Severity == 1 && r.Blocked < r.Count {
			rs = append(rs, r)
		}
	}
	if len(rs) == 0 {
		return nil
	}
	slices.SortFunc(rs, func(a, b *Rule) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.ID, b.ID)) })
	return []Finding{{ID: "ids", Level: High, Title: fmt.Sprintf("%d 種高嚴重性的入侵告警", len(rs)),
		Detail: "封包內容符合已知漏洞或惡意程式的特徵，而且偵測當下沒有擋下。",
		Advice: "確認目標主機是否使用受影響的軟體，若有請立即更新，並檢查主機有沒有異常程序或對外連線。",
		Items: list(rs, func(r *Rule) string {
			return fmt.Sprintf("%s：%s 次", cmp.Or(r.Name, r.ID), comma(r.Count))
		}), Page: "events"}}
}

// findRepeat 找出反覆被封鎖的來源。
func findRepeat(in input) []Finding {
	hs := in.top(repeatBans, func(s *Source) int { return s.Bans })
	if len(hs) == 0 {
		return nil
	}
	return []Finding{{ID: "repeat", Level: Medium, Title: fmt.Sprintf("%d 個來源解除封鎖後又再次攻擊", len(hs)),
		Detail: fmt.Sprintf("期間內各被封鎖 %d 次以上。", repeatBans), Advice: "暫時封鎖對這些來源沒有嚇阻效果，建議加入防火牆規則長期封鎖。",
		Items: list(hs, func(h hit) string { return fmt.Sprintf("%s：封鎖 %d 次", in.place(h.p), h.n) }), Page: "firewall"}}
}

// findCluster 找出集中在同一網段或同一 ASN 的攻擊來源。
func findCluster(in input) []Finding {
	type group struct{ sources, events int }
	nets, asns, names := map[netip.Prefix]*group{}, map[uint32]*group{}, map[uint32]string{}
	all := 0
	for p, s := range in.h.Sources {
		n := s.total()
		if n == 0 || p.Addr().IsPrivate() {
			continue
		}
		all += n
		bits := 24
		if p.Addr().Is6() {
			bits = 48
		}
		if p.Bits() >= bits {
			q, _ := p.Addr().Prefix(bits)
			g := slot(nets, q)
			g.sources++
			g.events += n
		}
		if in.geo != nil {
			if i := in.geo.Lookup(p.Addr()); i.ASN != 0 {
				names[i.ASN] = i.Name
				g := slot(asns, i.ASN)
				g.sources++
				g.events += n
			}
		}
	}
	var out []Finding
	if all < 100 {
		return nil
	}
	maps.DeleteFunc(nets, func(_ netip.Prefix, g *group) bool { return g.sources < 5 || g.events*10 < all })
	maps.DeleteFunc(asns, func(_ uint32, g *group) bool { return g.sources < 10 || g.events*10 < all*3 })
	if len(nets) > 0 {
		keys := slices.SortedFunc(maps.Keys(nets), func(a, b netip.Prefix) int { return cmp.Or(nets[b].events-nets[a].events, a.Compare(b)) })
		out = append(out, Finding{ID: "subnet", Level: Medium, Title: "攻擊來源集中在少數網段",
			Detail: "同一網段有多個位址參與攻擊，逐一封鎖效率不佳。", Advice: "確認網段內沒有正常使用者後，在防火牆規則封鎖整個網段。",
			Items: list(keys, func(p netip.Prefix) string {
				g := nets[p]
				return fmt.Sprintf("%s：%d 個來源，占 %d%%", in.place(p), g.sources, g.events*100/all)
			}), Page: "firewall"})
	}
	if len(asns) > 0 {
		keys := slices.SortedFunc(maps.Keys(asns), func(a, b uint32) int { return cmp.Or(asns[b].events-asns[a].events, cmp.Compare(a, b)) })
		out = append(out, Finding{ID: "asn", Level: Medium, Title: "攻擊來源集中在少數業者（ASN）",
			Detail: "單一業者占了三成以上的攻擊事件。", Advice: "若是機房或雲端業者，而且你的使用者不會從那裡連入，可以在防火牆規則以 ASN 封鎖。",
			Items: list(keys, func(n uint32) string {
				g := asns[n]
				return fmt.Sprintf("%s：%d 個來源，占 %d%%", strings.TrimSpace(fmt.Sprintf("AS%d %s", n, names[n])), g.sources, g.events*100/all)
			}), Page: "firewall"})
	}
	return out
}

// findScan 找出大量被其他設備拒絕的來源，通常是連接埠掃描。
func findScan(in input) []Finding {
	hs := in.top(scanDenies, func(s *Source) int { return s.Kinds[core.KindDeviceDeny] })
	if len(hs) == 0 {
		return nil
	}
	return []Finding{{ID: "scan", Level: Low, Title: fmt.Sprintf("%d 個來源疑似在掃描連接埠", len(hs)),
		Detail: "其他設備的防火牆已經拒絕這些連線。", Advice: "目前已被擋下，不需立即處理；同一來源若同時出現在其他項目，再考慮長期封鎖。",
		Items: list(hs, func(h hit) string { return fmt.Sprintf("%s：拒絕 %s 次", in.place(h.p), comma(h.n)) }), Page: "syslog"}}
}

// findGrowth 比較前一期的攻擊事件數。
func findGrowth(in input) []Finding {
	if in.prev == nil {
		return nil
	}
	now, was := in.h.attacks(), in.prev.attacks()
	if now < 100 || now < was*2 {
		return nil
	}
	return []Finding{{ID: "growth", Level: Medium, Title: "攻擊事件明顯增加",
		Detail: fmt.Sprintf("由前一期的 %s 次增加到 %s 次。", comma(was), comma(now)), Advice: "查看下方的來源與規則排行，確認增加的是哪一類攻擊。", Page: "analysis"}}
}

// findSilent 找出原本持續送出日誌、後來停止的設備。
func findSilent(in input) []Finding {
	var names []string
	for k, s := range in.h.Senders {
		if s.Hours >= silentMinHour && in.to.Sub(s.Last) >= silentAfter {
			names = append(names, k)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return []Finding{{ID: "silent", Level: Medium, Title: fmt.Sprintf("%d 台設備停止送出日誌", len(names)),
		Detail: "這些設備原本會持續送出日誌。可能是設備或網路故障，也可能有人為了隱藏行為而關閉紀錄。",
		Advice: "檢查設備是否正常、日誌設定有沒有被更改。", Items: list(names, func(n string) string {
			return n + "：最後一次 " + in.h.Senders[n].Last.Local().Format("01/02 15:04")
		}), Page: "syslog"}}
}

// findHealth 整理系統本身的警示，例如憑證到期或引擎故障。
func findHealth(in input) []Finding {
	as := slices.Collect(maps.Values(in.h.Alerts))
	if len(as) == 0 {
		return nil
	}
	slices.SortFunc(as, func(a, b *Alert) int { return b.Last.Compare(a.Last) })
	return []Finding{{ID: "health", Level: Medium, Title: fmt.Sprintf("%d 項系統警示需要確認", len(as)),
		Detail: "各模組在這段期間送出的警示。", Advice: "逐項確認是否已經處理。",
		Items: list(as, func(a *Alert) string {
			return fmt.Sprintf("%s %s（%d 次）", a.Last.Local().Format("01/02 15:04"), a.Text, a.Count)
		}), Page: "events"}}
}

// findGaps 說明資料是否完整，避免把「沒有資料」誤讀成「沒有攻擊」。
func findGaps(in input) []Finding {
	var out []Finding
	if in.coverage < 0.95 {
		out = append(out, Finding{ID: "gap", Level: Info, Title: "這段期間的資料不完整",
			Detail: fmt.Sprintf("只有 %d%% 的時間有資料，其餘時間服務沒有執行，或尚未安裝這個版本。", int(in.coverage*100)), Advice: "解讀數字時請留意，實際的攻擊可能更多。"})
	}
	if in.h.Trimmed {
		out = append(out, Finding{ID: "trimmed", Level: Info, Title: "來源過多，只保留次數最多的部分",
			Detail: "總數仍然正確，但個別來源的次數可能偏低。", Advice: "通常代表來源大量分散或遭到偽造。"})
	}
	return out
}

// kindName 回傳種類的中文名稱；不認得時顯示代碼。
func kindName(k string) string { return cmp.Or(kindNames[k], k) }

// kindNames 是各種類的中文名稱。
var kindNames = map[string]string{
	core.KindWAF: "網站攻擊", core.KindHTTPRate: "請求過快", core.KindAccess: "存取受限路徑", core.KindBot: "機器人", core.KindSSHLogin: "堡壘機登入失敗",
	core.KindAdminLogin: "管理介面登入失敗", core.KindIDS: "封包規則告警", core.KindHostLogin: "主機登入失敗",
	core.KindADLogin: "Windows 與 AD 登入失敗", core.KindADAlert: "AD 高風險事件", core.KindADLockout: "AD 帳號鎖定", core.KindADChange: "AD 帳號與群組變更",
	core.KindDeviceIDS: "設備入侵告警", core.KindDeviceDeny: "設備拒絕連線", core.KindLoginOK: "登入成功", core.KindBlock: "封鎖", core.KindVuln: "新的弱點",
	core.KindHostProcess: "主機可疑程序", core.KindHostFile: "主機檔案變更", core.KindHostPersist: "主機自動執行變更", core.KindHostAccount: "主機帳號變更",
	core.KindHostNetwork: "主機可疑連線", core.KindHostMalware: "主機惡意程式", core.KindHostAgent: "主機代理狀態",
}

// kindsText 把各種類的次數整理成文字，由多到少。
func kindsText(m map[string]int) string {
	keys := slices.SortedFunc(maps.Keys(m), func(a, b string) int { return cmp.Or(m[b]-m[a], cmp.Compare(a, b)) })
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %s 次", kindName(k), comma(m[k]))
	}
	return strings.Join(parts, "、")
}

// comma 加上千分位。
func comma(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// number 以 K、M、G 縮寫大數字。
func number(v float64) string {
	for _, u := range []struct {
		n float64
		s string
	}{{1e12, "T"}, {1e9, "G"}, {1e6, "M"}, {1e3, "K"}} {
		if v >= u.n {
			return strings.TrimSuffix(fmt.Sprintf("%.1f", v/u.n), ".0") + " " + u.s
		}
	}
	return fmt.Sprintf("%.0f", v)
}

// rate 顯示頻寬。
func rate(bps float64) string { return unit(bps, "bps") }

// volume 顯示流量大小。
func volume(b float64) string { return unit(b, "B") }

// unit 加上單位，數字與單位之間固定留一個空白。
func unit(v float64, u string) string {
	if v < 1000 {
		u = " " + u
	}
	return number(v) + u
}
