package syslogd

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/platform"
)

// AD 分析的門檻，都以一小時內計算。
const (
	adWindow     = time.Hour
	sprayUsers   = 10 // 同一來源對這麼多個帳號登入失敗，視為密碼噴灑
	roastTickets = 5  // 同一帳號要求這麼多個服務的 RC4 票證，視為 Kerberoasting
	adFails      = 5  // 同一帳號失敗這麼多次後又成功，視為可能遭到破解
	maxTracked   = 10000
	maxItems     = 50
)

// winFields 取出 Windows 事件的欄位，支援 JSON（NXLog、Winlogbeat）與 NXLog 的 RFC 5424 結構化資料。
//
// 內容必須整段就是事件本身：以 { 開頭，或由訊息標頭的結構化資料提供。不可在一般文字中尋找欄位，
// 否則攻擊者只要把「EventID=4771 IpAddress=8.8.8.8」放進 SSH 帳號名稱之類的內容，就能嫁禍別人。
func winFields(m Message) map[string]string {
	out := map[string]string{}
	if strings.HasPrefix(m.Text, "{") {
		var v map[string]any
		if json.NewDecoder(strings.NewReader(m.Text)).Decode(&v) != nil {
			return nil
		}
		scalars(out, v)
		// 只展開 Winlogbeat 的固定位置；其他巢狀內容可能是使用者輸入，例如網頁請求的標頭。
		if w, ok := v["winlog"].(map[string]any); ok {
			scalars(out, w)
			if d, ok := w["event_data"].(map[string]any); ok {
				scalars(out, d)
			}
			setOnce(out, "EventID", out["event_id"])
			setOnce(out, "Channel", out["channel"])
		}
		return out
	}
	if rest, ok := strings.CutPrefix(m.sd, "[NXLOG@"); ok {
		return pairs(strings.TrimSuffix(rest, "]"))
	}
	return nil
}

// scalars 取出一層中的文字與數值。同名而內容不同的欄位會清空，不猜測哪個才對。
func scalars(out map[string]string, v map[string]any) {
	for k, x := range v {
		switch x := x.(type) {
		case string:
			setOnce(out, k, x)
		case float64:
			setOnce(out, k, strconv.FormatFloat(x, 'f', -1, 64))
		}
	}
}

// code 解析 0x12 或 18 這類數值；無法解析時回傳 false。
func code(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 0, 64)
	return n, err == nil
}

// account 整理帳號名稱：去除網域、統一成小寫。
func account(s string) string {
	s, _, _ = strings.Cut(s, "@")
	return clip(strings.ToLower(strings.TrimSpace(s)), 100)
}

// machine 判斷是否為電腦帳號或沒有帳號；它們的活動量大，而且多半是正常運作。
func machine(user string) bool {
	return user == "" || user == "-" || strings.HasSuffix(user, "$")
}

// privileged 是高權限群組的 SID 結尾，不受 Windows 語系影響。
var privileged = []string{"-512", "-518", "-519", "-520", "-526", "-527", "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"}

// privilegedName 是高權限群組的名稱，在日誌沒有附上 SID，或群組沒有固定編號時使用。
var privilegedName = []string{"domain admins", "enterprise admins", "schema admins", "administrators", "account operators", "backup operators",
	"server operators", "print operators", "dnsadmins", "group policy creator owners", "key admins", "enterprise key admins"}

// isPrivileged 判斷是否為高權限群組。
func isPrivileged(sid, name string) bool {
	return strings.HasPrefix(sid, "S-1-5-") && slices.ContainsFunc(privileged, func(x string) bool { return strings.HasSuffix(sid, x) }) ||
		slices.Contains(privilegedName, strings.ToLower(name))
}

// member 由 DN 取出名稱；沒有 DN 時使用 SID。
func member(dn, sid string) string {
	if v, ok := strings.CutPrefix(strings.ToUpper(dn), "CN="); ok {
		dn = dn[len(dn)-len(v):]
		for i := 0; i < len(dn); i++ {
			if dn[i] == '\\' {
				i++
			} else if dn[i] == ',' {
				return dn[:i]
			}
		}
		return dn
	}
	if dn != "" && dn != "-" {
		return dn
	}
	return sid
}

// spread 記錄一段時間內出現過的不同項目。
type spread struct {
	items map[string]struct{}
	count int
	fired bool
	last  time.Time
}

// adTracker 分析 Windows 與 AD 的安全性事件。只由處理日誌的單一 goroutine 使用，不需要鎖。
type adTracker struct {
	sync []string // 允許複寫目錄的同步帳號
	seen map[string]*spread
}

// newADTracker 建立分析器；sync 是合法的目錄同步帳號，例如 Entra Connect 使用的帳號。
func newADTracker(sync []string) *adTracker {
	t := &adTracker{seen: map[string]*spread{}}
	for _, s := range sync {
		t.sync = append(t.sync, account(s))
	}
	return t
}

// track 記錄 key 底下的項目；超過一小時沒有動靜就重新計算。
func (t *adTracker) track(key, item string, now time.Time) *spread {
	s := t.seen[key]
	if s == nil {
		if len(t.seen) >= maxTracked { // 名稱可由攻擊者指定，數量必須有上限
			for k, v := range t.seen {
				if now.Sub(v.last) > adWindow {
					delete(t.seen, k)
				}
			}
			for k := range t.seen {
				if len(t.seen) < maxTracked {
					break
				}
				delete(t.seen, k)
			}
		}
		s = &spread{}
		t.seen[key] = s
	}
	if s.items == nil || now.Sub(s.last) > adWindow {
		*s = spread{items: map[string]struct{}{}}
	}
	if len(s.items) < maxItems {
		s.items[item] = struct{}{}
	}
	s.count++
	s.last = now
	return s
}

// handle 分析一則日誌。回傳 false 代表這不是能辨識的 Windows 事件。
func (t *adTracker) handle(m Message) ([]found, bool) {
	kv := winFields(m)
	id := kv["EventID"]
	if len(id) != 4 || !strings.EqualFold(kv["Channel"], "Security") {
		return nil, false
	}
	base := core.Incident{Time: m.Time, Module: "syslog", Rule: id, Host: m.Host}
	for _, k := range []string{"Hostname", "Computer", "computer_name"} {
		if base.Host == "" {
			base.Host = clip(kv[k], 255)
		}
	}
	if base.Host == "" {
		base.Host = m.From
	}
	ip := kv["IpAddress"]
	if a, err := netip.ParseAddr(ip); err == nil {
		if a = a.Unmap(); !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() {
			base.Source = platform.SourceOf(a)
			ip = a.WithZone("").String()
		}
	}
	if !base.Source.IsValid() {
		ip = "未知來源"
	}
	user, actor := account(kv["TargetUserName"]), account(kv["SubjectUserName"])
	status, _ := code(kv["Status"])

	var out []found
	// emit 加入一件事件；severity 1 代表入侵跡象，2 代表高風險，3 以下只列入報表。
	emit := func(kind string, severity int, name, target, format string, args ...any) *found {
		i := base
		i.Kind, i.Severity, i.RuleName, i.Target = kind, severity, name, clip(target, 100)
		i.Text = clip(fmt.Sprintf(format, args...), 400)
		out = append(out, found{Incident: i})
		return &out[len(out)-1]
	}
	failed := func(name string) {
		if machine(user) {
			return
		}
		emit(core.KindADLogin, 0, name, user, "%s 以帳號 %s 登入失敗：%s", ip, user, name).weight = 10
		if !base.Source.IsValid() {
			return
		}
		t.track("fail|"+ip+"|"+user, "", m.Time)
		if s := t.track("spray|"+ip, user, m.Time); len(s.items) >= sprayUsers && !s.fired {
			s.fired = true
			emit(core.KindADAlert, 2, "密碼噴灑", "", "%s 在一小時內對 %d 個以上的帳號登入失敗，疑似以常用密碼逐一嘗試（密碼噴灑）", ip, len(s.items)).Rule = "spray"
		}
	}

	switch id {
	case "4625":
		failed("Windows 登入失敗")
	case "4771":
		if status == 0x18 {
			failed("Kerberos 密碼錯誤")
		}
	case "4776":
		if status == 0xC000006A || status == 0xC0000064 {
			failed("NTLM 驗證失敗")
		}
	case "4768":
		switch {
		case status == 0x6:
			failed("Kerberos 帳號不存在")
		case status == 0x12:
			failed("Kerberos 帳號已停用或鎖定")
		case kv["Status"] != "" && status == 0 && !machine(user):
			key := "fail|" + ip + "|" + user
			if s := t.seen[key]; s != nil && s.count >= adFails && m.Time.Sub(s.last) <= adWindow {
				emit(core.KindADAlert, 1, "多次失敗後登入成功", user, "%s 對帳號 %s 連續登入失敗 %d 次後成功，密碼可能已被破解", ip, user, s.count).Rule = "broken"
			}
			delete(t.seen, key)
			if kv["PreAuthType"] == "0" {
				emit(core.KindADAlert, 2, "帳號沒有要求預先驗證（AS-REP Roasting）", user, "%s 取得帳號 %s 的票證，而這個帳號沒有要求預先驗證，密碼可被離線破解", ip, user)
			}
		}
	case "4769":
		enc, _ := code(kv["TicketEncryptionType"])
		service := account(kv["ServiceName"])
		if status != 0 || enc != 0x17 && enc != 0x18 || machine(user) || machine(service) || service == "krbtgt" {
			break
		}
		if s := t.track("roast|"+user, service, m.Time); len(s.items) >= roastTickets && !s.fired {
			s.fired = true
			emit(core.KindADAlert, 1, "大量要求服務票證（Kerberoasting）", user, "帳號 %s 從 %s 在一小時內要求 %d 個以上服務的 RC4 票證，疑似要離線破解服務帳號的密碼", user, ip, len(s.items))
		}
	case "4662":
		mask, _ := code(kv["AccessMask"])
		p := strings.ToLower(kv["Properties"])
		// 兩個 GUID 分別是「複寫所有目錄變更」與「複寫篩選集內的目錄變更」；網域控制站之間的複寫使用電腦帳號。
		if mask&0x100 != 0 && !machine(actor) && !slices.Contains(t.sync, actor) &&
			(strings.Contains(p, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") || strings.Contains(p, "89e95b76-444d-4c62-991a-0facbeda640c")) {
			emit(core.KindADAlert, 1, "要求複寫目錄密碼（DCSync）", actor, "帳號 %s 要求複寫網域的密碼資料（DCSync）", actor)
		}
	case "4728", "4732", "4756":
		group, who := clip(kv["TargetUserName"], 100), clip(member(kv["MemberName"], kv["MemberSid"]), 100)
		if isPrivileged(kv["TargetSid"], group) {
			emit(core.KindADAlert, 2, "加入高權限群組", who, "帳號 %s 把 %s 加入高權限群組 %s", actor, who, group)
		} else {
			emit(core.KindADChange, 3, "加入群組", who, "帳號 %s 把 %s 加入群組 %s", actor, who, group)
		}
	case "4740":
		// 這個事件把觸發鎖定的電腦名稱放在 TargetDomainName。
		emit(core.KindADLockout, 3, "帳號鎖定", user, "帳號 %s 因多次密碼錯誤被鎖定，來自電腦 %s", user, clip(kv["TargetDomainName"], 100))
	case "4720":
		emit(core.KindADChange, 3, "建立帳號", user, "帳號 %s 建立了新帳號 %s", actor, user)
	case "4726":
		emit(core.KindADChange, 3, "刪除帳號", user, "帳號 %s 刪除了帳號 %s", actor, user)
	case "4724":
		emit(core.KindADChange, 3, "重設密碼", user, "帳號 %s 重設了 %s 的密碼", actor, user)
	case "4719":
		if !machine(actor) { // 群組原則套用時由電腦帳號執行
			emit(core.KindADAlert, 2, "變更稽核原則", actor, "帳號 %s 變更了稽核原則，部分行為可能不再留下紀錄", actor)
		}
	case "4765":
		emit(core.KindADAlert, 1, "加入 SID 歷程記錄", user, "帳號 %s 被加入 SID 歷程記錄，可能藉此取得其他帳號的權限", user)
	case "4794":
		emit(core.KindADAlert, 1, "嘗試變更還原模式密碼", actor, "帳號 %s 嘗試設定目錄服務還原模式（DSRM）的管理員密碼", actor)
	case "1102":
		emit(core.KindADAlert, 1, "清除安全性日誌", actor, "帳號 %s 清除了安全性日誌", actor)
	case "4624":
		// 只看遠端桌面（類型 10）；檔案共用等網路登入的數量太多，沒有參考價值。
		if kv["LogonType"] == "10" && !machine(user) && base.Source.IsValid() {
			emit(core.KindLoginOK, 0, "", user, "%s 以帳號 %s 登入遠端桌面", ip, user).Rule = ""
		}
	default:
		return nil, false
	}
	return out, true
}
