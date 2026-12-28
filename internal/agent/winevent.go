package agent

import (
	"encoding/xml"
	"net/netip"
	"strings"
	"time"

	"scrubd/internal/edrproto"
)

// 本檔解析 Windows 事件記錄的 XML，不呼叫任何 Windows API，因此在 Linux 也能測試。

// winEvent 是事件記錄中會用到的欄位。
type winEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     int    `xml:"EventID"`
		RecordID    uint64 `xml:"EventRecordID"`
		Channel     string `xml:"Channel"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// winChannels 是要讀取的事件記錄，以及只取需要的事件編號的查詢條件。
var winChannels = map[string]string{
	"Security": "EventID=4624 or EventID=4625 or EventID=4720 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=1102 or EventID=4697 or EventID=4698",
	"System":   "EventID=7045 or EventID=104",
	"Microsoft-Windows-Windows Defender/Operational": "EventID=1116 or EventID=1117 or EventID=5001",
	"Microsoft-Windows-PowerShell/Operational":       "EventID=4104",
}

// parseWinEvent 解析一筆事件，欄位以名稱為鍵。
func parseWinEvent(raw string) (winEvent, map[string]string, time.Time, error) {
	var e winEvent
	if err := xml.Unmarshal([]byte(raw), &e); err != nil {
		return e, nil, time.Time{}, err
	}
	d := make(map[string]string, len(e.Data))
	for _, x := range e.Data {
		d[x.Name] = x.Value
	}
	t, err := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
	if err != nil {
		t = time.Now()
	}
	return e, d, t, nil
}

// adminGroups 是高權限群組的固定 SID 結尾：Administrators、Domain Admins、Enterprise Admins 等。
// 使用 SID 而不是名稱，因為名稱會隨 Windows 語言改變。
var adminGroups = []string{"S-1-5-32-544", "-512", "-518", "-519", "S-1-5-32-555"}

// isAdminGroup 判斷 SID 是否為高權限或遠端登入群組。
func isAdminGroup(sid string) bool {
	for _, s := range adminGroups {
		if sid == s || (s[0] == '-' && strings.HasPrefix(sid, "S-1-5-21-") && strings.HasSuffix(sid, s)) {
			return true
		}
	}
	return false
}

// judgeWinEvent 把一筆事件轉成登入紀錄或發現。兩者都沒有時代表不需要處理。
func judgeWinEvent(raw string) (login *Login, f *edrproto.Finding, record uint64) {
	e, d, at, err := parseWinEvent(raw)
	if err != nil {
		return nil, nil, 0
	}
	record = e.System.RecordID
	account := d["TargetUserName"]
	if dom := d["TargetDomainName"]; dom != "" && dom != "-" {
		account = dom + `\` + account
	}
	switch e.System.EventID {
	case 4624, 4625:
		// 只看網路（3）與遠端桌面（10）登入；沒有來源位址的是本機服務。
		a, err := netip.ParseAddr(d["IpAddress"])
		if t := d["LogonType"]; err != nil || (t != "3" && t != "10") || a.IsLoopback() || strings.EqualFold(d["TargetUserName"], "ANONYMOUS LOGON") {
			return nil, nil, record
		}
		method := "網路登入"
		if d["LogonType"] == "10" {
			method = "遠端桌面"
		}
		return &Login{OK: e.System.EventID == 4624, User: account, Method: method, Source: a.Unmap().WithZone("")}, nil, record
	case 4720:
		f = &edrproto.Finding{Kind: edrproto.KindAccount, Rule: "new_account", Name: "新增帳號（T1136）", Severity: 3, Target: account, Text: d["SubjectUserName"] + " 新增了帳號 " + account}
	case 4728, 4732, 4756:
		if !isAdminGroup(d["TargetSid"]) {
			return nil, nil, record
		}
		member := d["MemberName"]
		if member == "" || member == "-" {
			member = d["MemberSid"]
		}
		f = &edrproto.Finding{Kind: edrproto.KindAccount, Rule: "new_admin", Name: "加入高權限群組（T1098）", Severity: 2, Target: member, Text: d["SubjectUserName"] + " 把 " + member + " 加入群組 " + account}
	case 1102, 104:
		if e.System.EventID == 104 && !strings.Contains(e.System.Provider.Name, "Eventlog") {
			return nil, nil, record
		}
		f = &edrproto.Finding{Kind: edrproto.KindProcess, Rule: "clear_logs", Name: "清除系統記錄（T1070.001）", Severity: 1, Target: e.System.Channel, Text: "事件記錄遭到清除：" + e.System.Channel}
	case 7045, 4697:
		file := d["ImagePath"] + d["ServiceFileName"]
		f = &edrproto.Finding{Kind: edrproto.KindPersist, Rule: "new_service", Name: "新增系統服務（T1543.003）", Severity: 3, Target: d["ServiceName"], Text: "執行檔：" + Redact(file)}
		if why := suspiciousWinCommand(file); why != "" {
			f.Severity, f.Text = 1, f.Text+"；內容可疑："+why
		}
	case 4698:
		f = &edrproto.Finding{Kind: edrproto.KindPersist, Rule: "new_task", Name: "新增排程工作（T1053.005）", Severity: 3, Target: d["TaskName"], Text: "新增排程工作 " + d["TaskName"]}
		if why := suspiciousWinCommand(d["TaskContent"]); why != "" {
			f.Severity, f.Text = 1, f.Text+"；內容可疑："+why
		}
	case 1116, 1117:
		f = &edrproto.Finding{Kind: edrproto.KindMalware, Rule: "defender", Name: "防毒軟體偵測到惡意程式", Severity: 2, Target: d["Path"], Text: d["Threat Name"] + "：" + d["Path"]}
	case 5001:
		f = &edrproto.Finding{Kind: edrproto.KindProcess, Rule: "tamper", Name: "關閉安全防護（T1562）", Severity: 1, Target: "Windows Defender", Text: "Defender 的即時防護已關閉"}
	case 4104:
		// PowerShell 會記錄實際執行的內容，因此混淆過的指令在這裡已經還原。
		why := InspectContent("windows", d["ScriptBlockText"])
		if why == "" {
			return nil, nil, record
		}
		f = &edrproto.Finding{Kind: edrproto.KindProcess, Rule: "powershell", Name: "可疑的 PowerShell 內容", Severity: 2, Target: cmpOr(d["Path"], "powershell"), Text: why + "：" + Redact(d["ScriptBlockText"])}
	default:
		return nil, nil, record
	}
	f.Time, f.Count = at, 1
	return nil, f, record
}

// cmpOr 回傳第一個非空字串。
func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// suspiciousWinCommand 檢查服務、排程或自動執行項目的內容；沒有問題時回傳空字串。
func suspiciousWinCommand(s string) string {
	if why := InspectContent("windows", s); why != "" {
		return why
	}
	for _, r := range windowsRules {
		if r.id == "temp_exec" && r.exe.MatchString(s) {
			return r.name
		}
	}
	return ""
}
