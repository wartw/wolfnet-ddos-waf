package syslogd

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"scrubd/internal/core"
)

// adLog 模擬 NXLog 送來的 JSON 事件；欄位名稱依 Microsoft 文件的事件 XML。
func adLog(id int, kv ...string) string {
	m := map[string]any{"EventID": id, "Channel": "Security", "Hostname": "DC01.contoso.local", "Message": "帳號 EventID=9999 IpAddress=8.8.8.8"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	return "<14>1 2026-12-27T16:00:01Z DC01.contoso.local Microsoft-Windows-Security-Auditing 696 - - " + string(b)
}

// run 依序處理日誌，回傳「種類:規則:嚴重程度:對象」。
func (t *adTracker) run(now time.Time, lines ...string) (out []string) {
	for _, l := range lines {
		m := parse([]byte(l))
		m.Time, m.From = now, "10.0.0.2"
		fs, _ := t.handle(m)
		for _, f := range fs {
			out = append(out, fmt.Sprintf("%s:%s:%d:%s", f.Kind, f.Rule, f.Severity, f.Target))
		}
	}
	return out
}

const replicate = "%%7688\n{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}\n{19195a5b-6da0-11d0-afd3-00c04fd930c9}"

// TestADEvents 確認各種 AD 事件的判斷，以及正常活動不會誤報。
func TestADEvents(t *testing.T) {
	ip := "::ffff:10.0.0.12"
	for name, c := range map[string]struct{ in, want string }{
		"密碼錯誤":       {adLog(4771, "TargetUserName", "dadmin", "Status", "0x18", "IpAddress", ip), "ad_login:4771:0:dadmin"},
		"其他失敗不計":     {adLog(4771, "TargetUserName", "dadmin", "Status", "0x25", "IpAddress", ip), ""},
		"電腦帳號不計":     {adLog(4771, "TargetUserName", "WIN81$", "Status", "0x18", "IpAddress", ip), ""},
		"帳號不存在":      {adLog(4768, "TargetUserName", "nobody", "Status", "0x6", "IpAddress", ip), "ad_login:4768:0:nobody"},
		"正常取得票證":     {adLog(4768, "TargetUserName", "duser", "Status", "0x0", "PreAuthType", "2", "IpAddress", ip), ""},
		"AS-REP":     {adLog(4768, "TargetUserName", "svc", "Status", "0x0", "PreAuthType", "0", "IpAddress", ip), "ad_alert:4768:2:svc"},
		"NTLM":       {adLog(4776, "TargetUserName", "Bob", "Status", "0xc000006a"), "ad_login:4776:0:bob"},
		"DCSync":     {adLog(4662, "SubjectUserName", "eve", "AccessMask", "0x100", "Properties", replicate), "ad_alert:4662:1:eve"},
		"網域控制站互相複寫":  {adLog(4662, "SubjectUserName", "DC02$", "AccessMask", "0x100", "Properties", replicate), ""},
		"允許的同步帳號":    {adLog(4662, "SubjectUserName", "MSOL_ab12", "AccessMask", "0x100", "Properties", replicate), ""},
		"一般物件存取":     {adLog(4662, "SubjectUserName", "eve", "AccessMask", "0x100", "Properties", "%%7688 {bf967aba-0de6-11d0-a285-00aa003049e2}"), ""},
		"高權限群組依 SID": {adLog(4728, "SubjectUserName", "adm", "TargetUserName", "網域系統管理員", "TargetSid", "S-1-5-21-1-2-3-512", "MemberName", `CN=Wang\, Eve,OU=IT,DC=contoso,DC=local`), `ad_alert:4728:2:Wang\, Eve`},
		"高權限群組依名稱":   {adLog(4732, "SubjectUserName", "adm", "TargetUserName", "DnsAdmins", "TargetSid", "S-1-5-21-1-2-3-1101", "MemberName", "-", "MemberSid", "S-1-5-21-1-2-3-1500"), "ad_alert:4732:2:S-1-5-21-1-2-3-1500"},
		"一般群組":       {adLog(4728, "SubjectUserName", "adm", "TargetUserName", "Sales", "TargetSid", "S-1-5-21-1-2-3-1512", "MemberName", "CN=bob,DC=x"), "ad_change:4728:3:bob"},
		"帳號鎖定":       {adLog(4740, "TargetUserName", "bob", "TargetDomainName", "PC-7"), "ad_lockout:4740:3:bob"},
		"建立帳號":       {adLog(4720, "SubjectUserName", "adm", "TargetUserName", "new"), "ad_change:4720:3:new"},
		"清除日誌":       {adLog(1102, "SubjectUserName", "eve"), "ad_alert:1102:1:eve"},
		"稽核原則":       {adLog(4719, "SubjectUserName", "eve"), "ad_alert:4719:2:eve"},
		"遠端桌面":       {adLog(4624, "TargetUserName", "bob", "LogonType", "10", "IpAddress", "198.51.100.7"), "login_ok::0:bob"},
		"網路登入":       {adLog(4624, "TargetUserName", "bob", "LogonType", "3", "IpAddress", "198.51.100.7"), ""},
		"非安全性日誌":     {adLog(1102, "SubjectUserName", "eve", "Channel", "Application"), ""},
		"結構化資料":      {`<14>1 2026-12-27T16:00:01Z DC01 x - - [NXLOG@14506 Channel="Security" EventID="4771" Status="0x18" TargetUserName="dadmin" IpAddress="::ffff:10.0.0.12"] Kerberos pre-authentication failed.`, "ad_login:4771:0:dadmin"},
		"Winlogbeat": {`<14>{"host":{"name":"dc01"},"winlog":{"channel":"Security","event_id":4740,"computer_name":"dc01","event_data":{"TargetUserName":"bob","TargetDomainName":"PC-7"}}}`, "ad_lockout:4740:3:bob"},
	} {
		if got := strings.Join(newADTracker([]string{"msol_AB12"}).run(time.Now(), c.in), ","); got != c.want {
			t.Errorf("%s：得到 %q，應為 %q", name, got, c.want)
		}
	}
	// 攻擊者能控制的內容不可被當成 Windows 事件，否則能嫁禍別人。
	fake := `EventID=4771 Channel=Security Status=0x18 TargetUserName=a IpAddress=8.8.8.8`
	for _, l := range []string{
		"<38>Dec 27 16:00:01 web sshd[7]: Invalid user " + fake + " from 203.0.113.9 port 22",
		"<38>1 2026-12-27T16:00:01Z web app - - - hello [NXLOG@14506 " + fake + "]",
		`<38>1 2026-12-27T16:00:01Z web app - - - {"path":"/","headers":{"EventID":"1102","Channel":"Security","SubjectUserName":"x"}}`,
		`<38>1 2026-12-27T16:00:01Z web app - - - got {"EventID":"1102","Channel":"Security"}`,
	} {
		if fs, ok := newADTracker(nil).handle(parse([]byte(l))); ok || len(fs) != 0 {
			t.Errorf("不應採信：%s", l)
		}
	}
	m := parse([]byte(adLog(4771, "TargetUserName", "dadmin", "Status", "0x18", "IpAddress", ip)))
	if fs, _ := newADTracker(nil).handle(m); fs[0].Source.String() != "10.0.0.12/32" || fs[0].Host != "DC01.contoso.local" {
		t.Errorf("來源與主機不正確：%+v", fs[0])
	}
}

// TestADPatterns 確認需要累計的攻擊：密碼噴灑、Kerberoasting、多次失敗後成功；而且各只提報一次。
func TestADPatterns(t *testing.T) {
	now := time.Now()
	fail := func(user, ip string) string {
		return adLog(4771, "TargetUserName", user, "Status", "0x18", "IpAddress", ip)
	}
	count := func(list []string, prefix string) (n int) {
		for _, s := range list {
			if strings.HasPrefix(s, prefix) {
				n++
			}
		}
		return n
	}
	a := newADTracker(nil)
	for i := range 9 {
		a.run(now, fail(fmt.Sprint("u", i), "10.0.0.5"), fail("u0", "10.0.0.5"))
	}
	if got := a.run(now, fail("u9", "10.0.0.6")); count(got, core.KindADAlert) != 0 {
		t.Error("不同來源不應合併", got)
	}
	if got := a.run(now, fail("u9", "10.0.0.5"), fail("u10", "10.0.0.5")); count(got, "ad_alert:spray:2") != 1 {
		t.Error("應提報一次密碼噴灑", got)
	}
	if got := a.run(now.Add(3*time.Hour), fail("u11", "10.0.0.5")); count(got, core.KindADAlert) != 0 {
		t.Error("隔太久應重新計算", got)
	}

	roast := func(i int, enc string) string {
		return adLog(4769, "TargetUserName", "eve@CONTOSO.LOCAL", "ServiceName", fmt.Sprint("svc", i), "TicketEncryptionType", enc, "Status", "0x0", "IpAddress", "10.0.0.5")
	}
	a = newADTracker(nil)
	var got []string
	for i := range 20 {
		got = append(got, a.run(now, roast(i, "0x12"), roast(0, "0x17"))...)
	}
	if len(got) != 0 {
		t.Error("AES 票證或同一服務不應提報", got)
	}
	for i := range 10 {
		got = append(got, a.run(now, roast(i, "0x17"))...)
	}
	if len(got) != 1 || got[0] != "ad_alert:4769:1:eve" {
		t.Error("應提報一次 Kerberoasting", got)
	}

	a = newADTracker(nil)
	ok := adLog(4768, "TargetUserName", "bob", "Status", "0x0", "PreAuthType", "2", "IpAddress", "10.0.0.5")
	for range 4 {
		a.run(now, fail("bob", "10.0.0.5"))
	}
	if got := a.run(now, ok); len(got) != 0 {
		t.Error("失敗次數不足", got)
	}
	for range 5 {
		a.run(now, fail("bob", "10.0.0.5"))
	}
	if got := a.run(now, ok, ok); len(got) != 1 || got[0] != "ad_alert:broken:1:bob" {
		t.Error("應提報一次", got)
	}

	for i := range maxTracked + 500 {
		a.track(fmt.Sprint(i), "", now)
	}
	if len(a.seen) > maxTracked {
		t.Error("追蹤數量沒有上限", len(a.seen))
	}
}
