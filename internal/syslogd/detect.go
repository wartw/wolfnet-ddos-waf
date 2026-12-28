package syslogd

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"scrubd/internal/core"
	"scrubd/internal/platform"
)

// 各種格式的擷取規則。日誌內容可能夾帶攻擊者自選的文字（例如用帳號名稱偽裝成「from 8.8.8.8」），
// 因此一律從固定的結尾取位址，不可取第一個看起來像 IP 的內容，否則攻擊者能讓系統封鎖別人。
var (
	sshFailRE  = regexp.MustCompile(`^Failed (?:password|keyboard-interactive/pam) for (.*) from (\S+) port \d+(?: ssh2)?$`)
	sshBadRE   = regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port \d+)?$`)
	sshOKRE    = regexp.MustCompile(`^Accepted \S+ for (.*) from (\S+) port \d+(?: ssh2(?:: .*)?)?$`)
	asaDenyRE  = regexp.MustCompile(`%(?:ASA|FTD)-\d-(?:106023|106001|106006|106015|710003): .*?(?: src [^\s:]+:| from )([0-9A-Fa-f.:]+)/`)
	asaLoginRE = regexp.MustCompile(`%(?:ASA|FTD)-\d-(605004|605005): Login (?:denied|permitted) from ([0-9A-Fa-f.:]+)/\d+ to \S+ for user "([^"]*)"`)
	kernelRE   = regexp.MustCompile(`(?i)^(?:\[[ \d.]+\] )?[^=]*(?:block|drop|den[iy]|reject)[^=]*\bIN=\S* .*?\bSRC=([0-9A-Fa-f.:]+) `)
)

// found 是從一則日誌辨識出的事件，以及送進關聯計分的分數；分數為 0 時只統計、不計分。
type found struct {
	core.Incident
	weight float64
}

// detect 從日誌辨識攻擊。辨識不出來是正常的，日誌本身仍會保存。
func detect(m Message) (found, bool) {
	var f found
	var src string
	switch {
	case strings.HasPrefix(m.App, "sshd"):
		f, src = detectSSH(m.Text)
	case strings.Contains(m.Text, "%ASA-") || strings.Contains(m.Text, "%FTD-"):
		f, src = detectASA(m.Text)
	case strings.Contains(m.Text, "CEF:0|"):
		f, src = detectCEF(m.Text[strings.Index(m.Text, "CEF:0|"):])
	case strings.Contains(m.Text, "devname=") && strings.Contains(m.Text, "logid="):
		f, src = detectFortinet(m.Text)
	case m.App == "kernel" || strings.Contains(m.Text, " SRC="):
		if x := kernelRE.FindStringSubmatch(m.Text); x != nil {
			f.Kind, f.Blocked, src = core.KindDeviceDeny, true, x[1]
		}
	}
	if f.Kind == "" {
		return f, false
	}
	a, err := netip.ParseAddr(src)
	if err != nil || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return f, false
	}
	f.Source, f.Module, f.Host = platform.SourceOf(a), "syslog", m.Host
	if f.Host == "" {
		f.Host = m.From
	}
	f.Text = clip(m.Text, 300)
	f.Target, f.Rule, f.RuleName = clip(f.Target, 100), clip(f.Rule, 200), clip(f.RuleName, 200)
	return f, true
}

// detectSSH 辨識 OpenSSH 的登入紀錄。
func detectSSH(s string) (f found, src string) {
	if x := sshOKRE.FindStringSubmatch(s); x != nil {
		f.Kind, f.Target = core.KindLoginOK, x[1]
		return f, x[2]
	}
	x := sshBadRE.FindStringSubmatch(s)
	if x == nil {
		// 帳號不存在時，sshd 會先寫一筆「Invalid user」，這裡略過後續那筆以免重複計算。
		if x = sshFailRE.FindStringSubmatch(s); x == nil || strings.HasPrefix(x[1], "invalid user ") {
			return f, ""
		}
	}
	f.Kind, f.Target, f.weight = core.KindHostLogin, x[1], 10
	return f, x[2]
}

// detectASA 辨識 Cisco ASA 與 FTD。
func detectASA(s string) (f found, src string) {
	if x := asaLoginRE.FindStringSubmatch(s); x != nil {
		f.Kind, f.Target = core.KindLoginOK, x[3]
		if x[1] == "605004" {
			f.Kind, f.weight = core.KindHostLogin, 10
		}
		return f, x[2]
	}
	if x := asaDenyRE.FindStringSubmatch(s); x != nil {
		f.Kind, f.Blocked = core.KindDeviceDeny, true
		return f, x[1]
	}
	return f, ""
}

// detectFortinet 辨識 FortiGate 的 key=value 格式。
func detectFortinet(s string) (f found, src string) {
	kv := pairs(s)
	action := kv["action"]
	switch {
	case kv["type"] == "utm" && (kv["subtype"] == "ips" || kv["subtype"] == "waf" || kv["subtype"] == "virus"):
		f.Kind, f.Rule = core.KindDeviceIDS, kv["attack"]
		if f.Rule == "" {
			f.Rule = kv["virus"]
		}
		if f.Rule == "" {
			f.Rule = kv["subtype"]
		}
		f.RuleName, f.Target = f.Rule, kv["dstip"]
		level := kv["severity"]
		if level == "" {
			level = kv["crlevel"]
		}
		f.Severity = map[string]int{"critical": 1, "high": 1, "medium": 2}[level]
		if f.Severity == 0 {
			f.Severity = 3
		}
		f.Blocked = action == "dropped" || action == "blocked" || action == "reset" || action == "block"
		f.weight = idsWeight(f.Severity)
	case kv["type"] == "event" && action == "login":
		f.Target = kv["user"]
		if kv["status"] == "success" {
			f.Kind = core.KindLoginOK
		} else if kv["status"] == "failed" {
			f.Kind, f.weight = core.KindHostLogin, 10
		}
	case kv["type"] == "traffic" && (action == "deny" || action == "blocked"):
		f.Kind, f.Blocked = core.KindDeviceDeny, true
	}
	return f, kv["srcip"]
}

// idsWeight 是入侵告警的分數，與 Suricata 相同。
func idsWeight(severity int) float64 { return map[int]float64{1: 60, 2: 25, 3: 5}[severity] }

// detectCEF 辨識 ArcSight CEF，許多資安設備都支援。
func detectCEF(s string) (f found, src string) {
	// CEF:0|廠商|產品|版本|規則編號|名稱|嚴重程度|擴充欄位
	var part [8]string
	i, from := 0, 0
	for p := 0; p < len(s) && i < 7; p++ {
		switch s[p] {
		case '\\':
			p++
		case '|':
			part[i] = s[from:p]
			i, from = i+1, p+1
		}
	}
	if i < 7 {
		return f, ""
	}
	part[7] = s[from:]
	level, err := strconv.Atoi(part[6])
	if err != nil {
		level = map[string]int{"low": 2, "medium": 5, "high": 8, "very-high": 10}[strings.ToLower(part[6])]
	}
	if level < 4 { // 一般紀錄，不是告警
		return f, ""
	}
	f.Kind, f.Rule, f.RuleName, f.Severity = core.KindDeviceIDS, part[4], part[5], 2
	if level >= 7 {
		f.Severity = 1
	}
	f.weight = idsWeight(f.Severity)
	ext := cefFields(part[7])
	act := strings.ToLower(ext["act"])
	f.Blocked = strings.Contains(act, "block") || strings.Contains(act, "drop") || strings.Contains(act, "deny") || strings.Contains(act, "denied")
	f.Target = ext["dst"]
	return f, ext["src"]
}

// cefFields 解析 CEF 的擴充欄位。值可以含有空白，直到下一個「鍵=」為止。
func cefFields(s string) map[string]string {
	out := map[string]string{}
	key, start := "", 0
	put := func(end int) {
		if key != "" {
			setOnce(out, key, strings.TrimSpace(s[start:end]))
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] != '=' {
			continue
		}
		b := strings.LastIndexByte(s[:i], ' ') + 1
		if b < start || b == i {
			continue
		}
		put(b)
		key, start = s[b:i], i+1
	}
	put(len(s))
	return out
}

// setOnce 記錄欄位。同一個鍵出現不同的值時清空，因為攻擊者可能利用帳號或網址等欄位夾帶假的來源位址，
// 無法確定哪個是真的時，寧可不判斷。
func setOnce(m map[string]string, k, v string) {
	if old, dup := m[k]; dup && old != v {
		v = ""
	}
	m[k] = v
}

// pairs 解析 key=value 與 key="value"。
func pairs(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 && len(out) < 200 {
		s = strings.TrimLeft(s, " ,")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		if i := strings.LastIndexByte(k, ' '); i >= 0 {
			k = k[i+1:]
		}
		v := ""
		if strings.HasPrefix(rest, `"`) {
			end := 1
			for end < len(rest) && rest[end] != '"' {
				if rest[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end, len(rest))
			v, s = rest[1:end], rest[min(end+1, len(rest)):]
		} else {
			v, s, _ = strings.Cut(rest, " ")
		}
		setOnce(out, k, v)
	}
	return out
}
