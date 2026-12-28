package agent

import (
	"path"
	"regexp"
	"strings"

	"scrubd/internal/edrproto"
)

// 本檔只有判斷邏輯，不碰系統，因此兩種作業系統的規則在任何平台都能測試。
// 規則以「行為」為準，不追求涵蓋所有惡意程式；括號內是 MITRE ATT&CK 的技術編號。

// Proc 是一個剛啟動的程序。
type Proc struct {
	PID, PPID int
	Start     uint64 // 啟動時間，單位依作業系統而定，只用來辨識同一個程序
	Exe       string // 執行檔完整路徑
	Cmd       string // 完整命令列
	Parent    string // 父程序的執行檔路徑
	User      string
}

// procRule 是一條程序規則。各條件都成立才算符合；沒有填寫的條件不檢查。
type procRule struct {
	id, name string
	severity int
	exe      *regexp.Regexp // 執行檔路徑
	parent   *regexp.Regexp // 父程序路徑
	cmd      *regexp.Regexp // 命令列
	also     *regexp.Regexp // 命令列的第二個條件
	except   *regexp.Regexp // 命令列或執行檔符合時排除
}

// re 編譯不分大小寫的規則。
func re(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

const (
	unixShells = `(^|/)(ba|da|z|k|c|tc|a|fi)?sh$`
	winShells  = `\\(cmd|powershell|pwsh|wscript|cscript|mshta)\.exe$`
)

// miner 是兩種作業系統共用的挖礦程式規則。
var miner = procRule{id: "miner", name: "挖礦程式（T1496）", severity: 1,
	cmd: re(`stratum(\+(tcp|ssl|tls))?://|--donate-level|(^|[\\/ ])(xmrig|xmr-stak|minerd|kinsing|kdevtmpfsi)(\.exe)?( |$)`)}

var linuxRules = []procRule{
	{id: "reverse_shell", name: "反向連線的命令列（T1059.004）", severity: 1,
		cmd: re(`/dev/(tcp|udp)/[^ /]+/\d+|\b(nc|ncat|netcat|nc\.traditional)\b.* (-[a-z]*[ec]|--exec|--sh-exec)[ =]*\S*(sh|bash)\b|\bsocat\b.*\b(exec|system):`)},
	{id: "reverse_shell_script", name: "以腳本建立反向連線（T1059.006）", severity: 1,
		cmd: re(`^\S*(python[\d.]*|perl|ruby|php[\d.]*|lua[\d.]*)\b.* -\w*[cer]\b.*socket`), also: re(`dup2|pty\.spawn|subprocess|exec|/bin/(ba)?sh|open\(STDIN`)},
	miner,
	{id: "web_shell", name: "網站程式啟動命令列（T1505.003）", severity: 2, exe: re(unixShells + `|/(curl|wget|whoami|id|nc|ncat|python[\d.]*|perl)$`),
		parent: re(`/(nginx|httpd|apache2|php-fpm[\d.]*|php-cgi[\d.]*|lighttpd|caddy|tomcat[\d]*|w3wp)$`), except: re(`sendmail|rotatelogs|cronolog|/logger\b|postfix`)},
	{id: "download_exec", name: "下載後直接執行（T1105）", severity: 2,
		cmd: re(`\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?\S*\b((ba|da|z|k)?sh|python[\d.]*|perl)\b|\b(ba|da|z)?sh\b.*<\(\s*(curl|wget)\b`)},
	{id: "encoded_exec", name: "解碼後直接執行（T1027）", severity: 2,
		cmd: re(`base64\s+(-d|--decode|-D)\b.*\|\s*(sudo\s+)?\S*\b((ba|da|z|k)?sh|python[\d.]*|perl)\b`)},
	{id: "fileless", name: "沒有檔案的程式（T1620）", severity: 2, exe: re(`^/memfd:|^/dev/shm/|^/proc/(self|\d+)/fd/`), except: re(`runc|crun|memfd:systemd`)},
	{id: "tamper", name: "關閉安全防護（T1562）", severity: 2,
		cmd: re(`\bsystemctl\b.*\b(stop|disable|mask)\b.*\b(auditd|scrubd-agent|falcon-sensor|wazuh-agent|clamav\S*|crowdsec|fail2ban)\b|\bsetenforce\s+0\b|\bauditctl\s+-[eD]\s*0?\b`)},
	{id: "clear_logs", name: "清除操作或系統記錄（T1070）", severity: 2,
		cmd: re(`\b(rm|shred|truncate)\b.* /var/log/(auth\.log|secure|wtmp|btmp|lastlog|audit/)|journalctl\b.*--vacuum-(time|size)=(0|1)[a-z]*\b`), except: re(`logrotate`)},
	{id: "temp_exec", name: "從暫存目錄執行（T1204）", severity: 3, exe: re(`^/(tmp|var/tmp)/`)},
}

var windowsRules = []procRule{
	{id: "ransomware", name: "刪除備份或停用還原（T1490）", severity: 1,
		cmd: re(`vssadmin(\.exe)?"?\s+(delete\s+shadows|resize\s+shadowstorage)|wmic(\.exe)?"?\s+.*shadowcopy\s+.*delete|win32_shadowcopy.*(delete|remove)|bcdedit(\.exe)?"?\s+.*(recoveryenabled\s+no|ignoreallfailures)|wbadmin(\.exe)?"?\s+delete\s+(catalog|systemstatebackup|backup)`)},
	{id: "credential_dump", name: "竊取系統密碼（T1003）", severity: 1,
		cmd: re(`mimikatz|sekurlsa::|lsadump::|procdump(64)?(\.exe)?"?\s.*lsass|comsvcs(\.dll)?"?,?\s*(#24|minidump)|reg(\.exe)?"?\s+save\s+"?hk(lm|ey_local_machine)\\(sam|security|system)\b|ntdsutil.*ifm`)},
	miner,
	{id: "office_shell", name: "文件程式啟動命令列（T1566.001）", severity: 1, exe: re(winShells + `|\\(rundll32|regsvr32|certutil|bitsadmin)\.exe$`),
		parent: re(`\\(winword|excel|powerpnt|outlook|onenote|msaccess|mspub|acrord32|acrobat|eqnedt32)\.exe$`)},
	{id: "download_exec", name: "PowerShell 下載後直接執行（T1059.001）", severity: 1,
		cmd: re(`downloadstring|downloaddata|downloadfile|invoke-webrequest|invoke-restmethod|\b(iwr|irm|curl|wget)\b|net\.webclient|start-bitstransfer`), also: re(`\biex\b|invoke-expression|\[reflection\.assembly\]::load`)},
	{id: "web_shell", name: "網站或資料庫程式啟動命令列（T1505.003）", severity: 2, exe: re(winShells + `|\\(whoami|net|net1|certutil|bitsadmin)\.exe$`),
		parent: re(`\\(w3wp|httpd|nginx|php-cgi|tomcat\d*|sqlservr|mysqld)\.exe$`)},
	{id: "encoded_exec", name: "執行編碼過的 PowerShell（T1027）", severity: 2,
		cmd: re(`(powershell|pwsh)(\.exe)?"?\s.*[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+"?[a-z0-9+/=]{40,}`)},
	{id: "lolbin", name: "利用系統工具下載或執行（T1218）", severity: 2,
		cmd: re(`certutil(\.exe)?"?\s.*[-/](urlcache|verifyctl|decode)\b|mshta(\.exe)?"?\s+.*(https?:|javascript:|vbscript:)|regsvr32(\.exe)?"?\s.*/i:"?https?:|rundll32(\.exe)?"?\s+.*(javascript:|https?:)|bitsadmin(\.exe)?"?\s.*/transfer|wmic(\.exe)?"?\s.*process\s+call\s+create`)},
	{id: "tamper", name: "關閉安全防護（T1562）", severity: 1,
		cmd: re(`(set|add)-mppreference\b.*(disable\w+\s+(\$true|1)|-exclusion)|(sc|net1?|taskkill)(\.exe)?"?\s+.*\b(stop|delete|config|/im)\b.*\b(windefend|sense|mpssvc|scrubd-agent|sysmon(64)?)\b|netsh(\.exe)?"?\s+(advfirewall|firewall)\s+set\s+.*(state\s+off|disable)`)},
	{id: "clear_logs", name: "清除系統記錄（T1070.001）", severity: 1, cmd: re(`wevtutil(\.exe)?"?\s+(cl|clear-log)\b|clear-eventlog\b|remove-eventlog\b`)},
	{id: "new_admin", name: "以命令新增系統管理員（T1136）", severity: 2, cmd: re(`net1?(\.exe)?"?\s+(localgroup|group)\s+"?(administrators|domain admins)"?\s+.*/add`)},
	{id: "temp_exec", name: "從暫存或公用目錄執行（T1204）", severity: 3, exe: re(`\\(appdata\\local\\temp|windows\\temp|users\\public|\$recycle\.bin)\\`)},
}

// match 判斷程序是否符合規則。
func (r procRule) match(p Proc) bool {
	for _, c := range []struct {
		re *regexp.Regexp
		s  string
	}{{r.exe, p.Exe}, {r.parent, p.Parent}, {r.cmd, p.Cmd}, {r.also, p.Cmd}} {
		if c.re != nil && !c.re.MatchString(c.s) {
			return false
		}
	}
	return r.except == nil || (!r.except.MatchString(p.Cmd) && !r.except.MatchString(p.Exe))
}

// Inspect 以指定作業系統的規則檢查一個程序。只回報最嚴重的一條，避免同一個程序產生多筆發現。
func Inspect(goos string, p Proc) (edrproto.Finding, bool) {
	rules := linuxRules
	if goos == "windows" {
		rules = windowsRules
	}
	var best *procRule
	for i := range rules {
		if r := &rules[i]; (best == nil || r.severity < best.severity) && r.match(p) {
			best = r
		}
	}
	if best == nil {
		return edrproto.Finding{}, false
	}
	text := "命令列：" + Redact(p.Cmd)
	if p.Parent != "" {
		text += "；由 " + p.Parent + " 啟動"
	}
	return edrproto.Finding{Kind: edrproto.KindProcess, Rule: best.id, Name: best.name, Severity: best.severity, Target: p.Exe,
		Text: text, User: p.User, PID: p.PID, Start: p.Start}, true
}

// InspectContent 檢查排程、服務設定等文字內容是否藏有惡意命令；沒有時回傳空字串。
func InspectContent(goos, content string) string {
	rules := linuxRules
	if goos == "windows" {
		rules = windowsRules
	}
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		for _, r := range rules {
			// 只有單純比對命令列的規則適用於文字內容。
			if r.cmd != nil && r.exe == nil && r.parent == nil && r.severity <= 2 && r.match(Proc{Cmd: line}) {
				return r.name
			}
		}
	}
	return ""
}

// secretRE 找出命令列中常見的密碼與金鑰寫法。
var secretRE = regexp.MustCompile(`(?i)((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)["']?\s*(?:[=:]|\s)\s*(?:bearer\s+|basic\s+)?)("[^"]*"|'[^']*'|[^\s"'&;]+)`)

// shortSecretRE 處理 mysql 類程式的 -p密碼，以及 curl 的 -u 帳號:密碼。
var shortSecretRE = regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mariadb|sshpass)\b.*?\s-p)(\S+)|(\s-u\s+[^\s:]+:)(\S+)|(://[^\s:/@]+:)([^\s@/]+)@`)

// maxCmd 是回報的命令列長度上限。
const maxCmd = 1000

// Redact 遮蔽命令列中的密碼並限制長度。離開主機之前就先處理，伺服器不會收到原文。
func Redact(s string) string {
	s = secretRE.ReplaceAllString(s, "${1}***")
	s = shortSecretRE.ReplaceAllStringFunc(s, func(m string) string {
		x := shortSecretRE.FindStringSubmatch(m)
		if x[5] != "" {
			return x[5] + "***@"
		}
		return x[1] + x[3] + "***"
	})
	if r := []rune(s); len(r) > maxCmd {
		s = string(r[:maxCmd]) + "…"
	}
	return s
}

// base 取出路徑的檔名，兩種作業系統的分隔符號都支援。
func base(p string) string { return path.Base(strings.ReplaceAll(p, `\`, "/")) }
