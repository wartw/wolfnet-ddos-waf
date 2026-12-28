package agent

import (
	"fmt"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"scrubd/internal/edrproto"
)

// Login 是一次登入的結果。
type Login struct {
	OK     bool
	User   string
	Method string
	Source netip.Addr
}

// 使用者名稱由對方提供，可能刻意包含「from 1.2.3.4 port 22」來誣陷別人。
// 因此名稱以貪婪比對、位址固定取最後一個，且整行都必須符合。
var (
	sshFail  = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2)?$`)
	sshOK    = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2.*)?$`)
	sshClose = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user (.*) (\S+) port \d+ \[preauth\]$`)
	sudoDeny = regexp.MustCompile(`^\s*(\S+) : (?:user NOT in sudoers|\d+ incorrect password attempts?|command not allowed) ; `)
)

// ParseSSHD 解析 sshd 的一行訊息。
func ParseSSHD(msg string) (Login, bool) {
	l, src := Login{}, ""
	if m := sshFail.FindStringSubmatch(msg); m != nil {
		l, src = Login{User: m[2], Method: m[1]}, m[3]
	} else if m := sshOK.FindStringSubmatch(msg); m != nil {
		l, src = Login{OK: true, User: m[2], Method: m[1]}, m[3]
	} else if m := sshClose.FindStringSubmatch(msg); m != nil {
		l, src = Login{User: m[1], Method: "preauth"}, m[2]
	} else {
		return Login{}, false
	}
	a, err := netip.ParseAddr(src)
	if err != nil {
		return Login{}, false
	}
	l.Source = a.Unmap().WithZone("")
	return l, true
}

// ParseSudo 解析 sudo 被拒絕的訊息，回傳帳號。
func ParseSudo(msg string) (string, bool) {
	m := sudoDeny.FindStringSubmatch(msg)
	if m == nil {
		return "", false
	}
	return m[1], true
}

const (
	bruteFails   = 5                // 失敗這麼多次之後成功，視為密碼被猜中
	bruteWindow  = 30 * time.Minute // 計算失敗次數的時間
	knownFor     = 30 * 24 * time.Hour
	maxLoginKeys = 20000
)

// attempts 是一個來源的登入失敗紀錄。
type attempts struct {
	total, unsent int
	users         map[string]bool
	last          time.Time
}

// Logins 彙整登入結果：合併大量失敗，並找出「連續失敗後成功」與首次出現的來源。
type Logins struct {
	mu    sync.Mutex
	fails map[netip.Addr]*attempts
	known map[string]time.Time // 帳號與來源的組合，最近一次成功的時間
}

// NewLogins 建立彙整器。
func NewLogins() *Logins {
	return &Logins{fails: map[netip.Addr]*attempts{}, known: map[string]time.Time{}}
}

// Add 記錄一次登入；需要立即回報時回傳發現。
func (l *Logins) Add(x Login, now time.Time) (edrproto.Finding, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.fails[x.Source]
	if a != nil && now.Sub(a.last) > bruteWindow {
		a.total, a.users = 0, map[string]bool{}
	}
	if !x.OK {
		if a == nil {
			if len(l.fails) >= maxLoginKeys { // 大量來源同時攻擊時，隨機淘汰一筆以限制記憶體
				for k := range l.fails {
					delete(l.fails, k)
					break
				}
			}
			a = &attempts{users: map[string]bool{}}
			l.fails[x.Source] = a
		}
		a.total++
		a.unsent++
		a.last = now
		if len(a.users) < 100 {
			a.users[x.User] = true
		}
		return edrproto.Finding{}, false
	}
	f := edrproto.Finding{Time: now, Kind: edrproto.KindLogin, Target: x.User, User: x.User, Source: x.Source, Count: 1}
	if a != nil && a.total >= bruteFails {
		f.Rule, f.Name, f.Severity = edrproto.RuleLoginAfterFail, "多次失敗後登入成功（T1110）", 1
		f.Text = fmt.Sprintf("%s 在 %d 次失敗後，以 %s 登入帳號 %s，密碼可能已被猜中", x.Source, a.total, x.Method, x.User)
		delete(l.fails, x.Source)
		return f, true
	}
	key := x.User + "\x00" + x.Source.String()
	seen, ok := l.known[key]
	if len(l.known) < maxLoginKeys || ok {
		l.known[key] = now
	}
	if ok && now.Sub(seen) < knownFor {
		return edrproto.Finding{}, false
	}
	f.Rule, f.Name, f.Severity = edrproto.RuleLoginNew, "帳號從新的來源登入", 4
	f.Text = fmt.Sprintf("帳號 %s 首次從 %s 登入（%s）", x.User, x.Source, x.Method)
	return f, true
}

// Flush 把累積的失敗合併成每個來源一筆，並清掉過期的紀錄。
func (l *Logins) Flush(now time.Time) []edrproto.Finding {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []edrproto.Finding
	for src, a := range l.fails {
		if a.unsent > 0 {
			sev := 4
			if a.unsent >= bruteFails {
				sev = 3
			}
			out = append(out, edrproto.Finding{Time: a.last, Kind: edrproto.KindLogin, Rule: edrproto.RuleLoginFail, Name: "登入失敗（T1110）", Severity: sev, Source: src, Count: a.unsent,
				Text: fmt.Sprintf("%s 登入失敗 %d 次，嘗試了 %d 個帳號", src, a.unsent, len(a.users))})
			a.unsent = 0
		} else if now.Sub(a.last) > bruteWindow {
			delete(l.fails, src)
		}
	}
	for k, t := range l.known {
		if now.Sub(t) > knownFor {
			delete(l.known, k)
		}
	}
	return out
}
