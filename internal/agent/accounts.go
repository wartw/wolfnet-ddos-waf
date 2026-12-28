package agent

import (
	"slices"
	"strings"

	"scrubd/internal/edrproto"
)

// privilegedGroups 是加入後就能取得系統管理權限的 Linux 群組。
var privilegedGroups = []string{"root", "sudo", "wheel", "admin", "docker", "lxd", "disk", "shadow"}

// Accounts 比對 Linux 的帳號檔，找出新增帳號、新增的 uid 0 與群組權限變更。
type Accounts struct {
	users  map[string]string // 帳號 → uid
	groups map[string][]string
	ready  bool
}

// Update 以目前的 passwd 與 group 內容比對上一次；第一次只建立基準。
func (a *Accounts) Update(passwd, group string) []edrproto.Finding {
	users, groups := map[string]string{}, map[string][]string{}
	for line := range strings.SplitSeq(passwd, "\n") {
		if f := strings.Split(line, ":"); len(f) >= 7 {
			users[f[0]] = f[2]
		}
	}
	for line := range strings.SplitSeq(group, "\n") {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) >= 4 && slices.Contains(privilegedGroups, f[0]) {
			groups[f[0]] = strings.FieldsFunc(f[3], func(r rune) bool { return r == ',' })
		}
	}
	var out []edrproto.Finding
	add := func(rule, name string, sev int, user, text string) {
		out = append(out, edrproto.Finding{Kind: edrproto.KindAccount, Rule: rule, Name: name, Severity: sev, Target: user, User: user, Text: text, Count: 1})
	}
	if a.ready {
		for u, id := range users {
			old, had := a.users[u]
			switch {
			case id == "0" && old != "0":
				add("uid0", "帳號取得 root 權限（T1136）", 1, u, "帳號 "+u+" 的 uid 是 0，等同 root")
			case !had:
				add("new_account", "新增帳號（T1136）", 3, u, "新增帳號 "+u)
			}
		}
		for g, members := range groups {
			for _, m := range members {
				if !slices.Contains(a.groups[g], m) {
					add("new_admin", "加入高權限群組（T1098）", 2, m, "帳號 "+m+" 被加入群組 "+g)
				}
			}
		}
	}
	a.users, a.groups, a.ready = users, groups, true
	return out
}
