package feed

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Bundle 是一份 CVE 過濾規則包。
type Bundle struct {
	Version int64  `json:"version"` // 只能遞增，用來防止被換回舊版
	Rules   []Rule `json:"rules"`
}

// Rule 是一條對應到 CVE 的過濾規則，內容為 ModSecurity 相容的 SecRule。
type Rule struct {
	ID   int      `json:"id"`
	CVE  []string `json:"cve"`
	Note string   `json:"note"`
	Rule string   `json:"rule"`
}

const (
	maxBundle   = 2 << 20
	maxRules    = 5000
	ruleIDFirst = 1_000_000
	ruleIDLast  = 1_999_999
)

var (
	cveRE    = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)
	ruleIDRE = regexp.MustCompile(`(?i)\bid\s*:\s*'?(\d+)`)
	// 規則包只能「比對並攔阻」。凡是會執行程式、讀取檔案、關閉引擎或移除其他規則的語法一律拒絕，
	// 這樣即使簽章金鑰外洩，也不能藉由規則包關閉防護或控制主機。
	forbiddenRE = regexp.MustCompile(`(?i)\b(exec|ctl|allow|proxy|redirect|setenv|initcol|skip|skipAfter|chain|setvar)\b\s*[:,'"]|@(pmFromFile|pmf|ipMatchFromFile|ipMatchF|inspectFile|rbl|rsub)\b`)
)

// ParseBundle 解析並驗證規則包。任何一條不合規就整包拒絕。
func ParseBundle(b []byte) (*Bundle, error) {
	if len(b) > maxBundle {
		return nil, errors.New("規則包過大")
	}
	var x Bundle
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, fmt.Errorf("規則包格式錯誤：%w", err)
	}
	if x.Version < 1 || len(x.Rules) > maxRules {
		return nil, errors.New("規則包版本或數量不合法")
	}
	seen := map[int]bool{}
	for _, r := range x.Rules {
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("規則 %d：%w", r.ID, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("規則編號 %d 重複", r.ID)
		}
		seen[r.ID] = true
	}
	return &x, nil
}

// check 驗證單條規則。
func (r Rule) check() error {
	if r.ID < ruleIDFirst || r.ID > ruleIDLast {
		return fmt.Errorf("編號必須介於 %d 與 %d", ruleIDFirst, ruleIDLast)
	}
	for _, c := range r.CVE {
		if !cveRE.MatchString(c) {
			return fmt.Errorf("CVE 編號 %q 不合法", c)
		}
	}
	// 只允許單行，徹底排除夾帶第二個指令的可能。
	if !strings.HasPrefix(r.Rule, "SecRule ") || strings.ContainsAny(r.Rule, "\r\n\x00`") {
		return errors.New("必須是單行的 SecRule")
	}
	if m := forbiddenRE.FindString(r.Rule); m != "" {
		return fmt.Errorf("含有不允許的語法 %q", m)
	}
	ids := ruleIDRE.FindAllStringSubmatch(r.Rule, -1)
	if len(ids) != 1 || ids[0][1] != strconv.Itoa(r.ID) {
		return errors.New("SecRule 內的 id 必須與規則編號一致")
	}
	return nil
}

// Directives 輸出可交給 WAF 引擎載入的內容。
func (b *Bundle) Directives() string {
	if b == nil {
		return ""
	}
	var s strings.Builder
	for _, r := range b.Rules {
		s.WriteString(r.Rule)
		s.WriteByte('\n')
	}
	return s.String()
}

// signContext 綁定簽章用途，避免同一把金鑰在別處的簽章被拿來冒用。
const signContext = "scrubd-rules-v1\n"

// SignBundle 對規則包簽章，回傳 base64 簽章。
func SignBundle(key ed25519.PrivateKey, b []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(signContext), b...)))
}

// VerifyBundle 驗證規則包簽章。
func VerifyBundle(key ed25519.PublicKey, b []byte, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || !ed25519.Verify(key, append([]byte(signContext), b...), raw) {
		return errors.New("規則包簽章不正確，已拒絕")
	}
	return nil
}
