package config

import (
	"strings"
	"testing"
)

const sample = `# 檔頭說明
node:
  name: a # 名稱
syslog:
  enabled: false
  allow: []           # 必填：設備
  score: true
rules: {}
# 結尾區段
bastion:
  users: [] # 人員
  # - 範例
  targets: []
`

// TestEdit 確認只改變指定的內容，註解與其他欄位都保留。
func TestEdit(t *testing.T) {
	out, err := Edit([]byte(sample), map[string]any{"syslog.enabled": true, "syslog.allow": []any{"10.0.0.0/24"}, "syslog.score": nil,
		"rules.url": "https://x/", "acme.enabled": true, "bastion.users": []any{map[string]any{"name": "bob: #1"}}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# 檔頭說明", "name: a # 名稱", "enabled: true", "allow: [10.0.0.0/24] # 必填：設備", "rules:\n  url: https://x/", "# 結尾區段", "# 人員", "# - 範例",
		"- name: 'bob: #1'", "acme:\n  enabled: true"} {
		if !strings.Contains(s, want) {
			t.Errorf("缺少 %q：\n%s", want, s)
		}
	}
	if strings.Contains(s, "score") {
		t.Error("沒有刪除欄位")
	}
	again, err := Edit(out, nil)
	if err != nil || string(again) != s {
		t.Fatalf("重複寫入不應再改變內容：%v\n%s", err, again)
	}
	for in, k := range map[string]string{"a: 1": "a.b", "- 1": "a", "a: [": "a"} {
		if _, err := Edit([]byte(in), map[string]any{k: 1}); err == nil {
			t.Errorf("%q 應該失敗", in)
		}
	}
	if out, err := Edit(nil, map[string]any{"a.b": 1}); err != nil || string(out) != "a:\n  b: 1\n" {
		t.Errorf("空白檔案：%q %v", out, err)
	}
}
