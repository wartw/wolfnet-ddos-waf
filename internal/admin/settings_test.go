package admin

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scrubd/internal/config"
	"scrubd/internal/settings"
)

// settingsServer 建立含有設定檔的管理介面，並回傳管理員的登入狀態與設定檔位置。
func settingsServer(t *testing.T) (*Server, *http.Cookie, string) {
	t.Helper()
	s := accessServer(t, "127.0.0.1:9443")
	u := s.accounts.Load().list[0]
	path := filepath.Join(t.TempDir(), "scrubd.yaml")
	body := "node:\n  name: t\n  data_dir: " + t.TempDir() + "\nadmin:\n  enabled: true\n  listen: \"127.0.0.1:9443\"\n  users:\n    - name: admin\n      role: admin\n      password_hash: \"" + u.PasswordHash + "\"\n      totp_secret: \"" + u.TOTPSecret + "\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := settings.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.d.Settings = st
	st.Live("vuln_scan.", func(*config.Config) error { return nil })
	s.handler = s.admitted(s.routes())
	return s, login(s, u), path
}

// TestSettingsAPI 確認權限、敏感設定的密碼確認，以及機密不會出現在回應與稽核。
func TestSettingsAPI(t *testing.T) {
	s, ck, path := settingsServer(t)
	const src = "192.0.2.9"
	if code, _ := ask(s, login(s, config.AdminUser{Name: "admin", Role: "admin"}), src, "GET", "/api/settings", ""); code != 401 {
		t.Fatalf("帳號資料不符的登入狀態應失效，得到 %d", code)
	}
	code, body := ask(s, ck, src, "GET", "/api/settings", "")
	if code != 200 || strings.Contains(body, "pbkdf2") || strings.Contains(body, s.accounts.Load().list[0].TOTPSecret) {
		t.Fatal(code, body[:min(len(body), 300)])
	}
	var got struct{ Rev string }
	json.Unmarshal([]byte(body), &got)
	in := func(pw string) string {
		b, _ := json.Marshal(map[string]any{"rev": got.Rev, "password": pw, "values": map[string]any{
			"vuln_scan.enabled": true, "vuln_scan.authorized": true, "vuln_scan.targets": []string{"10.0.0.0/24"}, "vuln_scan.snmp_community_file": map[string]string{"text": "topsecret"}}})
		return string(b)
	}
	if code, body = ask(s, ck, src, "POST", "/api/settings/preview", in("")); code != 200 || !strings.Contains(body, `"password":true`) || strings.Contains(body, "topsecret") {
		t.Fatal(code, body)
	}
	if code, body = ask(s, ck, src, "POST", "/api/settings/apply", in("")); code != 400 {
		t.Fatal("沒有密碼不可套用", code, body)
	}
	if code, body = ask(s, ck, src, "POST", "/api/settings/apply", in("wrong password")); code != 403 {
		t.Fatal("密碼錯誤不可套用", code, body)
	}
	if code, body = ask(s, ck, src, "POST", "/api/settings/apply", in("correct horse battery")); code != 200 {
		t.Fatal(code, body)
	}
	c, err := config.Load(path)
	if err != nil || !c.VulnScan.Enabled {
		t.Fatal("設定沒有寫入", err)
	}
	if code, body = ask(s, ck, src, "GET", "/api/audit", ""); code != 200 || !strings.Contains(body, "settings.apply") || strings.Contains(body, "topsecret") {
		t.Fatal(code, body)
	}
}

// TestUsersAPI 確認帳號的新增、修改與刪除立即生效，且不能把自己鎖在外面。
func TestUsersAPI(t *testing.T) {
	s, ck, path := settingsServer(t)
	const src = "192.0.2.9"
	post := func(ck *http.Cookie, path string, in map[string]any) (int, string) {
		b, _ := json.Marshal(in)
		return ask(s, ck, src, "POST", path, string(b))
	}
	mine := "correct horse battery"
	code, body := post(ck, "/api/users", map[string]any{"new": true, "name": "duty", "role": "analyst", "password": "another long password", "yours": mine})
	if code != 200 || !strings.Contains(body, "data:image/png;base64,") {
		t.Fatal(code, body)
	}
	duty, known := s.accounts.Load().find("duty")
	if !known || duty.Role != "analyst" {
		t.Fatal("新帳號沒有立即生效")
	}
	dk := login(s, duty)
	if code, _ = ask(s, dk, src, "GET", "/api/users", ""); code != 403 {
		t.Fatal("值班人員不可查看帳號", code)
	}
	if code, body = post(dk, "/api/me/password", map[string]any{"old": "another long password", "new": "a brand new password"}); code != 200 {
		t.Fatal(code, body)
	}
	if code, _ = ask(s, dk, src, "GET", "/api/session", ""); code != 401 {
		t.Fatal("修改密碼後，原本的登入狀態應失效", code)
	}
	for name, x := range map[string][2]any{
		"降低自己的角色": {"/api/users", map[string]any{"name": "admin", "role": "viewer", "yours": mine}},
		"刪除自己":    {"/api/users/delete", map[string]any{"name": "admin", "yours": mine}},
		"重複的名稱":   {"/api/users", map[string]any{"new": true, "name": "duty", "role": "viewer", "password": "another long password", "yours": mine}},
		"不存在的角色":  {"/api/users", map[string]any{"name": "duty", "role": "root", "yours": mine}},
	} {
		if code, body = post(ck, x[0].(string), x[1].(map[string]any)); code != 400 {
			t.Errorf("%s：得到 %d %s", name, code, body)
		}
	}
	if code, body = post(ck, "/api/users/delete", map[string]any{"name": "duty", "yours": mine}); code != 200 {
		t.Fatal(code, body)
	}
	c, err := config.Load(path)
	if err != nil || len(c.Admin.Users) != 1 {
		t.Fatal("設定檔的帳號不正確", err)
	}
	for range 5 {
		post(ck, "/api/users/delete", map[string]any{"name": "duty", "yours": "bad"})
	}
	if code, _ = post(ck, "/api/users/delete", map[string]any{"name": "duty", "yours": mine}); code != 429 {
		t.Fatal("連續輸入錯誤密碼應暫停", code)
	}
}
