package acme

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"scrubd/internal/config"
)

// TestProfiles 確認 ACME 設定的保存、金鑰保護，以及每個網址各自使用的憑證機構。
func TestProfiles(t *testing.T) {
	calls := map[string]int{}
	server := func(name string) *httptest.Server {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls[name]++; w.WriteHeader(400) }))
		t.Cleanup(s.Close)
		return s
	}
	def, own := server("預設"), server("自訂")
	dir, cfg := t.TempDir(), config.ACME{CAs: []config.CA{{URL: def.URL}}}
	m := newManager(t, dir, cfg)
	m.client = def.Client() // httptest 的憑證都由同一個根憑證核發
	ok := Profile{Name: "公司", URL: own.URL, EABKid: "k", EABKey: "c2VjcmV0LWtleQ", Agree: true}
	for name, change := range map[string]func(*Profile){
		"沒有同意": func(p *Profile) { p.Agree = false }, "http": func(p *Profile) { p.URL = "http://x/dir" }, "帳密": func(p *Profile) { p.URL = "https://a:b@x/dir" },
		"缺金鑰": func(p *Profile) { p.EABKey = "" }, "金鑰格式": func(p *Profile) { p.EABKey = "!!" }, "信箱": func(p *Profile) { p.Email = "a\nb@x" },
		"編號": func(p *Profile) { p.ID = "../x" }, "類型": func(p *Profile) { p.KeyType = "rsa512" },
	} {
		x := ok
		change(&x)
		if m.SaveProfile(x) == nil {
			t.Errorf("%s 應拒絕", name)
		}
	}
	if err := m.SaveProfile(ok); err != nil {
		t.Fatal(err)
	}
	p := m.Profiles()[0]
	if p.EABKey != "" || m.SaveProfile(ok) == nil {
		t.Fatal("不可回傳 EAB 金鑰，名稱也不可重複")
	}
	p.KeyType = keyRSA // 金鑰留空代表沿用
	if err := m.SaveProfile(p); err != nil || m.profiles[0].EABKey != ok.EABKey {
		t.Fatal(err)
	}
	if fi, err := os.Stat(m.profilesPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(err)
	}
	m = newManager(t, dir, cfg)
	m.client = def.Client()
	hosts := map[string]string{"a.example.com": p.ID, "b.example.com": ""}
	m.SetHosts("管理介面", map[string]string{"a.example.com": ""})
	m.SetHosts("網站", hosts)
	m.check(t.Context(), "a.example.com")
	if calls["自訂"] != 1 || calls["預設"] != 0 {
		t.Fatal("應只使用選擇的憑證機構", calls)
	}
	m.check(t.Context(), "b.example.com")
	if calls["自訂"] != 1 || calls["預設"] != 1 {
		t.Fatal(calls)
	}
	if s := m.Statuses(); s[0].Profile != "公司" || s[1].Profile != "" {
		t.Fatal(s)
	}
	// 換設定後很快重試，但不會讓反覆切換變成連續申請。
	hosts["a.example.com"] = ""
	m.SetHosts("網站", hosts)
	if d := time.Until(m.state["a.example.com"].Next); d > manualGap || d < manualGap/2 {
		t.Fatal(d)
	}
	m.check(t.Context(), "a.example.com")
	if calls["預設"] != 1 {
		t.Fatal("一分鐘內不應再次申請")
	}
	p.Backup = true
	if err := m.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if got := m.issuersLocked(p.ID); len(got) != 2 || got[0].url != own.URL || got[0].account == got[1].account {
		t.Fatal("備用應排在後面，並使用不同帳號", got)
	}
	if len(m.issuersLocked("gone")) != 0 {
		t.Fatal("設定不存在時不可擅自使用其他機構")
	}
	if b, _ := json.Marshal(m.Statuses()); strings.Contains(string(b), ok.EABKey) {
		t.Fatal("狀態不可包含金鑰")
	}
	if err := m.DeleteProfile(p.ID); err != nil || m.HasProfile(p.ID) || !m.HasProfile("") {
		t.Fatal(err)
	}
}
