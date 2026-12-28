package admin

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/authn"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/scrub"
)

// nullBackend 接受所有封鎖但不做任何事；其餘方法不會被呼叫。
type nullBackend struct{ platform.Backend }

// UpdateBlocks 假裝已更新核心的封鎖。
func (nullBackend) UpdateBlocks(context.Context, []platform.Block, []netip.Prefix) error { return nil }

// accessServer 建立測試用的管理介面。
func accessServer(t *testing.T, listen string) *Server {
	t.Helper()
	dir := t.TempDir()
	l, err := audit.Open(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ev := core.NewEvents(100)
	g := scrub.NewGuard(scrub.GuardConfig{Duration: time.Hour, MaxDuration: time.Hour, MaxEntries: 10}, nullBackend{}, ev, l)
	hash, err := authn.HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(config.Admin{Listen: listen, Users: []config.AdminUser{{Name: "admin", Role: "admin", PasswordHash: hash, TOTPSecret: authn.NewTOTPSecret()}}}, dir, Deps{Guard: g, Events: ev, Log: l})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ask 以指定來源送出請求；hdr 為額外的標頭，成對提供。
func ask(s *Server, ck *http.Cookie, src, method, path, body string, hdr ...string) (int, string) {
	r := httptest.NewRequest(method, "https://x"+path, strings.NewReader(body))
	r.RemoteAddr = net.JoinHostPort(src, "5000")
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 9443})))
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	s.handler.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// session 直接建立指定角色的登入狀態；帳號名稱與角色相同，不存在時先加入。
func session(s *Server, role string) *http.Cookie {
	u, known := s.accounts.Load().find(role)
	if !known {
		u = config.AdminUser{Name: role, Role: role}
		s.setUsers(append(s.accounts.Load().list, u))
	}
	return login(s, u)
}

// login 直接建立一個登入狀態。
func login(s *Server, u config.AdminUser) *http.Cookie {
	w := httptest.NewRecorder()
	s.sess.Create(w, u, "203.0.113.9")
	return w.Result().Cookies()[0]
}

// TestAccessBan 確認連續登入失敗會封鎖管理介面與防火牆，正確密碼也進不來，並可一次解除。
func TestAccessBan(t *testing.T) {
	s := accessServer(t, "127.0.0.1:0")
	bad := `{"user":"admin","password":"x","code":"000000"}`
	for i := range 5 {
		code, body := ask(s, nil, "203.0.113.9", "POST", "/api/login", bad)
		if want := map[bool]int{false: 401, true: 429}[i == 4]; code != want {
			t.Fatal(i, code, body)
		}
	}
	if code, _ := ask(s, nil, "203.0.113.9", "GET", "/", ""); code != 403 {
		t.Fatal("封鎖後不可看到登入頁", code)
	}
	if code, _ := ask(s, nil, "203.0.113.10", "GET", "/", ""); code != 200 {
		t.Fatal("不可影響其他來源", code)
	}
	s.d.Guard.Block(t.Context(), netip.MustParsePrefix("203.0.113.50/32"), time.Hour, "admin", "手動封鎖")
	if n := len(s.d.Guard.List()); n != 2 {
		t.Fatal("防火牆應同時封鎖", n)
	}
	ck := session(s, "admin")
	if code, body := ask(s, ck, "127.0.0.1", "GET", "/api/access", ""); code != 200 || !strings.Contains(body, "203.0.113.9/32") {
		t.Fatal(code, body)
	}
	if code, body := ask(s, ck, "127.0.0.1", "POST", "/api/access/unban", `{"prefix":"203.0.113.9/32"}`); code != 200 {
		t.Fatal(code, body)
	}
	if l := s.d.Guard.List(); len(l) != 1 || l[0].Origin != "admin" {
		t.Fatal("應解除防火牆封鎖並保留手動封鎖", l)
	}
	if code, _ := ask(s, nil, "203.0.113.9", "GET", "/", ""); code != 200 {
		t.Fatal(code)
	}
	// 本機（SSH 轉送）只會暫停登入，介面仍打得開。
	for range 5 {
		ask(s, nil, "127.0.0.1", "POST", "/api/login", bad)
	}
	if code, _ := ask(s, nil, "127.0.0.1", "POST", "/api/login", bad); code != 429 {
		t.Fatal("本機也要限制猜密碼的速度", code)
	}
	if code, _ := ask(s, ck, "127.0.0.1", "GET", "/api/access", ""); code != 200 {
		t.Fatal(code)
	}
}

// TestAccessAllow 確認允許名單立刻對既有登入生效、不能擋住自己、不能藉由代理繞過，且只有管理員可以設定。
func TestAccessAllow(t *testing.T) {
	s := accessServer(t, "127.0.0.1:0")
	ck := session(s, "admin")
	body := func(allow string) string {
		return fmt.Sprintf(`{"allow":[{"prefix":%q,"note":"公司"}],"trusted":[],"max_failures":5,"window":15,"ban":60,"ban_max":10080}`, allow)
	}
	for _, role := range []string{"viewer", "analyst"} {
		for _, m := range []string{"GET /api/access", "POST /api/access", "POST /api/access/unban"} {
			method, path, _ := strings.Cut(m, " ")
			if code, _ := ask(s, session(s, role), "203.0.113.9", method, path, "{}"); code != 403 {
				t.Error(role, m, code)
			}
		}
	}
	for _, bad := range []string{"198.51.100.0/24", "0.0.0.0/0", "abc", ""} {
		if code, _ := ask(s, ck, "203.0.113.9", "POST", "/api/access", body(bad)); code != 400 {
			t.Error("應該拒絕", bad, code)
		}
	}
	if code, _ := ask(s, ck, "127.0.0.1", "POST", "/api/access", body("203.0.113.9"), "X-Forwarded-For", "203.0.113.9"); code != 400 {
		t.Error("經由代理時不可啟用限制", code)
	}
	if code, b := ask(s, ck, "203.0.113.9", "POST", "/api/access", body("203.0.113.9")); code != 200 {
		t.Fatal(code, b)
	}
	for src, want := range map[string]int{"203.0.113.9": 200, "203.0.113.10": 403, "127.0.0.1": 200, "192.0.2.1": 200} {
		if code, _ := ask(s, ck, src, "GET", "/api/access", ""); code != want {
			t.Error(src, code)
		}
	}
	for _, k := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "Via"} {
		if code, _ := ask(s, ck, "127.0.0.1", "GET", "/api/access", "", k, "203.0.113.9"); code != 403 {
			t.Error("代理不可繞過限制", k, code)
		}
	}
	if code, _ := ask(s, ck, "203.0.113.10", "GET", "/", "", "X-Forwarded-For", "203.0.113.9"); code != 403 {
		t.Error("不可採信外部送來的標頭", code)
	}
}
