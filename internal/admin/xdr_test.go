package admin

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/cases"
	"scrubd/internal/config"
	"scrubd/internal/core"
	"scrubd/internal/edr"
	"scrubd/internal/notify"
	"scrubd/internal/scrub"
)

// TestXDRRoles 確認每個案件、主機與通知 API 的權限：未登入、檢視者、值班人員與管理員。
func TestXDRRoles(t *testing.T) {
	dir := t.TempDir()
	l, err := audit.Open(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ev := core.NewEvents(10)
	g := scrub.NewGuard(scrub.GuardConfig{Duration: time.Hour, MaxDuration: time.Hour, MaxEntries: 10}, nil, ev, l)
	e, err := edr.New(config.EDR{Enabled: true, Listen: ":9444", MaxAgents: 5, Packages: dir}, dir, g, ev)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := notify.New(dir, "n", ev)
	c, err := cases.New(dir, n, e, func(string, string, string) {})
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(config.Admin{Listen: "127.0.0.1:0"}, dir, Deps{Guard: g, EDR: e, Cases: c, Notify: n, Events: ev, Log: l})
	if err != nil {
		t.Fatal(err)
	}
	cookie := func(role string) *http.Cookie {
		if role == "" {
			return nil
		}
		w := httptest.NewRecorder()
		s.sess.Create(w, config.AdminUser{Name: role, Role: role}, "127.0.0.1")
		return w.Result().Cookies()[0]
	}
	req := func(ck *http.Cookie, method, path string) int {
		r := httptest.NewRequest(method, "https://x/api/"+path, bytes.NewReader([]byte("{}")))
		r.Header.Set("Content-Type", "application/json")
		if ck != nil {
			r.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		s.handler.ServeHTTP(w, r)
		return w.Code
	}
	duty := []string{"GET cases", "GET cases/C1", "POST cases/update", "POST cases/block", "GET cases/settings", "POST cases/mutes", "POST cases/mutes/delete", "GET hosts", "GET hosts/x", "POST hosts/isolate", "POST hosts/kill"}
	admin := []string{"POST cases/settings", "POST hosts/token", "POST hosts/remove", "POST hosts/settings", "GET notify", "POST notify", "POST notify/delete", "POST notify/test", "GET notify/limits", "POST notify/limits", "GET notify/history", "POST blocks", "POST analysis/run"}
	for role, lvl := range map[string]int{"": -1, "viewer": 0, "unknown": 0, "analyst": 1, "admin": 2} {
		ck := cookie(role)
		for need, list := range map[int][]string{1: duty, 2: admin} {
			for _, x := range list {
				m, p, _ := strings.Cut(x, " ")
				if lvl == 2 && (p == "blocks" || p == "analysis/run") {
					continue // 測試環境沒有這些模組
				}
				code := req(ck, m, p)
				denied := code == 401 || code == 403
				if denied != (lvl < need) {
					t.Errorf("%q 呼叫 %s 得到 %d", role, x, code)
				}
			}
		}
	}
}

// TestBlockFromCase 確認值班人員不能藉由案件封鎖無關的位址，也不能封鎖自己。
func TestBlockFromCase(t *testing.T) {
	dir := t.TempDir()
	l, _ := audit.Open(filepath.Join(dir, "audit"))
	defer l.Close()
	ev := core.NewEvents(10)
	n, _ := notify.New(dir, "n", ev)
	c, err := cases.New(dir, n, nil, func(string, string, string) {})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{d: Deps{Cases: c, Events: ev, Log: l, Guard: scrub.NewGuard(scrub.GuardConfig{}, nil, ev, l)}}
	go c.Run(t.Context())
	c.OnIncident(core.Incident{Time: time.Now(), Kind: core.KindHostProcess, Host: "h", Rule: "r", Severity: 1, Source: netip.MustParsePrefix("198.51.100.1/32")})
	var id string
	for id == "" {
		if list, _ := c.List(false, 1); len(list) > 0 {
			id = list[0].ID
		}
		time.Sleep(5 * time.Millisecond)
	}
	for src, want := range map[string]string{"198.51.100.2/32": "不屬於", "198.51.100.1/32": "自己目前的連線"} {
		r := httptest.NewRequest("POST", "/", io.NopCloser(strings.NewReader(`{"id":"`+id+`","source":"`+src+`","minutes":5}`)))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "198.51.100.1:5"
		if _, err := s.blockFromCase(call{r: r}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s：%v", src, err)
		}
	}
}
