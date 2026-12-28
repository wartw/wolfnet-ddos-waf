package admin

import (
	"net/http"
	"strings"
	"testing"

	"scrubd/internal/hostctl"
)

// TestHostLock 確認經由本機或代理連入、或管理介面只聽本機時，不可關閉主機登入。
func TestHostLock(t *testing.T) {
	for _, c := range []struct {
		name, listen, src, want string
		hdr                     []string
	}{
		{"SSH 轉送", ":9443", "127.0.0.1", "直接連到", nil},
		{"只聽本機", "127.0.0.1:9443", "198.51.100.9", "從網路連入", nil},
		{"本機代理", ":9443", "192.0.2.1", "直接連到", []string{"X-Forwarded-For", "198.51.100.9"}},
		{"主機名稱不符", ":9443", "198.51.100.9", "主機名稱不符", nil},
	} {
		s := accessServer(t, c.listen)
		s.d.Host = hostctl.NewClient("", s.d.Events, s.d.Log)
		ck := session(s, "admin")
		code, body := ask(s, ck, c.src, "POST", "/api/host/lock", `{"code":"000000","hostname":"wrong"}`, c.hdr...)
		if code != http.StatusBadRequest || !strings.Contains(body, c.want) {
			t.Errorf("%s：%d %s", c.name, code, body)
		}
	}
}

// TestHostStepUp 確認重新開機需要動態碼，連續錯誤會鎖定。
func TestHostStepUp(t *testing.T) {
	s := accessServer(t, ":9443")
	s.d.Host = hostctl.NewClient("", s.d.Events, s.d.Log)
	ck := session(s, "admin")
	for i := range 6 {
		code, body := ask(s, ck, "198.51.100.9", "POST", "/api/host/reboot", `{"code":"abc","kernel":"","at":"0001-01-01T00:00:00Z","force":false}`)
		want := http.StatusBadRequest
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if code != want {
			t.Errorf("第 %d 次：%d %s", i+1, code, body)
		}
	}
}
