package httpx

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestSessions 確認登入狀態的建立、逾時、背景更新與登出。
func TestSessions(t *testing.T) {
	s := NewSessions[string]("x")
	w := httptest.NewRecorder()
	s.Create(w, "alice", "192.0.2.1")
	c := w.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Name != "__Host-x" {
		t.Fatal(c)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	x, ok := s.Get(r, false)
	if !ok || x.User != "alice" {
		t.Fatal(x, ok)
	}
	for _, v := range s.m {
		v.seen = time.Now().Add(-idleLimit + time.Second)
	}
	s.Get(r, false)
	for _, v := range s.m {
		if time.Since(v.seen) < time.Minute {
			t.Fatal("背景更新不應延長登入")
		}
		v.seen = time.Now().Add(-idleLimit - time.Second)
	}
	if _, ok := s.Get(r, true); ok {
		t.Fatal("閒置過久仍可使用")
	}
	for range maxSessions + 20 {
		s.Create(httptest.NewRecorder(), "bob", "")
	}
	if len(s.m) > maxSessions {
		t.Fatal("超過數量上限", len(s.m))
	}
	w = httptest.NewRecorder()
	s.Create(w, "carol", "")
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(w.Result().Cookies()[0])
	s.Drop(httptest.NewRecorder(), r)
	if _, ok := s.Get(r, true); ok {
		t.Fatal("登出後仍可使用")
	}
}

// TestHarden 確認跨站請求被拒絕、安全標頭存在，且只接受 JSON。
func TestHarden(t *testing.T) {
	h := Harden(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v struct{ A int }
		if err := Decode(r, &v); err != nil {
			WriteError(w, err)
		}
	}))
	for _, c := range []struct {
		site, ct, body string
		code           int
	}{{"same-origin", "application/json", `{"A":1}`, 200}, {"cross-site", "application/json", `{"A":1}`, 403}, {"same-origin", "text/plain", `{"A":1}`, 415},
		{"same-origin", "application/json", `{"B":1}`, 400}, {"same-origin", "application/json", `{"A":1}{}`, 400}} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		r.Header.Set("Sec-Fetch-Site", c.site)
		r.Header.Set("Content-Type", c.ct)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code || w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%+v 得到 %d", c, w.Code)
		}
	}
}

// TestServeAdmit 以真正的連線確認：不允許的來源在 TLS 交握之前就中斷，其他來源正常。
func TestServeAdmit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := ln.Addr().String()
	ln.Close()
	cert, _, err := LoadCert("", "", t.TempDir(), "x", listen)
	if err != nil {
		t.Fatal(err)
	}
	refused := netip.MustParseAddr("127.0.0.3")
	go Serve(t.Context(), listen, cert, nil, func(remote, local netip.Addr) bool {
		return remote != refused && local == netip.MustParseAddr("127.0.0.1")
	}, http.NotFoundHandler())
	dial := func(from string) error {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: time.Second}
		c, err := tls.DialWithDialer(d, "tcp", listen, &tls.Config{InsecureSkipVerify: true})
		if err == nil {
			c.Close()
		}
		return err
	}
	for i := 0; dial("127.0.0.2") != nil; i++ {
		if i > 100 {
			t.Fatal("允許的來源連不上")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if dial("127.0.0.3") == nil {
		t.Fatal("不允許的來源不應完成交握")
	}
	if err := dial("127.0.0.2"); err != nil {
		t.Fatal("拒絕之後仍應服務其他來源", err)
	}
}
