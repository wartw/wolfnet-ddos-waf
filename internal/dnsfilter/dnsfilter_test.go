package dnsfilter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"scrubd/internal/config"
	"scrubd/internal/core"
)

// newTest 建立連到模擬 AdGuard Home 的用戶端。
func newTest(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	p := filepath.Join(t.TempDir(), "p")
	if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New(config.DNSFilter{URL: s.URL, User: "u", PasswordFile: p}, core.NewEvents(10))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSetBlocked 確認增刪封鎖網域時保留其他規則，且不會重複。
func TestSetBlocked(t *testing.T) {
	rules := []string{"! 註解", "@@||ok.example^", "||x.example^$client=1"}
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "u" || p != "secret" {
			w.WriteHeader(401)
			return
		}
		if r.Method == "POST" {
			var in struct{ Rules []string }
			json.NewDecoder(r.Body).Decode(&in)
			rules = in.Rules
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"user_rules": rules})
	})
	ctx := context.Background()
	for range 2 {
		if err := c.SetBlocked(ctx, "bad.example", true); err != nil {
			t.Fatal(err)
		}
	}
	if len(rules) != 4 || !slices.Contains(rules, "||bad.example^") {
		t.Fatal(rules)
	}
	if err := c.SetBlocked(ctx, "bad.example", false); err != nil || len(rules) != 3 {
		t.Fatal(err, rules)
	}
	if _, ok := managed("||x.example^$client=1"); ok {
		t.Fatal("帶有條件的規則不屬於本系統")
	}
}

// TestNoRedirect 確認不會把帳密跟著重新導向送往別處。
func TestNoRedirect(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) })
	if _, err := c.Overview(context.Background()); err == nil || leaked {
		t.Fatal(err, leaked)
	}
}

// TestNormalizeDomain 確認輸入無法夾帶其他過濾語法。
func TestNormalizeDomain(t *testing.T) {
	if d, err := NormalizeDomain(" Bad.Example.COM. "); err != nil || d != "bad.example.com" {
		t.Fatal(d, err)
	}
	for _, s := range []string{"", "com", "a..b", "a.b^", "||a.b", "a.b\n@@c.d", "a b.c", "*.a.b", "-a.com", "a.com/x"} {
		if _, err := NormalizeDomain(s); err == nil {
			t.Errorf("應拒絕 %q", s)
		}
	}
}

// TestForcedRules 確認強制 DNS 的規則可以寫入、更新與移除，且完全不影響使用者自己的規則。
func TestForcedRules(t *testing.T) {
	mine := []string{"! 註解", "||keep.example^", "|dns.google^"}
	rules, writes := slices.Clone(mine), 0
	c := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var in struct{ Rules []string }
			json.NewDecoder(r.Body).Decode(&in)
			rules, writes = in.Rules, writes+1
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"user_rules": rules})
	})
	ctx := context.Background()
	sync := func(want int) {
		t.Helper()
		if err := c.syncForced(ctx); err != nil || writes != want {
			t.Fatal(err, writes)
		}
	}
	sync(0) // 沒有啟用就不寫入
	c.SetForce(true)
	c.SetResolverHosts([]string{"my-doh.example"})
	sync(1)
	sync(1)
	if !slices.Contains(rules, "|my-doh.example^") || !slices.Contains(rules, "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;") || !slices.Equal(rules[:3], mine) {
		t.Fatal(rules[:5])
	}
	// 操作封鎖網域時，自動產生的部分必須保持不變。
	n := len(rules)
	if err := c.SetBlocked(ctx, "cloudflare-dns.com", true); err != nil || len(rules) != n+1 {
		t.Fatal(err, len(rules), n)
	}
	if err := c.SetBlocked(ctx, "cloudflare-dns.com", false); err != nil || len(rules) != n {
		t.Fatal(err, len(rules), n)
	}
	sync(3)
	c.SetForce(false)
	sync(4)
	if !slices.Equal(rules, mine) {
		t.Fatal(rules)
	}
	// 結束標記被人刪掉時，不可連同使用者的規則一起刪除。
	if user, forced := split([]string{"a", markBegin, "b", "c"}); forced != nil || !slices.Equal(user, []string{"a", "b", "c"}) {
		t.Fatal(user, forced)
	}
}

// TestReady 確認 AdGuard Home 無法服務內部裝置時拒絕啟用。
func TestReady(t *testing.T) {
	var body string
	c := newTest(t, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) })
	c.cfg.DNSPort = 53
	for b, ok := range map[string]bool{
		`{"running":true,"dns_port":53,"dns_addresses":["127.0.0.1","10.0.0.1"]}`: true,
		`{"running":true,"dns_port":53,"dns_addresses":["127.0.0.1","::1"]}`:      false,
		`{"running":true,"dns_port":5353,"dns_addresses":["10.0.0.1"]}`:           false,
		`{"running":false,"dns_port":53,"dns_addresses":["10.0.0.1"]}`:            false,
	} {
		if body = b; (c.Ready(context.Background()) == nil) != ok {
			t.Error(b)
		}
	}
}

// TestResolverLists 確認名單會剔除共用位址，並拒絕錯誤的內容。
func TestResolverLists(t *testing.T) {
	var r Resolvers
	if n, err := r.Update([]byte("198.51.100.1 # doh.example\n104.21.16.1 # 共用位址\n17.253.2.113\n"), false); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"<html>\n404\n", "", "2001:db8::1\n", "104.21.16.1\n"} {
		if _, err := r.Update([]byte(bad), false); err == nil {
			t.Errorf("%q 應拒絕", bad)
		}
	}
	if all := r.All(); len(all) != len(builtinResolvers)+1 {
		t.Fatal(len(all))
	}
	if h, err := ParseHosts([]byte("# 註解\nDNS.example.com # x\ndoh.example.org\n")); err != nil || len(h) != 2 || h[0] != "dns.example.com" {
		t.Fatal(h, err)
	}
	for _, bad := range []string{"<!doctype html>\n<title>x</title>\n", "8.8.8.8\n1.1.1.1\n"} {
		if _, err := ParseHosts([]byte(bad)); err == nil {
			t.Errorf("%q 不應當成網域名單", bad)
		}
	}
}
