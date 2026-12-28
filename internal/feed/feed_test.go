package feed

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"scrubd/internal/config"
	"scrubd/internal/core"
)

// TestParseIPList 確認各種名單格式，以及危險內容的處理。
func TestParseIPList(t *testing.T) {
	in := "; Spamhaus\n1.10.16.0/20 ; SBL1\n# x\n5.6.7.8\n10.0.0.0/8\n0.0.0.0/0\n127.0.0.1\n2a06:5280::/29\n" +
		`{"cidr":"1.19.0.0/16","sblid":"SBL2","rir":"apnic"}` + "\n" + `{"type":"metadata","timestamp":1,"records":1}` + "\n"
	ps, err := ParseIPList([]byte(in), 100)
	if err != nil || fmt.Sprint(ps) != "[1.10.16.0/20 5.6.7.8/32 2a06:5280::/29 1.19.0.0/16]" {
		t.Fatal(ps, err)
	}
	for _, x := range []string{"<html>\n<body>錯誤\n</html>", "", "10.0.0.1\n", strings.Repeat("8.8.8.8\n", 101)} {
		if _, err := ParseIPList([]byte(x), 100); err == nil {
			t.Errorf("應該拒絕 %.20q", x)
		}
	}
}

// FuzzParseIPList 確認任何輸入都不會當機，也不會產生過大或保留的網段。
func FuzzParseIPList(f *testing.F) {
	f.Add([]byte("1.2.3.4\n{\"cidr\":\"::/0\"}\n,,\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ps, _ := ParseIPList(b, 1000)
		for _, p := range ps {
			if p.Bits() < 8 || isReserved(p) {
				t.Fatal(p)
			}
		}
	})
}

// rule 產生測試規則。
func rule(id int, body string) Rule {
	return Rule{ID: id, CVE: []string{"CVE-2024-12345"}, Rule: body}
}

// TestBundleRejectsDangerous 確認規則包不能用來執行程式或關閉防護。
func TestBundleRejectsDangerous(t *testing.T) {
	good := `SecRule ARGS "@contains x" "id:1000001,phase:2,deny,status:403,log"`
	for name, r := range map[string]Rule{
		"夾帶第二行":   rule(1000001, good+"\nSecRuleEngine Off"),
		"關閉引擎":    rule(1000001, `SecRule ARGS "x" "id:1000001,phase:1,pass,ctl:ruleEngine=Off"`),
		"執行程式":    rule(1000001, `SecRule ARGS "x" "id:1000001,phase:1,exec:/bin/sh"`),
		"讀檔":      rule(1000001, `SecRule ARGS "@pmFromFile /etc/passwd" "id:1000001,phase:1,deny"`),
		"放行":      rule(1000001, `SecRule REMOTE_ADDR "x" "id:1000001,phase:1,allow,nolog"`),
		"降低靈敏度":   rule(1000001, `SecRule ARGS "x" "id:1000001,phase:1,pass,setvar:tx.a=0"`),
		"編號不符":    rule(1000002, good),
		"編號超出範圍":  rule(949110, strings.ReplaceAll(good, "1000001", "949110")),
		"不是規則":    rule(1000001, "Include /etc/passwd"),
		"CVE 不合法": {ID: 1000001, CVE: []string{"<script>"}, Rule: good},
	} {
		b, _ := json.Marshal(Bundle{Version: 1, Rules: []Rule{r}})
		if _, err := ParseBundle(b); err == nil {
			t.Errorf("應該拒絕：%s", name)
		}
	}
	b, _ := json.Marshal(Bundle{Version: 1, Rules: []Rule{rule(1000001, good)}})
	if _, err := ParseBundle(b); err != nil {
		t.Fatal(err)
	}
}

// TestSignedUpdate 走完整的下載流程：簽章、竄改、降版與快取。
func TestSignedUpdate(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	var body []byte
	var sig string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sig") {
			fmt.Fprint(w, sig)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	set := func(v int64) {
		body, _ = json.Marshal(Bundle{Version: v, Rules: []Rule{}})
		sig = SignBundle(key, body)
	}
	loaded := 0
	m, err := New(config.Feeds{Rules: config.RuleSource{Interval: time.Hour}}, t.TempDir(), nil, core.NewEvents(10), nil, func(*Bundle) error { loaded++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	m.client = newClient(&tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	s := m.add(Source{Name: "rules", Kind: "rules", URL: srv.URL + "/r", Every: time.Hour, Apply: m.applyRules})
	s.sigKey = func(b []byte, sig string) error { return VerifyBundle(pub, b, sig) }
	ctx := context.Background()
	set(5)
	if err := m.refresh(ctx, s); err != nil || m.Bundle().Version != 5 {
		t.Fatal(err)
	}
	set(4)
	if err := m.refresh(ctx, s); err == nil {
		t.Fatal("應拒絕降版")
	}
	set(6)
	body = append(body, ' ')
	if err := m.refresh(ctx, s); err == nil || m.Bundle().Version != 5 {
		t.Fatal("應拒絕被竄改的內容")
	}
	m.bundle = nil
	if at := m.loadCache(ctx, s); at.IsZero() || m.Bundle().Version != 5 || loaded != 2 {
		t.Fatal("快取應可載入", at, loaded)
	}
	if _, err := m.get(ctx, strings.Replace(srv.URL, "https", "http", 1), 10); err == nil {
		t.Log("明文網址由設定驗證拒絕")
	}
}

// TestBackup 確認主要來源失敗或內容錯誤時會改用備用來源，並在恢復後切回。
func TestBackup(t *testing.T) {
	main, backup, hits := "", "備用", 0 // 空字串代表伺服器故障
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := main
		if r.URL.Path == "/b" {
			body = backup
			hits++
		}
		if body == "" {
			http.Error(w, "x", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	got := ""
	setup := func(after time.Duration) (*Manager, *source) {
		m, err := New(config.Feeds{}, dir, nil, core.NewEvents(10), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		m.client = newClient(&tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
		return m, m.add(Source{Name: "x", Kind: "geo", URL: srv.URL + "/a", Backups: []string{srv.URL + "/b"}, Every: 24 * time.Hour, BackupAfter: after, Compress: true,
			Apply: func(_ context.Context, b []byte) (int, error) {
				if string(b) == "壞" {
					return 0, fmt.Errorf("內容錯誤")
				}
				got = string(b)
				return 1, nil
			}})
	}
	ctx := context.Background()
	m, s := setup(72 * time.Hour)
	// 還沒有任何資料：立刻改用備用來源。
	if err := m.refresh(ctx, s); err != nil || got != "備用" || !s.Backup || s.period() != backupRecheck {
		t.Fatal(err, got, s.Status)
	}
	// 重新啟動後仍記得目前用的是備用來源，且快取可以讀回。
	_, s2 := setup(72 * time.Hour)
	if m2, s3 := setup(72 * time.Hour); m2.loadCache(ctx, s3).IsZero() || !s3.Backup || !strings.HasPrefix(got, "\x1f\x8b") || s2.Backup {
		t.Fatal(s3.Status)
	}
	// 主要來源恢復。
	main = "主要"
	if err := m.refresh(ctx, s); err != nil || got != "主要" || s.Backup || !strings.HasSuffix(s.URL, "/a") {
		t.Fatal(err, got, s.Status)
	}
	// 主要來源給出錯誤內容，但現有資料還新：沿用，不碰備用來源。
	main, hits = "壞", 0
	s.Updated = time.Now().Add(-48 * time.Hour)
	if err := m.refresh(ctx, s); err == nil || got != "主要" || hits != 0 || s.Error == "" {
		t.Fatal(err, got, hits)
	}
	// 資料太舊：改用備用來源。
	s.Updated = time.Now().Add(-73 * time.Hour)
	if err := m.refresh(ctx, s); err != nil || got != "備用" || s.Error != "" {
		t.Fatal(err, got)
	}
	// 全部失敗：保留現有內容並回報每個來源的原因。
	main, backup = "", ""
	s.Updated = time.Now().Add(-73 * time.Hour)
	if err := m.refresh(ctx, s); err == nil || strings.Count(err.Error(), "502") != 2 || got != "備用" {
		t.Fatal(err, got)
	}
}
