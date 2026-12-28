package main

import (
	"os"
	"path/filepath"
	"testing"

	"scrubd/internal/authn"
	"scrubd/internal/config"
)

// initWithPassword 確認安裝光碟的用法：密碼由標準輸入提供，管理介面可對外監聽，過短的密碼會被拒絕。
func initWithPassword(t *testing.T) {
	old, stdin := initOpts, os.Stdin
	defer func() { initOpts, os.Stdin = old, stdin }()
	initOpts.passwordStdin, initOpts.adminListen = true, ":9443"
	for pw, ok := range map[string]bool{"correct horse 電池": true, "short": false} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w.WriteString(pw + "\n")
		w.Close()
		os.Stdin = r
		path := filepath.Join(t.TempDir(), "scrubd.yaml")
		if err := initConfig(path); (err == nil) != ok {
			t.Fatalf("%q：%v", pw, err)
		}
		if !ok {
			continue
		}
		c, err := config.Load(path)
		if err != nil || c.Admin.Listen != ":9443" || !authn.VerifyPassword(c.Admin.Users[0].PasswordHash, pw) {
			t.Fatal("設定檔內容不符", err)
		}
	}
}

// TestInitConfig 確認自動產生的設定檔可直接通過驗證，且預設為觀察模式。
func TestInitConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x", "scrubd.yaml")
	if err := initConfig(path); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil || !c.Scrub.DryRun {
		t.Fatal(err)
	}
	if initConfig(path) == nil {
		t.Fatal("不可覆蓋既有設定")
	}
	initWithPassword(t)
	for _, bad := range []string{"unknown: 1", "scrub: {mode: x}", "bastion: {enabled: true}", "feeds: {ip_lists: [{name: a, url: 'http://x/'}]}",
		"feeds: {rules: {url: 'https://x/'}}", "node: {data_dir: /}", "scrub: {allowlist: [0.0.0.0/0]}"} {
		if _, err := config.Parse([]byte(bad)); err == nil {
			t.Errorf("應該拒絕 %s", bad)
		}
	}
}
