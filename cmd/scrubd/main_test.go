package main

import (
	"path/filepath"
	"testing"

	"scrubd/internal/config"
)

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
	for _, bad := range []string{"unknown: 1", "scrub: {mode: x}", "bastion: {enabled: true}", "feeds: {ip_lists: [{name: a, url: 'http://x/'}]}",
		"feeds: {rules: {url: 'https://x/'}}", "node: {data_dir: /}", "scrub: {allowlist: [0.0.0.0/0]}"} {
		if _, err := config.Parse([]byte(bad)); err == nil {
			t.Errorf("應該拒絕 %s", bad)
		}
	}
}
