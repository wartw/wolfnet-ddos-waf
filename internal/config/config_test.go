package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnsafe 確認不安全或打錯的設定會被拒絕，並說明是哪一項。
func TestUnsafe(t *testing.T) {
	const key = `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPALJeC7FLASCqjM8gvfv3CvHpjuAnZx9PthKhS0+pdl"`
	rdp := func(web, target string) string {
		return "bastion: {enabled: true, web: " + web + ", users: [{name: a, totp_secret: YXRNXT3WVD4I5HLJN52LBAJPFJL7C3TJ, authorized_keys: [" + key + "]}], targets: [{name: w, protocol: rdp, address: \"10.0.0.1:3389\", " + target + "}]}"
	}
	fp := `cert_fingerprint: "` + strings.TrimSuffix(strings.Repeat("Aa:", 32), ":") + `"`
	for in, want := range map[string]string{
		"scrubs: {}":                      "scrubs",
		"scrub: {allowlist: [0.0.0.0/0]}": "allowlist",
		"scrub: {mode: x}":                "scrub.mode",
		"node: {data_dir: /}":             "data_dir",
		"feeds: {ip_lists: [{name: a, url: \"http://x/\"}]}":                                         "https",
		"dns_filter: {enabled: true, user: u, password_file: /p, url: \"http://10.0.0.9:3000\"}":     "dns_filter.url",
		"dns_filter: {enabled: true, user: u, password_file: /p, url: \"http://localhost.evil:80\"}": "dns_filter.url",
		"app_control: {enabled: true}":                                                               "app_control",
		"scrub: {mode: gateway}\nfirewall: {enabled: false}\ntls_inspect: {enabled: true}":           "tls_inspect",
		"app_control: {url: \"http://x/\"}":                                                          "app_control.url",
		rdp("{enabled: true}", "user: u"):                                                            "cert_fingerprint",
		rdp("{enabled: false}", fp):                                                                  "bastion.web",
		rdp(`{enabled: true, guacd: "10.0.0.9:4822"}`, fp):                                           "guacd",
		rdp("{enabled: true}", fp+", security: rdp"):                                                 "security",
		rdp("{enabled: true}", fp+", password_file: /p"):                                             "password_file",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n應指出 %s，得到：%v", in, want, err)
		}
	}
	c, err := Parse([]byte(rdp("{enabled: true}", fp)))
	if err != nil || c.Bastion.Targets[0].Security != "nla" || !*c.Bastion.RecordKeys || !*c.Bastion.RequireTOTP || !c.Scrub.DryRun {
		t.Fatal("預設值不正確", err)
	}
}

// TestSecretFile 確認其他帳號讀得到的機密檔會被拒絕。
func TestSecretFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	os.WriteFile(p, nil, 0o600)
	if err := CheckSecretFile(p); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o640)
	if CheckSecretFile(p) == nil {
		t.Fatal("權限過寬應拒絕")
	}
}

// TestBackups 確認舊設定檔會自動得到備用來源、可以停用，且備用網址同樣受檢查。
func TestBackups(t *testing.T) {
	const drop = `https://www.spamhaus.org/drop/drop_v4.json`
	c, err := Parse([]byte("firewall: {enabled: true}\nfeeds: {enabled: true, ip_lists: [{name: a, url: \"" + drop + "\"}, {name: b, url: \"" + drop + "\", backups: []}, {name: c, url: \"https://example.com/x\"}]}"))
	if err != nil {
		t.Fatal(err)
	}
	l := c.Feeds.IPLists
	if len(l[0].Backups) != 1 || len(l[1].Backups) != 0 || len(l[2].Backups) != 0 {
		t.Fatal(l)
	}
	if g := c.Feeds.Geo; !*g.Enabled || len(g.Country.Backups) != 1 || len(g.ASN.Backups) != 1 {
		t.Fatalf("%+v", g)
	}
	if c, err = Parse([]byte("feeds: {enabled: false}")); err != nil || *c.Feeds.Geo.Enabled {
		t.Fatal("沒有啟用動態名單時不應下載國家資料", err)
	}
	for _, in := range []string{
		`feeds: {kev: {url: "https://x/", backups: ["http://x/"]}}`,
		`feeds: {kev: {backups: ["https://x/"]}}`,
		`feeds: {geo: {country: {url: "http://x/"}}}`,
		`feeds: {enabled: false, geo: {enabled: true}}`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("應拒絕 %s", in)
		}
	}
}
