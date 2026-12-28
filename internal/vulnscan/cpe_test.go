package vulnscan

import (
	"strings"
	"testing"
)

// TestCompareVersions 確認各廠牌版本的先後順序。
func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0}, {"1.2", "1.2.0", 0}, {"1.10", "1.9", 1}, {"1.0rc1", "1.0", -1}, {"1.0.2k", "1.0.2", 1}, {"1.0.2b", "1.0.2", 1}, {"1.0.2a", "1.0.2k", -1},
		{"9.3p1", "9.3p2", -1}, {"9.8(4)15", "9.8.4.15", 0}, {"9.8(4)15", "9.8.4.20", -1}, {"4.32.1f", "4.32.1", 1}, {"10.1.6-h3", "10.1.6", 1}, {"10.1.6-h3", "10.1.6-h6", -1},
		{"99999999999999999999999", "9", 1}, {"", "1", -1},
	} {
		sign := func(n int) int { return min(max(n, -1), 1) }
		if got := sign(compareVersions(c.a, c.b)); got != c.want {
			t.Errorf("%s 與 %s：得到 %d，應為 %d", c.a, c.b, got, c.want)
		}
		if got := sign(compareVersions(c.b, c.a)); got != -c.want {
			t.Errorf("%s 與 %s 反向不一致", c.b, c.a)
		}
	}
}

// TestCovers 確認受影響範圍的邊界。
func TestCovers(t *testing.T) {
	for _, c := range []struct {
		prod, version string
		r             Range
		want          bool
	}{
		{pOpenSSH, "8.2p1", Range{To: "9.3", ToEx: true}, true},
		{pOpenSSH, "9.3p1", Range{To: "9.3", ToEx: true}, false},
		{pOpenSSH, "9.3p1", Range{To: "9.3"}, true},
		{pOpenSSH, "9.3p1", Range{Exact: "9.3", Update: "p1"}, true},
		{pOpenSSH, "9.3p2", Range{Exact: "9.3", Update: "p1"}, false},
		{pOpenSSH, "9.3p1", Range{Exact: "9.3", Update: "-"}, false},
		{"fortios", "7.0.5", Range{From: "7.0.0", To: "7.0.7", ToEx: true}, true},
		{"fortios", "7.0.7", Range{From: "7.0.0", To: "7.0.7", ToEx: true}, false},
		{"fortios", "6.4.9", Range{From: "7.0.0", To: "7.0.7", ToEx: true}, false},
		{pIOS, "15.2(7)E3", Range{Exact: "15.2(7)e3"}, true},
		{pIOS, "15.2(7)E3", Range{To: "15.3"}, false},
		{"junos", "20.4R3-S2", Range{Exact: "20.4", Update: "r3-s2"}, true},
		{"nginx", "1.18.0", Range{}, false},
	} {
		if got := c.r.covers(c.prod, c.version); got != c.want {
			t.Errorf("%s %s %+v：得到 %v", c.prod, c.version, c.r, got)
		}
	}
}

// nvd 是測試用的漏洞資料；%s 換成兩種外層格式。
const sample = `{"timestamp":"x","KEY":[
 WRAP{"id":"CVE-2022-40684","vulnStatus":"Analyzed","cisaExploitAdd":"2022-10-11","descriptions":[{"lang":"en","value":"bad\u202e\nthing"}],"metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":5}},{"type":"Primary","cvssData":{"baseScore":9.8}}]},
  "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*","versionStartIncluding":"7.0.0","versionEndExcluding":"7.0.7"}]}]}]}END,
 WRAP{"id":"CVE-2020-0001","vulnStatus":"Rejected","descriptions":[]}END,
 WRAP{"id":"CVE-2020-0002","vulnStatus":"Analyzed","descriptions":[],"configurations":[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]}END]}`

// TestParseNVD 確認兩種來源格式、撤銷、條件式漏洞與截斷的檔案。
func TestParseNVD(t *testing.T) {
	forms := []string{
		strings.NewReplacer("KEY", "vulnerabilities", "WRAP", `{"cve":`, "END", "}").Replace(sample),
		strings.NewReplacer("KEY", "cve_items", "WRAP", "", "END", "").Replace(sample),
	}
	for _, f := range forms {
		m := map[string]*Entry{}
		n, err := parseNVD(strings.NewReader(f), m)
		if err != nil || n != 3 {
			t.Fatal(n, err)
		}
		e := m["CVE-2022-40684"]
		if !e.KEV || e.Score != 9.8 || e.Summary != "bad thing" || e.Affected["fortios"][0].To != "7.0.7" {
			t.Errorf("%+v", e)
		}
		if v, ok := m["CVE-2020-0001"]; v != nil || !ok {
			t.Error("撤銷的漏洞應記為 nil")
		}
		if !m["CVE-2020-0002"].Affected["nginx"][0].Cond {
			t.Error("需要 Windows 的漏洞應標記為有條件")
		}
		if _, err := parseNVD(strings.NewReader(f[:len(f)-20]), map[string]*Entry{}); err == nil {
			t.Error("截斷的檔案必須視為錯誤")
		}
	}
	if _, err := parseNVD(strings.NewReader("<html>"), nil); err == nil {
		t.Error("錯誤頁面必須拒絕")
	}
}
