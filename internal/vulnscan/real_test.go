package vulnscan

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestRealFeed 下載真實資料；設定 SCRUBD_VULN_FEED 為網址樣板時才執行。
func TestRealFeed(t *testing.T) {
	u := os.Getenv("SCRUBD_VULN_FEED")
	if u == "" {
		t.Skip("未設定 SCRUBD_VULN_FEED")
	}
	path := os.Getenv("SCRUBD_VULN_DB")
	if path == "" {
		path = filepath.Join(t.TempDir(), "db.gz")
	}
	d := openDB(path, []string{u}, http.DefaultClient)
	at := time.Now()
	if err := d.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	fi, _ := os.Stat(path)
	t.Logf("%v，%d 筆，存檔 %d KB，記憶體 %d MB", time.Since(at).Round(time.Second), d.Status().Entries, fi.Size()>>10, m.HeapAlloc>>20)
	for _, c := range [][3]string{{"fortios", "7.0.5", "CVE-2022-40684"}, {pOpenSSH, "8.2p1", "CVE-2023-38408"}, {"routeros", "6.40.1", "CVE-2018-14847"}, {"apache", "2.4.49", "CVE-2021-41773"},
		{"tomcat", "9.0.30", "CVE-2020-1938"}, {pIOS, "15.2(5)E", "CVE-2018-0171"}, {"redis", "7.0.0", "CVE-2025-49844"}, {"nginx", "1.18.0", "CVE-2021-23017"}, {"exim", "4.90", "CVE-2019-10149"}} {
		refs := d.Lookup(c[0], c[1])
		hit := false
		for _, r := range refs {
			hit = hit || r.CVE == c[2]
		}
		t.Logf("%s %s：%d 個，含 %s：%v", c[0], c[1], len(refs), c[2], hit)
		if !hit {
			t.Errorf("%s %s 應包含 %s", c[0], c[1], c[2])
		}
	}
	for _, c := range [][2]string{{"fortios", "7.0.7"}, {"apache", "2.4.51"}} {
		for _, r := range d.Lookup(c[0], c[1]) {
			if r.CVE == "CVE-2022-40684" || r.CVE == "CVE-2021-41773" {
				t.Errorf("%s %s 已修補 %s", c[0], c[1], r.CVE)
			}
		}
	}
}
