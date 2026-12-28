package geo

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"scrubd/internal/policy"
)

// small 讓測試可以使用少量資料。
func small(t testing.TB) {
	rows, countries := minRows, minCountries
	minRows, minCountries = 1, 1
	t.Cleanup(func() { minRows, minCountries = rows, countries })
}

const (
	countryCSV = "1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n1.0.4.0,1.0.4.9,CN\n10.0.0.0,10.255.255.255,CN\n9.0.0.0,11.0.0.0,CN\n1.1.1.0,1.1.1.255,ZZ\n2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n"
	asnCSV     = "1.0.0.0,1.0.0.255,13335,\"Cloudflare, Inc.\"\n1.0.5.0,1.0.5.255,3462,HiNet\n2400:cb00::,2400:cb00:ffff:ffff:ffff:ffff:ffff:ffff,13335,\"Cloudflare, Inc.\"\n"
	tsv        = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET \"x\n1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n2001:200::\t2001:200:ffff:ffff:ffff:ffff:ffff:ffff\t2500\tJP\tWIDE-BB\n"
)

// TestRanges 確認展開、合併相鄰範圍、剔除保留位址，以及查詢邊界。
func TestRanges(t *testing.T) {
	small(t)
	d := New()
	if _, err := d.UpdateCountry([]byte(countryCSV)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateASN([]byte(asnCSV)); err != nil {
		t.Fatal(err)
	}
	g := policy.Geo{Countries: []string{"CN"}, ASNs: []uint32{3462}}
	extra := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("1.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	if s := fmt.Sprint(d.Ranges(g, false, extra)); s != "[{1.0.1.0 1.0.4.9} {1.0.5.0 1.0.5.255} {192.0.2.0 192.0.2.255}]" {
		t.Fatal(s)
	}
	if s := fmt.Sprint(d.Ranges(policy.Geo{Countries: []string{"JP"}}, true, extra)); s != "[{2001:200:: 2001:200:ffff:ffff:ffff:ffff:ffff:ffff} {2001:db8:: 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff}]" {
		t.Fatal(s)
	}
	for ip, want := range map[string]Info{
		"1.0.0.255": {"AU", 13335, "Cloudflare, Inc."}, "1.0.1.0": {"CN", 0, ""}, "1.0.4.10": {}, "0.0.0.0": {}, "255.255.255.255": {}, "10.0.0.1": {},
		"::ffff:1.0.0.1": {"AU", 13335, "Cloudflare, Inc."}, "2001:200::1": {"JP", 0, ""}, "2001:201::": {}, "::": {}, "2400:cb00::1": {"", 13335, "Cloudflare, Inc."},
	} {
		if got := d.Lookup(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s：%+v", ip, got)
		}
	}
	if r := d.SearchASN("AS13335", 5); len(r) != 1 || r[0].V4 != 1 || r[0].V6 != 1 {
		t.Fatal(r)
	}
	if r := d.SearchASN("cloud", 5); len(r) != 1 {
		t.Fatal(r)
	}
}

// TestBackupFormat 確認備用來源的格式（gzip 的 TSV）能用在國家與 ASN。
func TestBackupFormat(t *testing.T) {
	small(t)
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write([]byte(tsv))
	w.Close()
	d := New()
	if n, err := d.UpdateCountry(z.Bytes()); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := d.UpdateASN(z.Bytes()); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	if i := d.Lookup(netip.MustParseAddr("1.0.0.1")); i != (Info{"US", 13335, "CLOUDFLARENET \"x"}) {
		t.Fatalf("%+v", i)
	}
	if _, err := d.UpdateCountry(z.Bytes()[:z.Len()-12]); err == nil {
		t.Fatal("不完整的壓縮檔應拒絕")
	}
}

// TestRejects 確認錯誤頁面與不完整的資料會被拒絕，且保留原資料。
func TestRejects(t *testing.T) {
	d := New()
	t.Run("初始資料", func(t *testing.T) {
		small(t)
		if _, err := d.UpdateCountry([]byte(countryCSV)); err != nil {
			t.Fatal(err)
		}
	})
	for _, s := range []string{"", "<html>\n<body>錯誤\n", countryCSV, strings.Repeat("1.0.0.0,1.0.0.255,AU\n", 60000), "1.0.0.9,1.0.0.1,AU\n"} {
		if _, err := d.UpdateCountry([]byte(s)); err == nil {
			t.Errorf("應拒絕 %.20q", s)
		}
	}
	if d.Lookup(netip.MustParseAddr("1.0.0.1")).Country != "AU" {
		t.Fatal("被拒絕時應保留原資料")
	}
}

// FuzzUpdate 確認任何內容都不會當機，且結果排序、不重疊、不含保留位址。
func FuzzUpdate(f *testing.F) {
	small(f)
	f.Add([]byte(countryCSV))
	f.Add([]byte(asnCSV))
	f.Add([]byte(tsv))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := New()
		d.UpdateASN(b)
		d.UpdateCountry(b)
		var g policy.Geo
		for _, c := range d.Countries() {
			g.Countries = append(g.Countries, c.Code)
		}
		for _, v6 := range []bool{false, true} {
			rs := d.Ranges(g, v6, nil)
			for i, r := range rs {
				if r.To.Less(r.From) || r.From.Is6() != v6 || (i > 0 && !rs[i-1].To.Less(r.From)) || reserved(r.From, r.To) {
					t.Fatal(rs)
				}
			}
		}
	})
}

// TestRealData 以實際下載的檔案驗證；設定 SCRUBD_GEO_DATA 為存放檔案的目錄才會執行。
func TestRealData(t *testing.T) {
	dir := os.Getenv("SCRUBD_GEO_DATA")
	if dir == "" {
		t.Skip("未設定 SCRUBD_GEO_DATA")
	}
	d := New()
	for f, update := range map[string]func([]byte) (int, error){"user-country.csv": d.UpdateCountry, "origin-asn.csv": d.UpdateASN} {
		b, err := os.ReadFile(dir + "/" + f)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		n, err := update(b)
		t.Logf("%s：%d 筆，%v，%v", f, n, time.Since(at), err)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"US", "CN", "TW", "RU"} {
		g := policy.Geo{Countries: []string{c}}
		t.Logf("%s：IPv4 %d 段，IPv6 %d 段", c, len(d.Ranges(g, false, nil)), len(d.Ranges(g, true, nil)))
	}
	if i := d.Lookup(netip.MustParseAddr("8.8.8.8")); i.Country != "US" || i.ASN != 15169 {
		t.Fatalf("%+v", i)
	}
	t.Logf("%+v %+v", d.Lookup(netip.MustParseAddr("168.95.1.1")), d.ASNs([]uint32{3462}))
}
