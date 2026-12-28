package analysis

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"strings"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

//go:embed report.html
var page string

// levelName 是各等級的名稱與符號；同時使用文字與符號，黑白列印也能分辨。
var levelName = map[string]string{Critical: "◆ 緊急", High: "▲ 高", Medium: "● 中", Low: "○ 低", Info: "ⓘ 提示", OK: "✓ 正常"}

// moduleName 是各模組的名稱，與管理介面一致。
var moduleName = map[string]string{"main": "系統", "scrub": "流量偵測", "engine": "清洗引擎", "guard": "封鎖管理", "policy": "防火牆", "feed": "動態名單", "web": "網站過濾",
	"acme": "自動憑證", "cert": "上傳憑證", "bastion": "堡壘機", "admin": "管理介面", "admin-login": "登入限制", "suricata": "封包規則", "dns": "DNS 過濾", "app": "應用程式控制", "inspect": "SSL 解密", "syslog": "Syslog"}

var regions = display.Regions(language.TraditionalChinese)

// country 把國家代碼轉成中文名稱。
func country(code string) string {
	if r, err := language.ParseRegion(code); err == nil {
		if n := regions.Name(r); n != "" {
			return n
		}
	}
	return code
}

// tmpl 是 HTML 報表。所有內容都由 html/template 依位置跳脫，日誌中的攻擊字串不會被執行。
var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"level": func(l string) string { return levelName[l] }, "kinds": kindsText, "kind": kindName, "country": country, "comma": comma, "volume": volume, "rate": rate, "number": number,
	"when": func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }, "percent": func(v float64) string { return fmt.Sprintf("%.0f%%", math.Floor(v*100)) },
	"module": func(m string) string {
		if n := moduleName[m]; n != "" {
			return n
		}
		return m
	},
	"source": func(l Login) string {
		if !l.Source.IsValid() {
			return ""
		}
		return show(l.Source)
	},
	"where": func(l Login) string { return l.where() },
}).Parse(page))

// period 描述報表涵蓋的期間；結束時間不含在內，因此顯示前一刻的日期。
func (r *Report) period() string {
	from, last := r.From.Local().Format("2006-01-02"), r.To.Add(-time.Second).Local().Format("2006-01-02")
	if from == last {
		return from
	}
	return from + " 至 " + last
}

// change 比較本期與前一期，回傳例如「較前期 +20%」。
func change(now, was float64) string {
	switch {
	case was == 0 && now == 0:
		return "與前期相同"
	case was == 0:
		return "前期為 0"
	}
	d := (now - was) / was * 100
	if math.Abs(d) < 0.5 {
		return "與前期相同"
	}
	return fmt.Sprintf("較前期 %+.0f%%", d)
}

// card 是摘要上的一個數字。
type card struct{ Name, Value, Note string }

// cards 整理摘要數字。
func (r *Report) cards() []card {
	t, p := r.Totals, r.Previous
	diff := func(now, was float64) string {
		if p == nil {
			return ""
		}
		return change(now, was)
	}
	var b Totals
	if p != nil {
		b = *p
	}
	return []card{
		{"攻擊事件", comma(t.Attacks), diff(float64(t.Attacks), float64(b.Attacks))},
		{"攻擊來源", comma(t.Sources), diff(float64(t.Sources), float64(b.Sources))},
		{"封鎖次數", comma(t.Bans), diff(float64(t.Bans), float64(b.Bans))},
		{"入向流量", volume(t.Traffic.InBytes), diff(t.Traffic.InBytes, b.Traffic.InBytes)},
		{"丟棄流量", volume(t.Traffic.DropBytes), diff(t.Traffic.DropBytes, b.Traffic.DropBytes)},
		{"尖峰流量", rate(t.Traffic.PeakInBPS), diff(t.Traffic.PeakInBPS, b.Traffic.PeakInBPS)},
	}
}

// 圖表的尺寸。
const (
	chartW, chartH                     = 720.0, 190.0
	chartL, chartR, chartT, chartFloor = 64.0, 8.0, 10.0, 166.0
)

// label 是座標軸上的文字。
type label struct {
	Pos  float64
	Text string
}

// bar 是長條圖的一條。
type bar struct {
	X, W float64
	D    string
}

// graph 是一張圖的繪製資料。
type graph struct {
	Lines []string // 折線的路徑
	Bars  []bar
	Y, X  []label
}

// scale 找出略大於 v 的整齊刻度。
func scale(v float64) float64 {
	m := math.Pow(10, math.Floor(math.Log10(max(v, 1))))
	for _, k := range []float64{1, 2, 4, 5, 10} {
		if k*m >= v {
			return k * m
		}
	}
	return v
}

// axes 建立座標軸文字，並回傳把數值換算成高度的函式。
func (r *Report) axes(top float64, unit func(float64) string) (graph, func(float64) float64) {
	y := func(v float64) float64 { return round(chartT + (1-v/top)*(chartFloor-chartT)) }
	var g graph
	for _, k := range []float64{0, 0.5, 1} {
		g.Y = append(g.Y, label{y(top * k), unit(top * k)})
	}
	layout := "15:04"
	if r.Step == "day" || len(r.Series) > 24 {
		layout = "01/02"
	}
	n := len(r.Series)
	step := max(1, int(math.Ceil(float64(n)/8)))
	for i := 0; i < n; i += step {
		g.X = append(g.X, label{round(r.x(i)), r.Series[i].Time.Local().Format(layout)})
	}
	return g, y
}

// x 是第 i 個時段中央的水平位置。
func (r *Report) x(i int) float64 {
	return chartL + (float64(i)+0.5)*(chartW-chartL-chartR)/float64(len(r.Series))
}

// round 保留一位小數，縮小檔案。
func round(v float64) float64 { return math.Round(v*10) / 10 }

// traffic 繪製入向與丟棄流量；沒有資料的時段會斷開，不畫成零。
func (r *Report) traffic() graph {
	top := 0.0
	for _, p := range r.Series {
		top = max(top, p.InBPS, p.DropBPS)
	}
	g, y := r.axes(scale(top), rate)
	for _, get := range []func(Point) float64{func(p Point) float64 { return p.InBPS }, func(p Point) float64 { return p.DropBPS }} {
		var d strings.Builder
		pen := false
		for i, p := range r.Series {
			if p.Seconds == 0 {
				pen = false
				continue
			}
			cmd := "L"
			if !pen {
				cmd = "M"
				if i+1 == len(r.Series) || r.Series[i+1].Seconds == 0 { // 前後都沒有資料時畫成一個點
					fmt.Fprintf(&d, "M%.1f %.1fh0.1", r.x(i), y(get(p)))
				}
			}
			fmt.Fprintf(&d, "%s%.1f %.1f", cmd, r.x(i), y(get(p)))
			pen = true
		}
		g.Lines = append(g.Lines, d.String())
	}
	return g
}

// attacks 繪製攻擊事件數。
func (r *Report) attacks() graph {
	top := 0
	for _, p := range r.Series {
		top = max(top, p.Attacks)
	}
	g, y := r.axes(max(2, scale(float64(top))), number)
	w := min(24, max(1, (chartW-chartL-chartR)/float64(len(r.Series))-2))
	for i, p := range r.Series {
		if p.Attacks == 0 {
			continue
		}
		x, t := r.x(i)-w/2, min(y(float64(p.Attacks)), chartFloor-1)
		c := min(4, w/2, chartFloor-t) // 只有數值端是圓角
		g.Bars = append(g.Bars, bar{X: x, W: w, D: fmt.Sprintf("M%.1f %.1fV%.1fQ%.1f %.1f %.1f %.1fH%.1fQ%.1f %.1f %.1f %.1fV%.1fZ",
			x, chartFloor, t+c, x, t, x+c, t, x+w-c, x+w, t, x+w, t+c, chartFloor)})
	}
	return g
}

// HTML 產生可單獨開啟、也適合列印成 PDF 的報表，不載入任何外部資源。
func (r *Report) HTML() ([]byte, error) {
	var b bytes.Buffer
	err := tmpl.Execute(&b, map[string]any{"R": r, "Period": r.period(), "Cards": r.cards(), "Traffic": r.traffic(), "Attacks": r.attacks()})
	return b.Bytes(), err
}

// JSON 產生完整資料，供其他系統匯入。
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// cell 避免試算表把攻擊者送來的內容當成公式執行。
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n|", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSV 產生攻擊來源清單，可直接用 Excel 開啟。
func (r *Report) CSV() ([]byte, error) {
	b := bytes.NewBufferString("\ufeff") // 讓 Excel 以 UTF-8 讀取
	w := csv.NewWriter(b)
	err := w.Write([]string{"來源", "國家", "ASN", "業者", "攻擊事件", "當下擋下", "封鎖次數", "類型", "第一次出現", "最後出現"})
	for _, s := range r.Sources {
		asn, place := "", ""
		if s.ASN != 0 {
			asn = fmt.Sprintf("AS%d", s.ASN)
		}
		if s.Country != "" {
			place = country(s.Country)
		}
		err = errors.Join(err, w.Write([]string{s.Prefix, place, asn, cell(s.ASName), fmt.Sprint(s.Total), fmt.Sprint(s.Blocked), fmt.Sprint(s.Bans),
			cell(kindsText(s.Kinds)), s.First.Local().Format("2006-01-02 15:04:05"), s.Last.Local().Format("2006-01-02 15:04:05")}))
	}
	w.Flush()
	return b.Bytes(), errors.Join(err, w.Error())
}
