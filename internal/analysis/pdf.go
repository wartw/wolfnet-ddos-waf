package analysis

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/signintech/gopdf"
)

// fontData 是 Noto Sans TC（SIL OFL 1.1）的標準粗細，移除排版特性後壓縮。
// PDF 只會嵌入用到的字，因此在沒有中文字型的裝置上也能正確顯示。
//
//go:embed font.ttf.gz
var fontData []byte

// pdfMu 限制同時只產生一份 PDF；字型解壓縮後約 7 MB，避免大量下載要求耗盡記憶體。
var pdfMu sync.Mutex

// A4 的版面，單位為點。
const (
	pageW, pageH = 595.28, 841.89
	marginX      = 42.0
	bodyTop      = 44.0
	bodyEnd      = pageH - 50
	bodyW        = pageW - 2*marginX
	maxLines     = 6 // 表格單一欄位的行數上限
)

// rgb 是顏色。
type rgb struct{ r, g, b uint8 }

var (
	ink      = rgb{25, 25, 25}
	dim      = rgb{95, 99, 104}
	line     = rgb{223, 226, 229}
	soft     = rgb{245, 246, 248}
	seriesIn = rgb{37, 125, 224}
	seriesNo = rgb{244, 114, 48}
	levelRGB = map[string]rgb{Critical: {179, 38, 30}, High: {179, 38, 30}, Medium: {178, 106, 0}}
)

// column 是表格的一欄；Width 為占整體寬度的比例。
type column struct {
	Name  string
	Width float64
	Right bool // 靠右對齊，用於數字
}

// writer 由上而下排版，空間不足時自動換頁。錯誤會累積，最後一次回報。
type writer struct {
	doc    gopdf.GoPdf
	y      float64
	size   float64
	widths map[rune]float64 // 每個字在 1 點大小時的寬度
	err    error
}

// check 記下第一個錯誤。
func (w *writer) check(err error) {
	if w.err == nil {
		w.err = err
	}
}

// font 切換字級。
func (w *writer) font(size float64) {
	if w.size != size {
		w.size = size
		w.check(w.doc.SetFont("noto", "", size))
	}
}

// width 計算文字寬度。
func (w *writer) width(s string, size float64) (sum float64) {
	for _, r := range s {
		v, ok := w.widths[r]
		if !ok {
			w.font(100)
			n, err := w.doc.MeasureTextWidth(string(r))
			w.check(err)
			v = n / 100
			w.widths[r] = v
		}
		sum += v * size
	}
	return sum
}

// wrap 依寬度換行：英數字盡量不拆開，中文可在任意位置換行，過長的字串強制拆開。
func (w *writer) wrap(s string, size, width float64) []string {
	var out []string
	s = printable(s)
	start, space, used := 0, -1, 0.0 // 本行開頭、最後一個可換行處、已用寬度
	var prev rune
	for i, r := range s {
		if i > start && breakable(prev, r) {
			space = i
		}
		n := w.width(string(r), size)
		if used+n > width && i > start {
			end := i
			if space > start {
				end = space
			}
			out = append(out, strings.TrimSpace(s[start:end]))
			start, space = end, -1
			used = w.width(s[start:i], size)
		}
		used += n
		prev = r
	}
	return append(out, strings.TrimSpace(s[start:]))
}

// breakable 判斷兩個字之間能不能換行；標點不放在行首。
func breakable(a, b rune) bool {
	if strings.ContainsRune("，。、；：！？）」』》%)]}.,;:!?", b) || strings.ContainsRune("（「『《([{", a) {
		return false
	}
	return a == ' ' || a == '/' || a == ',' || a == '-' || a > 0x2e7f || b > 0x2e7f
}

// printable 移除控制字元，避免日誌中的內容影響版面。
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
}

// text 在指定位置寫一行字；y 是該行的上緣。
func (w *writer) text(x, y, size float64, c rgb, s string) {
	if s = printable(s); s == "" {
		return
	}
	w.font(size)
	w.doc.SetTextColor(c.r, c.g, c.b)
	w.doc.SetXY(x, y+size*1.05)
	w.check(w.doc.Text(s))
}

// right 寫一行靠右對齊的字。
func (w *writer) right(x, y, size float64, c rgb, s string) {
	w.text(x-w.width(printable(s), size), y, size, c, s)
}

// rect 畫一個填滿的矩形。
func (w *writer) rect(x, y, width, height float64, c rgb) {
	w.doc.SetFillColor(c.r, c.g, c.b)
	w.doc.RectFromUpperLeftWithStyle(x, y, width, height, "F")
}

// stroke 畫一條線。
func (w *writer) stroke(x1, y1, x2, y2, thick float64, c rgb) {
	w.doc.SetStrokeColor(c.r, c.g, c.b)
	w.doc.SetLineWidth(thick)
	w.doc.Line(x1, y1, x2, y2)
}

// need 確保本頁還有 h 的高度，不夠就換頁；回傳是否換頁。
func (w *writer) need(h float64) bool {
	if w.y+h <= bodyEnd {
		return false
	}
	w.doc.AddPage()
	w.y = bodyTop
	return true
}

// paragraph 寫一段會自動換行的文字。
func (w *writer) paragraph(x, width, size float64, c rgb, s string) {
	for _, l := range w.wrap(s, size, width) {
		w.need(size * 1.55)
		w.text(x, w.y, size, c, l)
		w.y += size * 1.55
	}
}

// heading 寫章節標題，並保留 keep 的高度，避免標題獨自留在頁尾。
func (w *writer) heading(s string, keep float64) {
	w.y += 14
	w.need(24 + keep)
	w.text(marginX, w.y, 13, ink, s)
	w.y += 19
	w.stroke(marginX, w.y, marginX+bodyW, w.y, 0.7, line)
	w.y += 7
}

// table 寫一張表格；跨頁時重複表頭。
func (w *writer) table(title string, cols []column, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	const size, pad, step = 8.5, 5.0, 12.5
	w.heading(title, 50)
	header := func() {
		w.rect(marginX, w.y, bodyW, 17, soft)
		x := marginX
		for _, c := range cols {
			if c.Right {
				w.right(x+c.Width*bodyW-pad, w.y+3.5, size, dim, c.Name)
			} else {
				w.text(x+pad, w.y+3.5, size, dim, c.Name)
			}
			x += c.Width * bodyW
		}
		w.y += 17
	}
	header()
	for _, row := range rows {
		cells, n := make([][]string, len(cols)), 1
		for i, c := range cols {
			ls := w.wrap(row[i], size, c.Width*bodyW-2*pad)
			if len(ls) > maxLines {
				ls = append(ls[:maxLines-1:maxLines-1], "…")
			}
			cells[i], n = ls, max(n, len(ls))
		}
		h := float64(n)*step + 6
		if w.need(h) {
			header()
		}
		x := marginX
		for i, c := range cols {
			for j, l := range cells[i] {
				if y := w.y + 3 + float64(j)*step; c.Right {
					w.right(x+c.Width*bodyW-pad, y, size, ink, l)
				} else {
					w.text(x+pad, y, size, ink, l)
				}
			}
			x += c.Width * bodyW
		}
		w.y += h
		w.stroke(marginX, w.y, marginX+bodyW, w.y, 0.4, line)
	}
}

// chart 畫座標軸，再由 draw 畫資料；座標沿用 HTML 報表的 720 × 190，等比例縮小。
func (w *writer) chart(title, note string, legend bool, g graph, draw func(at func(x, y float64) (float64, float64), k float64)) {
	const k = bodyW / chartW
	w.heading(title, chartH*k+20)
	x := marginX
	if legend {
		for _, s := range []struct {
			c    rgb
			name string
		}{{seriesIn, "入向流量"}, {seriesNo, "已丟棄"}} {
			w.rect(x, w.y+5, 11, 2.5, s.c)
			w.text(x+15, w.y, 8.5, dim, s.name)
			x += 25 + w.width(s.name, 8.5)
		}
	}
	w.text(x, w.y, 8.5, dim, note)
	w.y += 15
	top := w.y
	at := func(x, y float64) (float64, float64) { return marginX + x*k, top + y*k }
	for i, l := range g.Y {
		x1, y := at(chartL, l.Pos)
		x2, _ := at(chartW-chartR, l.Pos)
		c := line
		if i == 0 {
			c = dim
		}
		w.stroke(x1, y, x2, y, 0.5, c)
		w.right(x1-5, y-5, 8, dim, l.Text)
	}
	for _, l := range g.X {
		x, y := at(l.Pos, chartFloor)
		w.text(x-w.width(l.Text, 8)/2, y+4, 8, dim, l.Text)
	}
	draw(at, k)
	w.y = top + chartH*k
}

// summary 用幾句話說明整體狀況，給不看細節的人閱讀。
func (r *Report) summary() string {
	t := r.Totals
	var b strings.Builder
	if t.Attacks == 0 {
		b.WriteString("這段期間沒有偵測到攻擊事件。")
	} else {
		fmt.Fprintf(&b, "這段期間共偵測到 %s 次攻擊事件，來自 %s 個來源，系統封鎖了 %s 次。", comma(t.Attacks), comma(t.Sources), comma(t.Bans))
	}
	if r.Previous != nil {
		fmt.Fprintf(&b, "攻擊事件%s。", change(float64(t.Attacks), float64(r.Previous.Attacks)))
	}
	var urgent []string
	for _, f := range r.Findings {
		if (f.Level == Critical || f.Level == High) && len(urgent) < 3 {
			urgent = append(urgent, f.Title)
		}
	}
	if len(urgent) > 0 {
		fmt.Fprintf(&b, "請優先處理：%s。", strings.Join(urgent, "；"))
	} else {
		b.WriteString("沒有需要立即處理的高風險狀況。")
	}
	if r.DryRun {
		b.WriteString("系統處於觀察模式，自動封鎖沒有生效。")
	}
	return b.String()
}

// PDF 產生可直接列印或寄送的資安報告。內容與 HTML 相同，另外加上摘要。
func (r *Report) PDF() ([]byte, error) {
	pdfMu.Lock()
	defer pdfMu.Unlock()
	z, err := gzip.NewReader(bytes.NewReader(fontData))
	if err != nil {
		return nil, err
	}
	font, err := io.ReadAll(z)
	if err != nil {
		return nil, err
	}
	w := &writer{widths: map[rune]float64{}, y: bodyTop}
	w.doc.Start(gopdf.Config{PageSize: gopdf.Rect{W: pageW, H: pageH}})
	w.doc.SetInfo(gopdf.PdfInfo{Title: printable(r.Node + " 資安報告 " + r.period()), Creator: "scrubd", Producer: "scrubd", CreationDate: r.Created})
	if err := w.doc.AddTTFFontDataWithOption("noto", font, gopdf.TtfOption{ // 字型沒有的字以方框表示
		OnGlyphNotFoundSubstitute: func(rune) rune { return '□' }}); err != nil {
		return nil, err
	}
	w.doc.AddPage()
	r.overview(w)
	r.charts(w)
	r.tables(w)
	w.y += 16
	w.paragraph(marginX, bodyW, 8.5, dim, "由 scrubd "+r.Version+" 依固定規則自動分析產生，請搭配原始日誌判讀。報告包含位址與帳號等內部資訊，請妥善保管。")
	r.footers(w)
	if w.err != nil {
		return nil, w.err
	}
	var b bytes.Buffer
	if _, err := w.doc.WriteTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// overview 寫標題、摘要、統計數字與分析結果。
func (r *Report) overview(w *writer) {
	when := func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }
	c, ok := levelRGB[r.Level]
	if !ok {
		c = seriesIn
	}
	w.rect(marginX, w.y, bodyW, 3, c)
	w.y += 14
	w.text(marginX, w.y, 24, ink, "資安報告")
	w.right(marginX+bodyW, w.y+2, 15, c, "整體風險 "+levelName[r.Level])
	w.y += 38
	w.paragraph(marginX, bodyW, 12, ink, r.Node+"　"+r.Title+"　"+r.period())
	w.paragraph(marginX, bodyW, 9, dim, fmt.Sprintf("產生時間 %s，資料完整度 %d%%，%d 項需要處理。", when(r.Created), int(r.Coverage*100), r.Count))

	w.heading("摘要", 40)
	w.paragraph(marginX, bodyW, 10.5, ink, r.summary())
	w.y += 8
	const h, gap = 52.0, 6.0
	cw := (bodyW - 2*gap) / 3
	w.need(2*h + gap)
	for i, k := range r.cards() {
		x, y := marginX+float64(i%3)*(cw+gap), w.y+float64(i/3)*(h+gap)
		w.rect(x, y, cw, h, soft)
		w.text(x+9, y+6, 8.5, dim, k.Name)
		w.text(x+9, y+18, 15, ink, k.Value)
		w.text(x+9, y+37, 8, dim, k.Note)
	}
	w.y += 2*h + gap

	w.heading("分析結果與建議", 60)
	if len(r.Findings) == 0 {
		w.paragraph(marginX, bodyW, 10, ink, "這段期間沒有發現需要處理的狀況。")
	}
	for _, f := range r.Findings {
		c, ok := levelRGB[f.Level]
		if !ok {
			c = dim
		}
		w.need(62) // 標題至少與說明在同一頁
		label := levelName[f.Level]
		w.text(marginX, w.y, 11, c, label)
		x := marginX + w.width(label, 11) + 8
		w.paragraph(x, marginX+bodyW-x, 11, ink, f.Title)
		w.y += 1
		w.paragraph(marginX+12, bodyW-12, 9.5, ink, f.Detail)
		for _, s := range f.Items {
			w.need(15)
			w.text(marginX+16, w.y, 9, dim, "·")
			w.paragraph(marginX+24, bodyW-24, 9, ink, s)
		}
		w.paragraph(marginX+12, bodyW-12, 9.5, ink, "建議："+f.Advice)
		w.y += 5
		w.stroke(marginX, w.y, marginX+bodyW, w.y, 0.4, line)
		w.y += 7
	}
}

// charts 畫流量與攻擊事件的趨勢。
func (r *Report) charts(w *writer) {
	if len(r.Series) == 0 {
		return
	}
	unit := "每小時"
	if r.Step == "day" {
		unit = "每日"
	}
	top, most := 0.0, 0
	for _, p := range r.Series {
		top, most = max(top, p.InBPS, p.DropBPS), max(most, p.Attacks)
	}
	g, y := r.axes(scale(top), rate)
	w.chart("流量趨勢", unit+"平均", true, g, func(at func(x, y float64) (float64, float64), _ float64) {
		for _, s := range []struct {
			c   rgb
			get func(Point) float64
		}{{seriesIn, func(p Point) float64 { return p.InBPS }}, {seriesNo, func(p Point) float64 { return p.DropBPS }}} {
			for i, p := range r.Series {
				if p.Seconds == 0 { // 沒有資料的時段斷開，不畫成零
					continue
				}
				x1, y1 := at(r.x(i), y(s.get(p)))
				if i+1 < len(r.Series) && r.Series[i+1].Seconds > 0 {
					x2, y2 := at(r.x(i+1), y(s.get(r.Series[i+1])))
					w.stroke(x1, y1, x2, y2, 1.4, s.c)
				} else if i == 0 || r.Series[i-1].Seconds == 0 { // 前後都沒有資料時畫成一個點
					w.rect(x1-1, y1-1, 2, 2, s.c)
				}
			}
		}
	})
	g, y = r.axes(max(2, scale(float64(most))), number)
	w.chart("攻擊事件趨勢", unit+"的攻擊事件數", false, g, func(at func(x, y float64) (float64, float64), k float64) {
		bw := min(24, max(1, (chartW-chartL-chartR)/float64(len(r.Series))-2))
		for i, p := range r.Series {
			if p.Attacks > 0 {
				t := min(y(float64(p.Attacks)), chartFloor-1)
				x, yy := at(r.x(i)-bw/2, t)
				w.rect(x, yy, bw*k, (chartFloor-t)*k, seriesIn)
			}
		}
	})
}

// tables 寫各項明細，順序與 HTML 報表相同。
func (r *Report) tables(w *writer) {
	when := func(t time.Time) string { return t.Local().Format("01-02 15:04") }
	if len(r.Kinds) > 0 {
		w.heading("事件類型", 20)
		w.paragraph(marginX, bodyW, 9.5, ink, kindsText(r.Kinds))
	}
	var rows [][]string
	flush := func(title string, cols ...column) {
		w.table(title, cols, rows)
		rows = nil
	}
	for _, s := range r.Sources {
		place := ""
		if s.Country != "" {
			place = country(s.Country)
		}
		if s.ASN != 0 {
			place += fmt.Sprintf(" AS%d %s", s.ASN, s.ASName)
		}
		rows = append(rows, []string{s.Prefix, place, kindsText(s.Kinds), comma(s.Total), comma(s.Bans), when(s.Last)})
	}
	title := fmt.Sprintf("攻擊來源（前 %d 名）", len(rows))
	if r.Trimmed {
		title += "，來源過多，次數可能偏低"
	}
	flush(title, column{"來源", .19, false}, column{"國家與 ASN", .22, false}, column{"類型", .3, false}, column{"事件", .08, true}, column{"封鎖", .07, true}, column{"最後出現", .14, false})
	for _, c := range r.Country {
		rows = append(rows, []string{country(c.Name), comma(c.Extra), comma(c.Count)})
	}
	flush("攻擊來源國家", column{"國家", .6, false}, column{"來源", .2, true}, column{"事件", .2, true})
	for _, c := range r.ASNs {
		rows = append(rows, []string{c.Name, comma(c.Extra), comma(c.Count)})
	}
	flush("攻擊來源 ASN", column{"業者", .6, false}, column{"來源", .2, true}, column{"事件", .2, true})
	for _, x := range r.Rules {
		rows = append(rows, []string{kindName(x.Kind), x.ID + " " + x.Name, comma(x.Count), comma(x.Blocked)})
	}
	flush("觸發的規則", column{"類型", .24, false}, column{"規則", .5, false}, column{"次數", .12, true}, column{"當下擋下", .14, true})
	for _, x := range r.Targets {
		rows = append(rows, []string{x.Name, comma(x.Count), comma(x.Blocked)})
	}
	flush("受攻擊的對象", column{"對象", .7, false}, column{"次數", .14, true}, column{"當下擋下", .16, true})
	for _, l := range r.Logins {
		from := ""
		if l.Source.IsValid() {
			from = show(l.Source)
		}
		rows = append(rows, []string{l.User, l.where(), from, comma(l.Count), when(l.Last)})
	}
	flush("成功登入", column{"帳號", .24, false}, column{"位置", .24, false}, column{"來源", .26, false}, column{"次數", .1, true}, column{"最後一次", .16, false})
	for _, n := range r.Notes {
		rows = append(rows, []string{when(n.Last), n.Host, n.Name, n.Text, comma(n.Count)})
	}
	flush("AD 重要事件", column{"最後一次", .14, false}, column{"主機", .18, false}, column{"事件", .2, false}, column{"內容", .39, false}, column{"次數", .09, true})
	for _, s := range r.Senders {
		rows = append(rows, []string{s.Name, comma(s.Count), comma(s.Errors), when(s.Last)})
	}
	flush("送出日誌的設備", column{"設備", .5, false}, column{"筆數", .17, true}, column{"錯誤", .15, true}, column{"最後一次", .18, false})
	for _, m := range r.Modules {
		name := moduleName[m.Name]
		if name == "" {
			name = m.Name
		}
		rows = append(rows, []string{name, comma(m.Count), comma(m.Extra)})
	}
	flush("系統事件", column{"模組", .6, false}, column{"注意與警示", .2, true}, column{"其中警示", .2, true})
}

// footers 在每一頁加上名稱與頁碼；總頁數要等內容排完才知道。
func (r *Report) footers(w *writer) {
	n := w.doc.GetNumberOfPages()
	name := w.wrap(r.Node+" 資安報告 "+r.period(), 8, bodyW-80)[0]
	for i := 1; i <= n; i++ {
		if err := w.doc.SetPage(i); err != nil {
			w.check(errors.Join(errors.New("寫入頁碼失敗"), err))
			return
		}
		w.size = 0 // 換頁後要重新指定字型
		w.text(marginX, pageH-34, 8, dim, name)
		w.right(marginX+bodyW, pageH-34, 8, dim, fmt.Sprintf("第 %d／%d 頁", i, n))
	}
}
