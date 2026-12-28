package vulnscan

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/therootcompany/xz"

	"scrubd/internal/policy"
)

const (
	firstYear   = 2002      // NVD 把更早的漏洞都放在 2002 年的檔案
	maxPacked   = 200 << 20 // 單一檔案壓縮後的上限
	maxUnpacked = 4 << 30   // 解壓縮後的上限，防止壓縮炸彈；逐筆讀取，不會全部放進記憶體
	xzDict      = 64 << 20  // xz 解壓縮最多可以使用的記憶體
	fullEvery   = 60 * 24 * time.Hour
	modifiedAge = 7 * 24 * time.Hour // NVD 的 modified 檔只含最近 8 天，超過就要重新下載全部
)

// Entry 是一筆漏洞與受影響的版本。
type Entry struct {
	ID       string             `json:"id"`
	Score    float64            `json:"s,omitempty"` // CVSS 分數；0 代表尚未評分
	KEV      bool               `json:"k,omitempty"` // 已知遭到利用
	Summary  string             `json:"d"`
	Affected map[string][]Range `json:"a"` // 以產品代號為鍵
}

// saved 是資料庫的存檔格式。
type saved struct {
	Full    time.Time         `json:"full"`    // 上次下載全部年份的時間
	Updated time.Time         `json:"updated"` // 上次成功更新的時間
	From    string            `json:"from"`    // 資料來源的主機名稱
	Entries map[string]*Entry `json:"entries"`
}

// DB 是本機的漏洞資料庫。比對在本機進行，不會把自家使用的軟體版本送到外部。
type DB struct {
	path   string
	urls   []string // 依序嘗試；{name} 會換成年份或 modified
	client *http.Client
	years  func() []int

	mu     sync.RWMutex
	s      saved
	byProd map[string][]*Entry
	err    string
	busy   string // 更新中的進度；空白代表沒有在更新
}

// DBStatus 是資料庫的狀態。
type DBStatus struct {
	Entries int       `json:"entries"`
	Updated time.Time `json:"updated,omitzero"`
	From    string    `json:"from"`
	Error   string    `json:"error"`
	Busy    string    `json:"busy"`
}

// openDB 載入上次保存的資料庫；沒有或損壞時從空白開始，之後會重新下載。
func openDB(path string, urls []string, client *http.Client) *DB {
	d := &DB{path: path, urls: urls, client: client, years: func() []int {
		var ys []int
		for y := firstYear; y <= time.Now().UTC().Year(); y++ {
			ys = append(ys, y)
		}
		return ys
	}}
	d.install(saved{Entries: map[string]*Entry{}})
	f, err := os.Open(path)
	if err != nil {
		return d
	}
	defer f.Close()
	if z, err := gzip.NewReader(f); err == nil {
		var s saved
		if err := json.NewDecoder(io.LimitReader(z, 1<<30)).Decode(&s); err == nil && s.Entries != nil {
			d.install(s)
		} else {
			d.err = "漏洞資料庫損壞，將重新下載"
		}
	}
	return d
}

// install 換上新的內容並重建索引。
func (d *DB) install(s saved) {
	idx := map[string][]*Entry{}
	for _, e := range s.Entries {
		for p := range e.Affected {
			idx[p] = append(idx[p], e)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.s, d.byProd = s, idx
}

// Status 回傳目前狀態。
func (d *DB) Status() DBStatus {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return DBStatus{Entries: len(d.s.Entries), Updated: d.s.Updated, From: d.s.From, Error: d.err, Busy: d.busy}
}

// note 記錄更新進度。
func (d *DB) note(s string) {
	d.mu.Lock()
	d.busy = s
	d.mu.Unlock()
}

// Lookup 找出影響某產品版本的漏洞。
func (d *DB) Lookup(prod, version string) []Ref {
	if version == "" {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []Ref
	for _, e := range d.byProd[prod] {
		hit, cond := false, true
		for _, r := range e.Affected[prod] {
			if r.covers(prod, version) {
				hit = true
				cond = cond && r.Cond
			}
		}
		if hit {
			out = append(out, Ref{CVE: e.ID, Score: e.Score, KEV: e.KEV, Cond: cond, Summary: e.Summary})
		}
	}
	return out
}

// Update 更新資料庫：平常只下載最近變動的部分，隔太久才重新下載全部年份。
// 任何一個檔案失敗就整次放棄並沿用原本的內容，不會留下缺漏的資料。
func (d *DB) Update(ctx context.Context) (err error) {
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.busy, d.err = "", ""
		if err != nil {
			d.err = err.Error()
		}
	}()
	d.mu.RLock()
	old := d.s
	d.mu.RUnlock()
	now := time.Now()
	next := saved{Full: old.Full, Updated: now, Entries: map[string]*Entry{}}
	var names []string
	if now.Sub(old.Updated) < modifiedAge && now.Sub(old.Full) < fullEvery && len(old.Entries) > 0 {
		names = []string{"modified"}
		for k, e := range old.Entries {
			next.Entries[k] = e
		}
	} else {
		for _, y := range d.years() {
			names = append(names, fmt.Sprint(y))
		}
		next.Full = now
	}
	total := 0
	for i, n := range names {
		d.note(fmt.Sprintf("%d / %d", i+1, len(names)))
		c, from, err := d.fetch(ctx, n, next.Entries)
		if err != nil {
			return fmt.Errorf("漏洞資料 %s：%w", n, err)
		}
		total += c
		next.From = from
		// 解析會產生大量暫時資料；每個檔案之間回收，避免小型設備的記憶體尖峰。
		runtime.GC()
	}
	if len(names) > 1 && total < minPerFile*len(names) {
		return fmt.Errorf("只讀到 %d 筆漏洞，內容疑似不完整", total)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := errors.Join(json.NewEncoder(z).Encode(next), z.Close()); err != nil {
		return err
	}
	if err := policy.WriteFileAtomic(d.path, b.Bytes()); err != nil {
		return err
	}
	d.install(next)
	return nil
}

// minPerFile 是下載全部年份時，平均每個檔案至少應有的漏洞數；測試時調低。
var minPerFile = 1000

// fetch 下載一個檔案並合併到 into，主要來源失敗時改用備用來源。回傳讀到的漏洞總數。
func (d *DB) fetch(ctx context.Context, name string, into map[string]*Entry) (int, string, error) {
	var errs []error
	for _, tmpl := range d.urls {
		addr := strings.ReplaceAll(tmpl, "{name}", name)
		u, err := url.Parse(addr)
		if err != nil {
			return 0, "", err
		}
		part := map[string]*Entry{} // 解析到一半失敗時不可污染結果
		n, err := d.download(ctx, addr, part)
		if err == nil {
			for k, e := range part {
				if e == nil { // 已撤銷，或不再影響我們追蹤的產品
					delete(into, k)
				} else {
					into[k] = e
				}
			}
			return n, u.Host, nil
		}
		if ctx.Err() != nil {
			return 0, "", ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s：%w", u.Host, err))
	}
	return 0, "", errors.Join(errs...)
}

// download 下載並解析一個檔案。內容先存成暫存檔，避免邊下載邊解析時連線逾時。
func (d *DB) download(ctx context.Context, addr string, into map[string]*Entry) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "scrubd")
	resp, err := d.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("伺服器回應 %s", resp.Status)
	}
	f, err := os.CreateTemp(filepath.Dir(d.path), ".nvd-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxPacked+1))
	if err != nil {
		return 0, err
	}
	if n > maxPacked {
		return 0, errors.New("檔案過大")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	var r io.Reader
	head := make([]byte, 2)
	if _, err := f.ReadAt(head, 0); err != nil {
		return 0, err
	}
	if bytes.Equal(head, []byte{0x1f, 0x8b}) {
		r, err = gzip.NewReader(f)
	} else {
		r, err = xz.NewReader(f, xzDict)
	}
	if err != nil {
		return 0, err
	}
	return parseNVD(io.LimitReader(r, maxUnpacked), into)
}

// nvdCVE 是 NVD 一筆漏洞中我們需要的欄位。
type nvdCVE struct {
	ID           string `json:"id"`
	Status       string `json:"vulnStatus"`
	Exploited    string `json:"cisaExploitAdd"`
	Descriptions []struct{ Lang, Value string }
	Metrics      struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	}
	Configurations []struct {
		Operator string
		Nodes    []struct {
			Negate   bool
			CPEMatch []struct {
				Vulnerable bool
				Criteria   string
				StartIncl  string `json:"versionStartIncluding"`
				StartExcl  string `json:"versionStartExcluding"`
				EndIncl    string `json:"versionEndIncluding"`
				EndExcl    string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		}
	}
}

// nvdMetric 是一組 CVSS 評分。
type nvdMetric struct {
	Type string
	Data struct {
		Score float64 `json:"baseScore"`
	} `json:"cvssData"`
}

var cveRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// parseNVD 逐筆讀取 NVD 2.0 格式，或 fkie-cad 鏡像的格式（內容相同，只有外層不同）。
// 回傳讀到的總數；與追蹤的產品無關或已撤銷的漏洞在 into 中記為 nil。
func parseNVD(r io.Reader, into map[string]*Entry) (int, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return 0, errors.New("不是 NVD 的漏洞資料")
	}
	n := 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return n, err
		}
		if key != "vulnerabilities" && key != "cve_items" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return n, err
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return n, errors.New("漏洞清單格式錯誤")
		}
		for dec.More() {
			var c nvdCVE
			if key == "vulnerabilities" {
				x := struct{ CVE *nvdCVE }{&c}
				err = dec.Decode(&x)
			} else {
				err = dec.Decode(&c)
			}
			if err != nil {
				return n, err
			}
			if !cveRE.MatchString(c.ID) {
				return n, fmt.Errorf("漏洞編號 %q 不合法", c.ID)
			}
			into[c.ID] = c.entry()
			n++
		}
		if _, err := dec.Token(); err != nil {
			return n, err
		}
	}
	if _, err := dec.Token(); err != nil { // 檔案被截斷時會在這裡失敗
		return n, err
	}
	if n == 0 {
		return 0, errors.New("沒有任何漏洞資料")
	}
	return n, nil
}

// entry 轉成我們的格式；與追蹤的產品無關時回傳 nil。
func (c *nvdCVE) entry() *Entry {
	if c.Status == "Rejected" {
		return nil
	}
	e := &Entry{ID: c.ID, KEV: c.Exploited != "", Affected: map[string][]Range{}}
	for _, conf := range c.Configurations {
		needs := false // 還需要其他條件，例如特定作業系統或硬體型號
		for _, n := range conf.Nodes {
			for _, m := range n.CPEMatch {
				needs = needs || (conf.Operator == "AND" && !m.Vulnerable)
			}
		}
		for _, n := range conf.Nodes {
			for _, m := range n.CPEMatch {
				if !m.Vulnerable || n.Negate {
					continue
				}
				f := splitCPE(m.Criteria)
				if f == nil {
					continue
				}
				prod, ok := byCPE[f[3]+":"+f[4]]
				if !ok || f[5] == "-" {
					continue
				}
				r := Range{Cond: needs || (f[10] != "*" && f[10] != "-")}
				if f[5] != "*" {
					r.Exact = f[5]
					if f[6] != "*" {
						r.Update = f[6]
					}
				} else {
					r.From, r.To = m.StartIncl, m.EndIncl
					if m.StartExcl != "" {
						r.From, r.FromEx = m.StartExcl, true
					}
					if m.EndExcl != "" {
						r.To, r.ToEx = m.EndExcl, true
					}
					if r.From == "" && r.To == "" {
						continue
					}
				}
				if !slices.Contains(e.Affected[prod], r) {
					e.Affected[prod] = append(e.Affected[prod], r)
				}
			}
		}
	}
	if len(e.Affected) == 0 {
		return nil
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			e.Summary = clean(d.Value, 400)
		}
	}
	// 新版評分優先；同一版本以 NVD 的評分（Primary）優先於廠商自評。
	for _, ms := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V30, c.Metrics.V40, c.Metrics.V2} {
		for _, m := range ms {
			if e.Score == 0 || m.Type == "Primary" {
				e.Score = m.Data.Score
			}
		}
		if e.Score > 0 {
			break
		}
	}
	return e
}

// clean 把外部文字整理成一行：移除控制字元與排版控制字元，並限制長度。
func clean(s string, limit int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0xfffd:
			return ' '
		case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, " "))), " ")
	if rs := []rune(s); len(rs) > limit {
		return string(rs[:limit]) + "…"
	}
	return s
}
