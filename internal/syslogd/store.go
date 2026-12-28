package syslogd

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	fileSize = 256 << 20 // 單檔壓縮前的大小上限
	fileAge  = 24 * time.Hour
	flushGap = 2 * time.Second

	searchTime = 8 * time.Second // 單次搜尋的時間上限
	maxResults = 500
)

// fileRE 是日誌檔的檔名格式。
var fileRE = regexp.MustCompile(`^syslog-\d{8}-\d{6}\.\d{3}\.jsonl\.gz$`)

// store 把日誌壓縮後寫入磁碟，依總量上限刪除最舊的檔案。只由單一 goroutine 寫入。
type store struct {
	dir   string
	quota int64

	f       *os.File
	z       *gzip.Writer
	w       *bufio.Writer
	raw     int64
	started time.Time
	flushed time.Time
	checked time.Time
}

// write 寫入一則日誌。
func (s *store) write(m Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if s.f != nil && (s.raw > fileSize || m.Time.Sub(s.started) > fileAge) {
		if err := s.close(); err != nil {
			return err
		}
	}
	if s.f == nil {
		if err := s.open(m.Time); err != nil {
			return err
		}
	}
	s.raw += int64(len(b)) + 1
	_, err1 := s.w.Write(b)
	return errors.Join(err1, s.w.WriteByte('\n'))
}

// open 建立新檔。
func (s *store) open(t time.Time) error {
	f, err := os.OpenFile(filepath.Join(s.dir, "syslog-"+t.UTC().Format("20060102-150405.000")+".jsonl.gz"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	z, err := gzip.NewWriterLevel(f, gzip.BestSpeed)
	if err != nil {
		return errors.Join(err, f.Close())
	}
	s.f, s.z, s.w, s.raw, s.started = f, z, bufio.NewWriterSize(z, 64<<10), 0, t
	return nil
}

// flush 定期把緩衝寫入磁碟，讓搜尋看得到最新內容，斷電也只損失幾秒；並檢查總量。
func (s *store) flush(now time.Time) error {
	if s.f == nil || now.Sub(s.flushed) < flushGap {
		return nil
	}
	s.flushed = now
	err := errors.Join(s.w.Flush(), s.z.Flush())
	if now.Sub(s.checked) > time.Minute {
		s.checked = now
		err = errors.Join(err, s.prune())
	}
	return err
}

// close 收檔。
func (s *store) close() error {
	if s.f == nil {
		return nil
	}
	err := errors.Join(s.w.Flush(), s.z.Close(), s.f.Close())
	s.f, s.z, s.w = nil, nil, nil
	return err
}

// files 由新到舊列出日誌檔。
func (s *store) files() ([]string, error) {
	es, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if fileRE.MatchString(e.Name()) {
			out = append(out, filepath.Join(s.dir, e.Name()))
		}
	}
	slices.Reverse(out) // ReadDir 依檔名排序，檔名即時間
	return out, nil
}

// prune 刪除最舊的檔案，直到總量低於上限。正在寫入的檔案不刪除，但會提早換檔。
func (s *store) prune() error {
	names, err := s.files()
	if err != nil {
		return err
	}
	var total int64
	var errs []error
	for i, n := range names {
		fi, err := os.Stat(n)
		if err != nil {
			continue
		}
		total += fi.Size()
		if i == 0 {
			if fi.Size() > s.quota/4 { // 單檔過大時換檔，之後才刪得掉
				errs = append(errs, s.close())
			}
			continue
		}
		if total > s.quota {
			if err := os.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			total -= fi.Size()
		}
	}
	return errors.Join(errs...)
}

// Query 是搜尋條件；空白欄位代表不限。
type Query struct {
	Text     string
	Sender   string
	Severity int // 只列出這個等級以上（數字小於等於）
}

// match 判斷日誌是否符合條件。
func (q Query) match(m Message) bool {
	return m.Severity <= q.Severity && (q.Sender == "" || m.From == q.Sender || strings.EqualFold(m.Host, q.Sender)) &&
		(q.Text == "" || strings.Contains(strings.ToLower(m.Text+" "+m.App+" "+m.Host), q.Text))
}

// Result 是搜尋結果。
type Result struct {
	Messages []Message `json:"messages"`
	Partial  bool      `json:"partial"` // 時間到了但還沒找完，或結果超過上限
}

// search 由新到舊搜尋，找滿、找完或時間到為止。
func (s *store) search(ctx context.Context, q Query) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, searchTime)
	defer cancel()
	q.Text = strings.ToLower(q.Text)
	out := Result{Messages: []Message{}}
	names, err := s.files()
	if err != nil {
		return out, err
	}
	for i, n := range names {
		ms, done := scan(ctx, n, q)
		slices.Reverse(ms)
		out.Messages = append(out.Messages, ms...)
		if len(out.Messages) >= maxResults || !done {
			out.Partial = !done || len(out.Messages) > maxResults || i < len(names)-1
			out.Messages = out.Messages[:min(len(out.Messages), maxResults)]
			break
		}
	}
	return out, nil
}

// scan 讀取一個檔案，回傳最後面的符合項目。檔案正在寫入時結尾不完整，讀到哪裡算到哪裡。
func scan(ctx context.Context, name string, q Query) (out []Message, done bool) {
	f, err := os.Open(name)
	if err != nil {
		return nil, true // 可能剛被清除
	}
	defer f.Close()
	z, err := gzip.NewReader(bufio.NewReaderSize(f, 256<<10))
	if err != nil {
		return nil, true
	}
	sc := bufio.NewScanner(z)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 0; sc.Scan(); n++ {
		if n%1000 == 0 && ctx.Err() != nil {
			return out, false
		}
		var m Message
		if json.Unmarshal(sc.Bytes(), &m) != nil || !q.match(m) {
			continue
		}
		if len(out) >= maxResults*2 { // 只需要最新的部分
			out = append(out[:0], out[len(out)-maxResults:]...)
		}
		out = append(out, m)
	}
	return out, true
}
