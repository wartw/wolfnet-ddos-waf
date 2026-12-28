package webfilter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	logKeep  = 500      // 畫面可查的筆數
	logSize  = 20 << 20 // 檔案超過這個大小就輪替，只保留前一份
	logQueue = 1024
)

// Hit 是一條被觸發的規則。
type Hit struct {
	ID     int    `json:"id"`
	Msg    string `json:"msg"`
	Target string `json:"target"` // 命中的欄位，例如 ARGS:content
	Data   string `json:"data"`   // 命中的內容節錄；可能是密碼的欄位會遮蔽
}

// Entry 是一筆攻擊紀錄。
type Entry struct {
	Time   time.Time `json:"time"`
	ID     string    `json:"id"` // 與阻擋頁面上的編號相同，方便訪客回報誤判
	Site   string    `json:"site"`
	Host   string    `json:"host"`
	Source string    `json:"source"`
	Method string    `json:"method"`
	URI    string    `json:"uri"`
	Agent  string    `json:"agent"`
	Action string    `json:"action"` // blocked、detected
	Kind   string    `json:"kind"`   // waf、access、bot
	Hits   []Hit     `json:"hits"`
}

// attackLog 保存攻擊紀錄。寫檔由專屬的工作負責，請求不會等待磁碟；來不及寫時捨棄並計數。
type attackLog struct {
	path    string
	queue   chan Entry
	dropped atomic.Uint64

	mu     sync.Mutex
	recent []Entry // 由舊到新
}

// openLog 建立攻擊紀錄，並載入磁碟上最近的內容。
func openLog(path string) (*attackLog, error) {
	l := &attackLog{path: path, queue: make(chan Entry, logQueue)}
	for _, p := range []string{path + ".1", path} {
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var e Entry
			if json.Unmarshal(sc.Bytes(), &e) == nil { // 斷電可能留下半行，略過即可
				l.keep(e)
			}
		}
	}
	return l, nil
}

// keep 放進記憶體，只保留最近的筆數。
func (l *attackLog) keep(e Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.recent) >= logKeep*2 {
		l.recent = append(l.recent[:0], l.recent[len(l.recent)-logKeep:]...)
	}
	l.recent = append(l.recent, e)
}

// add 記錄一筆；佇列滿時捨棄，不拖慢請求。
func (l *attackLog) add(e Entry) {
	select {
	case l.queue <- e:
	default:
		l.dropped.Add(1)
	}
}

// list 由新到舊回傳最近的紀錄。
func (l *attackLog) list() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, 0, logKeep)
	for i := len(l.recent) - 1; i >= 0 && len(out) < logKeep; i-- {
		out = append(out, l.recent[i])
	}
	return out
}

// run 把紀錄寫入磁碟直到 ctx 結束。磁碟寫入失敗只提出警告，不影響網站服務。
func (l *attackLog) run(ctx context.Context) {
	var f *os.File
	var size int64
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	write := func(e Entry) error {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if f != nil && size > logSize {
			f.Close()
			f = nil
			if err := os.Rename(l.path, l.path+".1"); err != nil {
				return err
			}
		}
		if f == nil {
			if f, err = os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
				f = nil
				return err
			}
			fi, err := f.Stat()
			if err != nil {
				return err
			}
			size = fi.Size()
		}
		n, err := f.Write(append(b, '\n'))
		size += int64(n)
		return err
	}
	var warned time.Time
	save := func(e Entry) {
		l.keep(e)
		if err := write(e); err != nil && time.Since(warned) > time.Minute {
			warned = time.Now()
			slog.Error("網站攻擊紀錄寫入失敗", "err", err)
		}
	}
	for {
		select {
		case e := <-l.queue:
			save(e)
		case <-ctx.Done():
			for {
				select {
				case e := <-l.queue:
					save(e)
				default:
					return
				}
			}
		}
	}
}

// secretRE 找出可能含有機密的欄位名稱。
var secretRE = regexp.MustCompile(`(?i)pass|pwd|secret|token|auth|cookie|session|credential|card|cvv|otp|密碼`)

// clip 截短文字並移除不合法的內容。
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// sensitive 判斷欄位內容是否需要遮蔽。整個請求內容也可能夾帶密碼，因此一併遮蔽。
func sensitive(target string) bool {
	return secretRE.MatchString(target) || strings.HasPrefix(target, "REQUEST_BODY")
}

// maskQuery 遮蔽網址參數中可能是機密的值。
func maskQuery(raw string) string {
	base, q, ok := strings.Cut(raw, "?")
	if !ok {
		return raw
	}
	parts := strings.Split(q, "&")
	for i, p := range parts {
		if k, _, has := strings.Cut(p, "="); has && secretRE.MatchString(k) {
			parts[i] = k + "=（已遮蔽）"
		}
	}
	return base + "?" + strings.Join(parts, "&")
}
