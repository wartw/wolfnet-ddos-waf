// Package audit 提供雜湊鏈稽核日誌：每筆紀錄都包含前一筆的雜湊，
// 事後修改或刪除中間任何一筆都會被 Verify 發現。
//
// 限制：能改寫整個檔案的人可以重算整條鏈，或截掉尾端。
// 正式環境應把紀錄同步送到另一台主機保存。
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// maxFileSize 是單一稽核檔的大小上限，超過就換檔（雜湊鏈會延續）。
const maxFileSize = 100 << 20

// Record 是一筆稽核紀錄。
type Record struct {
	Seq    uint64    `json:"seq"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Object string    `json:"object,omitempty"`
	Source string    `json:"source,omitempty"`
	Detail string    `json:"detail,omitempty"`
	Prev   string    `json:"prev"`
	Hash   string    `json:"hash"`
}

// Log 是開啟中的稽核日誌，可同時由多個模組寫入。
type Log struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
	seq  uint64
	prev string

	observe func(Record) // 可為 nil
}

// digest 計算紀錄的雜湊（不含 Hash 欄位本身）。
func digest(r Record) string {
	r.Hash = ""
	b, _ := json.Marshal(r) // 欄位皆為基本型別，不會失敗
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Open 開啟稽核日誌並接續既有的雜湊鏈。
// 檔案若損壞（例如斷電寫到一半），會保留原檔另存，並在新檔留下紀錄。
func Open(path string) (*Log, error) {
	l := &Log{path: path}
	last, _, verr := VerifyFile(path)
	if verr != nil && !errors.Is(verr, os.ErrNotExist) {
		aside := fmt.Sprintf("%s.damaged-%d", path, time.Now().UnixNano())
		if err := os.Rename(path, aside); err != nil {
			return nil, err
		}
	}
	l.seq, l.prev = last.Seq, last.Hash
	if err := l.openFile(); err != nil {
		return nil, err
	}
	if verr != nil && !errors.Is(verr, os.ErrNotExist) {
		if err := l.Write(Record{Actor: "system", Action: "audit.damaged", Detail: verr.Error()}); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Observe 登記在紀錄寫入成功後呼叫的函式。fn 執行時持有日誌的鎖，不可再寫入稽核。
func (l *Log) Observe(fn func(Record)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.observe = fn
}

// openFile 以附加模式開啟目前的稽核檔。
func (l *Log) openFile() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

// Write 寫入一或多筆紀錄，並只要求落盤一次。回傳錯誤時，呼叫者應拒絕進行該操作。
func (l *Log) Write(rs ...Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("稽核日誌已關閉")
	}
	if l.size >= maxFileSize {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	var buf []byte
	seq, prev := l.seq, l.prev
	done := make([]Record, 0, len(rs))
	for _, r := range rs {
		r.Seq, r.Prev, r.Time = seq+1, prev, time.Now().UTC()
		r.Hash = digest(r)
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		buf = append(append(buf, b...), '\n')
		seq, prev = r.Seq, r.Hash
		done = append(done, r)
	}
	n, err := l.f.Write(buf)
	if err != nil {
		// 磁碟滿時可能只寫入一部分；截掉殘缺內容，讓後續紀錄仍可驗證。
		if n > 0 {
			err = errors.Join(err, l.f.Truncate(l.size))
		}
		return fmt.Errorf("寫入稽核日誌失敗：%w", err)
	}
	l.size += int64(n)
	l.seq, l.prev = seq, prev
	if l.observe != nil {
		for _, r := range done {
			l.observe(r)
		}
	}
	return l.f.Sync()
}

// rotate 把目前檔案改名封存並開新檔。呼叫者必須持有鎖。
func (l *Log) rotate() error {
	if err := l.f.Close(); err != nil {
		return err
	}
	l.f = nil
	ext := filepath.Ext(l.path)
	archived := fmt.Sprintf("%s-%012d%s", l.path[:len(l.path)-len(ext)], l.seq, ext)
	renameErr := os.Rename(l.path, archived)
	return errors.Join(renameErr, l.openFile())
}

// Close 關閉日誌。
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Path 回傳目前稽核檔的位置。
func (l *Log) Path() string { return l.path }

// VerifyFile 驗證整個檔案的雜湊鏈，回傳最後一筆有效紀錄與有效筆數。
func VerifyFile(path string) (last Record, count int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return last, 0, err
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, 64<<10)
	for {
		line, rerr := rd.ReadBytes('\n')
		if len(line) == 0 && rerr == io.EOF {
			return last, count, nil
		}
		if rerr != nil {
			return last, count, fmt.Errorf("第 %d 筆不完整", count+1)
		}
		var r Record
		if json.Unmarshal(line, &r) != nil {
			return last, count, fmt.Errorf("第 %d 筆無法解析", count+1)
		}
		if r.Hash != digest(r) || (count > 0 && (r.Prev != last.Hash || r.Seq != last.Seq+1)) {
			return last, count, fmt.Errorf("第 %d 筆雜湊不符，內容可能遭到更動", count+1)
		}
		last = r
		count++
	}
}

// Tail 由新到舊回傳最後 n 筆紀錄。只讀檔案尾端，檔案再大也不影響速度。
func (l *Log) Tail(n int) ([]Record, error) {
	f, err := os.Open(l.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	start := max(0, fi.Size()-1<<20)
	b, err := io.ReadAll(io.NewSectionReader(f, start, fi.Size()-start))
	if err != nil {
		return nil, err
	}
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	out := []Record{}
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		var r Record
		if json.Unmarshal(lines[i], &r) == nil { // 開頭可能是被切斷的半行，略過
			out = append(out, r)
		}
	}
	return out, nil
}
