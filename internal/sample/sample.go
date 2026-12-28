// Package sample 把攻擊封包樣本存成標準 pcap 檔，可用 Wireshark 或 Suricata 分析。
package sample

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"scrubd/internal/platform"
)

const (
	maxFile  = 10 << 20         // 單檔上限
	maxAge   = 10 * time.Minute // 單檔最長涵蓋時間
	linkRaw  = 101              // LINKTYPE_RAW：內容從 IP 標頭開始
	snapLen  = 65535
	flushGap = time.Second
)

// fileRE 是本模組產生的檔名格式，讀取時用來擋掉路徑穿越。
var fileRE = regexp.MustCompile(`^attack-\d{8}-\d{6}\.\d{3}\.pcap$`)

// Recorder 接收封包樣本並寫入輪替的 pcap 檔。
type Recorder struct {
	dir     string
	quota   int64
	backend platform.Backend

	mu      sync.Mutex
	f       *os.File
	w       *bufio.Writer
	size    int64
	started time.Time
	count   uint64
}

// New 建立記錄器；quota 是所有樣本檔合計的大小上限。
func New(dir string, quota int64, b platform.Backend) (*Recorder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Recorder{dir: dir, quota: quota, backend: b}, nil
}

// Name 回傳模組名稱。
func (r *Recorder) Name() string { return "封包留樣" }

// Run 接收樣本直到 ctx 結束，並定期把緩衝寫入磁碟。
func (r *Recorder) Run(ctx context.Context) error {
	var firstErr error
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(flushGap)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.tick()
			}
		}
	}()
	err := r.backend.Capture(ctx, func(p platform.Packet) {
		if werr := r.write(p); werr != nil && firstErr == nil {
			firstErr = werr
			cancel()
		}
	})
	cancel()
	<-done
	r.mu.Lock()
	defer r.mu.Unlock()
	return errors.Join(err, firstErr, r.closeLocked())
}

// tick 寫出緩衝，並在檔案涵蓋時間過長時收檔。
func (r *Recorder) tick() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.w == nil {
		return
	}
	r.w.Flush() // 錯誤會保留在 bufio.Writer，下次寫入時回報
	if time.Since(r.started) > maxAge {
		r.closeLocked()
	}
}

// write 寫入一個封包。
func (r *Recorder) write(p platform.Packet) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil && r.size >= maxFile {
		if err := r.closeLocked(); err != nil {
			return err
		}
	}
	if r.f == nil {
		if err := r.openLocked(p.Time); err != nil {
			return err
		}
	}
	var h [16]byte
	le := binary.LittleEndian
	le.PutUint32(h[0:], uint32(p.Time.Unix()))
	le.PutUint32(h[4:], uint32(p.Time.Nanosecond()/1000))
	le.PutUint32(h[8:], uint32(len(p.Data)))
	le.PutUint32(h[12:], uint32(p.OrigLen))
	r.w.Write(h[:])
	if _, err := r.w.Write(p.Data); err != nil {
		return fmt.Errorf("寫入封包樣本失敗：%w", err)
	}
	r.size += int64(16 + len(p.Data))
	r.count++
	return nil
}

// openLocked 清理舊檔後開新檔。呼叫者必須持有鎖。
func (r *Recorder) openLocked(t time.Time) error {
	if err := r.prune(); err != nil {
		return err
	}
	name := "attack-" + t.UTC().Format("20060102-150405.000") + ".pcap"
	f, err := os.OpenFile(filepath.Join(r.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	r.f, r.w, r.size, r.started = f, bufio.NewWriterSize(f, 64<<10), 24, time.Now()
	var h [24]byte
	le := binary.LittleEndian
	le.PutUint32(h[0:], 0xa1b2c3d4)
	le.PutUint16(h[4:], 2)
	le.PutUint16(h[6:], 4)
	le.PutUint32(h[16:], snapLen)
	le.PutUint32(h[20:], linkRaw)
	_, err = r.w.Write(h[:])
	return err
}

// closeLocked 收檔。呼叫者必須持有鎖。
func (r *Recorder) closeLocked() error {
	if r.f == nil {
		return nil
	}
	err := errors.Join(r.w.Flush(), r.f.Close())
	r.f, r.w = nil, nil
	return err
}

// prune 由舊到新刪除樣本，直到總量低於上限。
func (r *Recorder) prune() error {
	files, err := r.List()
	if err != nil {
		return err
	}
	total := int64(maxFile) // 預留即將建立的新檔
	for _, f := range files {
		total += f.Size
	}
	for i := len(files) - 1; i >= 0 && total > r.quota; i-- {
		if err := os.Remove(filepath.Join(r.dir, files[i].Name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		total -= files[i].Size
	}
	return nil
}

// File 是一個樣本檔。
type File struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

// List 由新到舊列出樣本檔。
func (r *Recorder) List() ([]File, error) {
	es, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}
	out := []File{}
	for _, e := range es {
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() || !fileRE.MatchString(e.Name()) {
			continue
		}
		out = append(out, File{e.Name(), fi.Size(), fi.ModTime()})
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(b.Name, a.Name) })
	return out, nil
}

// Open 開啟指定樣本檔供下載；檔名必須完全符合本模組的格式。
func (r *Recorder) Open(name string) (*os.File, error) {
	if !fileRE.MatchString(name) {
		return nil, fs.ErrNotExist
	}
	return os.Open(filepath.Join(r.dir, name))
}

// Count 回傳啟動以來保留的封包數。
func (r *Recorder) Count() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}
