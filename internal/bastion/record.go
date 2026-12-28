package bastion

import (
	"encoding/json"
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
	"unicode/utf8"
)

// recordingRE 是錄影檔名格式，讀取時用來擋掉路徑穿越。
var recordingRE = regexp.MustCompile(`^\d{8}-\d{6}-[a-z0-9._-]+-[a-z0-9._-]+-[0-9a-f]{16}\.(cast|guac)$`)

// recorder 以 asciicast v2 格式保存終端機輸出，可用 asciinema 播放。
// 設定開啟 record_keys 時另外記錄鍵盤輸入（其中可能包含密碼，因此只有管理員可以調閱）。
type recorder struct {
	mu    sync.Mutex
	f     *os.File
	start time.Time
	tail  []byte // 輸出中被切斷的多位元組字元，留到下一段一起寫
	err   error
}

// createRecording 建立只有本服務能讀取的錄影檔，檔名包含時間、人員、目標與工作階段編號。
func createRecording(dir string, s *Session, ext string) (*os.File, error) {
	name := fmt.Sprintf("%s-%s-%s-%s%s", s.Started.UTC().Format("20060102-150405"), s.User, s.Target, s.ID, ext)
	return os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

// newRecorder 建立 SSH 錄影檔。
func newRecorder(dir string, s *Session, width, height uint32) (*recorder, error) {
	f, err := createRecording(dir, s, ".cast")
	if err != nil {
		return nil, err
	}
	if width == 0 || height == 0 || width > 1000 || height > 1000 {
		width, height = 80, 24
	}
	h, _ := json.Marshal(map[string]any{"version": 2, "width": width, "height": height,
		"timestamp": s.Started.Unix(), "title": s.User + " → " + s.Target})
	if _, err := f.Write(append(h, '\n')); err != nil {
		f.Close()
		return nil, err
	}
	return &recorder{f: f, start: time.Now()}, nil
}

// Write 記錄一段輸出。寫入失敗會回傳錯誤，讓工作階段中止，不允許「沒錄到但繼續操作」。
func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return 0, r.err
	}
	data := append(r.tail, p...)
	cut := len(data)
	for i := 1; i <= min(utf8.UTFMax-1, len(data)); i++ {
		if b := data[len(data)-i]; utf8.RuneStart(b) {
			if !utf8.FullRune(data[len(data)-i:]) {
				cut = len(data) - i
			}
			break
		}
	}
	r.tail = append([]byte(nil), data[cut:]...)
	if cut > 0 {
		r.err = r.event("o", string(data[:cut]))
	}
	return len(p), r.err
}

// event 寫入一筆 asciicast 事件。呼叫者必須持有鎖。
func (r *recorder) event(kind, data string) error {
	b, _ := json.Marshal([]any{time.Since(r.start).Seconds(), kind, data})
	_, err := r.f.Write(append(b, '\n'))
	return err
}

// inputRecorder 把鍵盤輸入寫進同一份錄影，事件類型為 asciicast 標準的 "i"。
type inputRecorder struct{ r *recorder }

// Write 記錄一段鍵盤輸入。
func (i inputRecorder) Write(p []byte) (int, error) {
	i.r.mu.Lock()
	defer i.r.mu.Unlock()
	if i.r.err == nil {
		i.r.err = i.r.event("i", string(p))
	}
	return len(p), i.r.err
}

// resize 記錄終端機大小改變。
func (r *recorder) resize(w, h uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		r.err = r.event("r", fmt.Sprintf("%dx%d", w, h))
	}
}

// Close 寫出剩餘內容並關檔。
func (r *recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.tail) > 0 && r.err == nil {
		r.err = r.event("o", string(r.tail))
	}
	return errors.Join(r.err, r.f.Close())
}

// Recording 是一個錄影檔。
type Recording struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

// Recordings 由新到舊列出錄影檔。
func (s *Server) Recordings() ([]Recording, error) {
	es, err := os.ReadDir(s.recDir)
	if err != nil {
		return nil, err
	}
	out := []Recording{}
	for _, e := range es {
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() || !recordingRE.MatchString(e.Name()) {
			continue
		}
		out = append(out, Recording{e.Name(), fi.Size(), fi.ModTime()})
	}
	slices.SortFunc(out, func(a, b Recording) int { return strings.Compare(b.Name, a.Name) })
	return out, nil
}

// OpenRecording 開啟指定錄影檔供下載。
func (s *Server) OpenRecording(name string) (*os.File, error) {
	if !recordingRE.MatchString(name) {
		return nil, fs.ErrNotExist
	}
	return os.Open(filepath.Join(s.recDir, name))
}
