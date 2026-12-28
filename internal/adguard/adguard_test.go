package adguard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pack 產生與官方相同結構的壓縮檔。
func pack(t *testing.T, bin []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	w := tar.NewWriter(z)
	for _, f := range []struct {
		name string
		data []byte
	}{{"./AdGuardHome/README.md", []byte("x")}, {"./AdGuardHome/AdGuardHome", bin}} {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		w.Write(f.data)
	}
	w.Close()
	z.Close()
	return b.Bytes()
}

// mirror 是模擬的下載站。
type mirror struct {
	mu      sync.Mutex
	version string
	files   map[string][]byte // 版本 → 壓縮檔
	badSum  bool
	down    bool
}

// ServeHTTP 模擬 GitHub 的網址格式。
func (m *mirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		http.Error(w, "down", 503)
		return
	}
	if r.URL.Path == "/latest" {
		w.Header().Set("Location", "/tag/"+m.version)
		w.WriteHeader(302)
		return
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/download/"), "/")
	b, ok := m.files[p[0]]
	if !ok || len(p) != 2 {
		http.NotFound(w, r)
		return
	}
	if p[1] == "checksums.txt" {
		s := sha256.Sum256(b)
		if m.badSum {
			s[0]++
		}
		w.Write([]byte(hex.EncodeToString(s[:]) + "  ./" + archiveName() + "\n"))
		return
	}
	w.Write(b)
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"v0.107.10", "v0.107.9", true}, {"v0.107.9", "v0.107.10", false}, {"v1.0.0", "v1.0.0", false}, {"v1.0.0", "", true}, {"v1.0.0-b.1", "v0.1.0", false}} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%s,%s)=%v", c.a, c.b, got)
		}
	}
}

// TestDownload 檢查備用下載點，以及雜湊值不符或不一致時拒絕使用。
func TestDownload(t *testing.T) {
	a := &mirror{version: "v1.0.1", files: map[string][]byte{"v1.0.1": pack(t, []byte("one"))}}
	b := &mirror{version: "v1.0.1", files: a.files}
	sa, sb := httptest.NewServer(a), httptest.NewServer(b)
	defer sa.Close()
	defer sb.Close()
	ss := []source{githubSource("a", sa.URL), githubSource("b", sb.URL)}
	get := func() error {
		_, err := download(context.Background(), http.DefaultClient, ss, "v1.0.1")
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	a.down = true
	if v, err := latest(context.Background(), http.DefaultClient, ss); err != nil || v != "v1.0.1" {
		t.Fatal(v, err)
	}
	if err := get(); err != nil {
		t.Fatal("備用下載點沒有作用：", err)
	}
	b.badSum = true
	if get() == nil {
		t.Fatal("雜湊值不符仍接受")
	}
	a.down = false
	if err := get(); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatal("下載點不一致仍接受：", err)
	}
}

// TestLifecycle 使用真正的 AdGuard Home，走過安裝、啟動、更新、退回與停用。
// 以環境變數 SCRUBD_AGH 指定執行檔；沒有指定時略過。
func TestLifecycle(t *testing.T) {
	path := os.Getenv("SCRUBD_AGH")
	if path == "" {
		t.Skip("沒有設定 SCRUBD_AGH")
	}
	real, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// wrap 產生回報指定版本的執行檔；其他參數交給真正的程式。
	wrap := func(v, run string) []byte {
		return pack(t, []byte("#!/bin/sh\n[ \"$1\" = --version ] && { echo AdGuard Home, version "+v+"; exit 0; }\n"+run+"\n"))
	}
	ok := "exec " + path + ` "$@"`
	m := &mirror{version: "v1.0.3", files: map[string][]byte{
		"v1.0.3": pack(t, real), "v1.0.4": wrap("v1.0.4", ok),
		"v1.0.5": wrap("v1.0.5", `sed -i 's/^schema_version.*/schema_version: 9999/' AdGuardHome.yaml; echo "[fatal] broken"; exit 1`)}}
	web := httptest.NewServer(m)
	defer web.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	dir := t.TempDir()
	o := Options{Dir: dir, Socket: filepath.Join(dir, "s"), Port: port, UID: os.Getuid(), Sources: []source{githubSource("m", web.URL)}, Client: http.DefaultClient}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, o) }()
	k := NewLink(o.Socket)
	// until 等待條件成立。
	until := func(what string, f func(State) bool) State {
		t.Helper()
		var st State
		for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if st, err = k.State(ctx); err == nil && f(st) {
				return st
			}
		}
		t.Fatalf("%s 逾時：%+v %v", what, st, err)
		return st
	}
	until("待命", func(s State) bool { return s.Phase == Off })
	yes, no := true, false
	if _, err := k.Change(ctx, Change{Enabled: &yes}); err != nil {
		t.Fatal(err)
	}
	st := until("啟動", func(s State) bool { return s.Phase == Running })
	if st.Version != "v1.0.3" || healthy(ctx, st.URL, st.Password, port) != nil {
		t.Fatalf("%+v", st)
	}
	if healthy(ctx, st.URL, "wrong", port) == nil {
		t.Fatal("錯誤的密碼也能登入")
	}
	update := func(v string) State {
		m.mu.Lock()
		m.version = v
		m.mu.Unlock()
		if _, err := k.Change(ctx, Change{Update: true}); err != nil {
			t.Fatal(err)
		}
		return until("更新到 "+v, func(s State) bool { return s.Last != nil && s.Last.To == v && s.Phase == Running })
	}
	if st = update("v1.0.4"); st.Version != "v1.0.4" || st.Last.Error != "" {
		t.Fatalf("%+v", st)
	}
	if st = update("v1.0.5"); st.Version != "v1.0.4" || st.Bad != "v1.0.5" || !strings.Contains(st.Last.Error, "broken") {
		t.Fatalf("沒有退回舊版：%+v %+v", st, st.Last)
	}
	if err := healthy(ctx, st.URL, st.Password, port); err != nil {
		t.Fatal("退回後無法使用：", err)
	}
	if _, err := k.Change(ctx, Change{Enabled: &no}); err != nil {
		t.Fatal(err)
	}
	until("停用", func(s State) bool { return s.Phase == Off })
	if ask(ctx, port) == nil {
		t.Fatal("停用後仍在回答查詢")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestDue 確認自動更新只在凌晨進行，且會避開剛推出或失敗過的版本。
func TestDue(t *testing.T) {
	at := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 30, 0, 0, time.Local) }
	base := State{saved: saved{AutoUpdate: true, Latest: "v1.0.4", Seen: at(1, 12)}}
	off, bad := base, base
	off.AutoUpdate, bad.Bad = false, "v1.0.4"
	for name, c := range map[string]struct {
		st   State
		now  time.Time
		want bool
	}{"凌晨": {base, at(3, 3), true}, "白天": {base, at(3, 12), false}, "剛推出": {base, at(2, 3), false}, "關閉自動更新": {off, at(3, 3), false}, "失敗過的版本": {bad, at(3, 3), false}} {
		if c.st.due(c.now) != c.want {
			t.Error(name)
		}
	}
}
