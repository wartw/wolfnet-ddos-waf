package bastion

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRecorderUTF8 確認被切斷的中文字能正確還原，錄影不出現亂碼。
func TestRecorderUTF8(t *testing.T) {
	dir := t.TempDir()
	r, err := newRecorder(dir, &Session{ID: "0123456789abcdef", User: "a", Target: "b", Started: time.Now()}, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	want := "中文測試 ok 🙂"
	for i := range len(want) {
		r.Write([]byte{want[i]})
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "*.cast"))
	if len(m) != 1 || !recordingRE.MatchString(filepath.Base(m[0])) {
		t.Fatal(m)
	}
	b, _ := os.ReadFile(m[0])
	var got strings.Builder
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n"))[1:] {
		var ev []any
		if err := json.Unmarshal(l, &ev); err != nil {
			t.Fatal(err)
		}
		got.WriteString(ev[2].(string))
	}
	if got.String() != want {
		t.Fatalf("得到 %q", got.String())
	}
}
