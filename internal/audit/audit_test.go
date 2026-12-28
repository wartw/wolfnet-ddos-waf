package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestChain 確認雜湊鏈可延續、竄改會被發現、損壞的檔案會另存並繼續運作。
func TestChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	write := func(n int) {
		t.Helper()
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for range n {
			if err := l.Write(Record{Actor: "甲", Action: "x", Detail: "內容"}); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
	}
	write(3)
	write(2)
	if last, n, err := VerifyFile(path); err != nil || n != 5 || last.Seq != 5 {
		t.Fatal(last, n, err)
	}
	b, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(b, []byte("\n"))
	for name, x := range map[string][]byte{
		"改內容": bytes.Replace(b, []byte("甲"), []byte("乙"), 1),
		"刪一筆": append(append([]byte{}, lines[0]...), bytes.Join(lines[2:], nil)...),
		"寫一半": b[:len(b)-10],
	} {
		os.WriteFile(path, x, 0o600)
		if _, _, err := VerifyFile(path); err == nil {
			t.Errorf("%s 沒有被發現", name)
		}
	}
	write(1) // 損壞後仍要能啟動
	if _, n, err := VerifyFile(path); err != nil || n != 2 {
		t.Fatal("損壞後應開新檔並留下紀錄", n, err)
	}
	if m, _ := filepath.Glob(path + ".damaged-*"); len(m) != 1 {
		t.Fatal("損壞的原檔必須保留")
	}
}

// TestRotate 確認換檔後雜湊鏈延續。
func TestRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Write(Record{Action: "1"})
	first := l.prev
	l.size = maxFileSize
	if err := l.Write(Record{Action: "2"}); err != nil {
		t.Fatal(err)
	}
	rs, err := l.Tail(10)
	if err != nil || len(rs) != 1 || rs[0].Prev != first || rs[0].Seq != 2 {
		t.Fatal(rs, err)
	}
}
