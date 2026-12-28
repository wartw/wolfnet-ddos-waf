package bastion

import (
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// TestScanInstr 確認長度以字元計算、不完整與格式錯誤能分辨。
func TestScanInstr(t *testing.T) {
	var e []string
	raw := instr("中文,;", "", "a.b")
	n, err := scanInstr(append(raw, "3.nop;"...), &e)
	if err != nil || n != len(raw) || !slices.Equal(e, []string{"中文,;", "", "a.b"}) {
		t.Fatal(n, err, e)
	}
	for i := range len(raw) {
		if _, err := scanInstr(raw[:i], nil); err != errShort {
			t.Fatalf("前 %d 位元組應視為未完整：%v", i, err)
		}
	}
	for _, s := range []string{"x", ".a;", "1.ab;", "999999.a;", "-1.a;", strings.Repeat("0.,", maxElements+1)} {
		if _, err := scanInstr([]byte(s), nil); err != errGuac {
			t.Errorf("%.20q 應視為格式錯誤：%v", s, err)
		}
	}
}

// FuzzScanInstr 確認任意輸入都不會當機，且解析結果重組後相同。
func FuzzScanInstr(f *testing.F) {
	f.Add([]byte("4.sync,3.123;"))
	f.Add([]byte("2.中文;"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var e []string
		n, err := scanInstr(b, &e)
		if err != nil {
			return
		}
		if n < 1 || n > len(b) {
			t.Fatal(n)
		}
		var again []string
		if m, err := scanInstr(instr(e...), &again); err != nil || m != len(instr(e...)) || !slices.Equal(e, again) {
			t.Fatal(err, e, again)
		}
	})
}

// TestGuacStream 確認資料不論怎麼切割，交出的都是完整指令且內容不變。
func TestGuacStream(t *testing.T) {
	want := bytes.Repeat(append(instr("img", "資料"), instr("blob", strings.Repeat("x", 7000))...), 8)
	for _, r := range []io.Reader{bytes.NewReader(want), iotest.HalfReader(bytes.NewReader(want)), iotest.OneByteReader(bytes.NewReader(want))} {
		g, got := newGuacStream(r), []byte(nil)
		for {
			b, err := g.next(nil)
			if err == io.EOF {
				break
			}
			if err != nil || b[len(b)-1] != ';' {
				t.Fatal(err)
			}
			got = append(got, b...)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("內容不一致")
		}
	}
	if _, err := newGuacStream(strings.NewReader("99999." + strings.Repeat("a", 90000))).next(nil); !errors.Is(err, errGuac) {
		t.Fatal("過長的指令應中止", err)
	}
}

// TestHandshake 確認參數順序正確，且 guacd 不支援安全參數時拒絕連線。
func TestHandshake(t *testing.T) {
	for _, args := range [][]string{{"VERSION_1_5_0", "hostname", "color-depth", "cert-fingerprints"}, {"VERSION_1_3_0", "hostname"}} {
		a, b := net.Pipe()
		got := make(chan string, 1)
		go func() {
			defer b.Close()
			g := newGuacStream(b)
			g.expect("select")
			b.Write(instr(append([]string{"args"}, args...)...))
			last := ""
			g.next(func(raw []byte) error { last = string(raw); return nil })
			got <- last
			b.Write(instr("ready", "id"))
		}()
		_, err := guacHandshake(a, "rdp", 800, 600, 96, map[string]string{"hostname": "h", "cert-fingerprints": "sha256:aa"})
		a.Close()
		reply := <-got
		if len(args) == 4 && (err != nil || reply != string(instr("connect", "VERSION_1_5_0", "h", "", "sha256:aa"))) {
			t.Fatal(err, reply)
		}
		if len(args) == 2 && (err == nil || reply != "") {
			t.Fatal("缺少憑證檢查時應拒絕連線", err, reply)
		}
	}
}

// TestRDPParams 確認檔案傳輸一律關閉、剪貼簿預設關閉。
func TestRDPParams(t *testing.T) {
	q := &rdpRequest{target: &target{}, login: "u", password: "p"}
	q.target.Address, q.target.CertFingerprint = "10.0.0.1:3389", "aa"
	m, err := rdpParams(q)
	if err != nil || m["disable-copy"] != "true" || m["disable-paste"] != "true" || m["disable-upload"] != "true" || m["disable-download"] != "true" || m["cert-fingerprints"] != "sha256:aa" {
		t.Fatal(m, err)
	}
	if _, bad := m["ignore-cert"]; bad {
		t.Fatal("不可略過憑證檢查")
	}
	q.target.AllowClipboard = true
	if m, _ = rdpParams(q); m["disable-copy"] != "" {
		t.Fatal(m)
	}
}

// TestGuacRecorder 確認操作事件使用 guacd 的時間軸，且拒絕非數字內容。
func TestGuacRecorder(t *testing.T) {
	r, err := newGuacRecorder(t.TempDir(), &Session{ID: "0123456789abcdef", User: "a", Target: "b"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.sync("5000"); err != nil || r.now() < 5000 || r.now() > 6000 {
		t.Fatal(err, r.now())
	}
	if r.input([]string{"key", "65", "1"}) != nil || r.input([]string{"mouse", "1", "2;", "0"}) == nil || r.input([]string{"key"}) == nil {
		t.Fatal("欄位檢查不正確")
	}
}
