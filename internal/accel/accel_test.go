//go:build linux

package accel

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// naive 用最直接的方式搜尋，當作標準答案。
func naive(ps []Pattern, data []byte) []Hit {
	var out []Hit
	// 不用 bytes.ToLower：它會把不是 UTF-8 的位元組換成別的內容。
	low := slices.Clone(data)
	lower(low)
	for i, p := range ps {
		in, want := data, p.Bytes
		if p.NoCase {
			in, want = low, slices.Clone(want)
			lower(want)
		}
		for at := 0; at+len(want) <= len(in); at++ {
			if bytes.Equal(in[at:at+len(want)], want) {
				out = append(out, Hit{at, i})
			}
		}
	}
	return sorted(out)
}

// mustCompile 編譯字串，失敗時結束測試。
func mustCompile(t testing.TB, ps ...Pattern) *Set {
	t.Helper()
	s, err := Compile(ps)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// randomCase 產生只有少數幾種位元組的資料與字串，讓重疊、大小寫與邊界的情況大量出現。
func randomCase(r *rand.Rand) ([]Pattern, []byte) {
	const alphabet = "aAbB\x00\xff @`"
	gen := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		return b
	}
	ps := make([]Pattern, 1+r.IntN(20))
	for i := range ps {
		ps[i] = Pattern{gen(4 + r.IntN(4)), r.IntN(2) == 0}
	}
	return ps, gen(r.IntN(3000))
}

func TestScanMatchesNaive(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 300 {
		ps, data := randomCase(r)
		got, err := mustCompile(t, ps...).scanCPU(t.Context(), data)
		if err != nil {
			t.Fatal(err)
		}
		if want := naive(ps, data); !slices.Equal(got, want) {
			t.Fatalf("結果不同：得到 %d 筆，應為 %d 筆", len(got), len(want))
		}
	}
}

// TestChunkBoundary 確認跨越工作區塊的字串不會漏掉或重複。
func TestChunkBoundary(t *testing.T) {
	data := make([]byte, 3*chunk+1)
	p := Pattern{[]byte("boundary-pattern"), false}
	var want []Hit
	for _, at := range []int{0, chunk - 15, chunk + 40, 2*chunk - 1, len(data) - 16} {
		copy(data[at:], p.Bytes)
		want = append(want, Hit{at, 0})
	}
	got, err := mustCompile(t, p).scanCPU(t.Context(), data)
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
}

func TestCompileRejects(t *testing.T) {
	for _, ps := range [][]Pattern{nil, {{[]byte("abc"), false}}, {{make([]byte, MaxPattern+1), false}}, make([]Pattern, MaxPatterns+1)} {
		if _, err := Compile(ps); err == nil {
			t.Error("應該拒絕不合法的字串")
		}
	}
}

func FuzzReadMessage(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 1})
	f.Add([]byte{255, 255, 255, 255, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, body, err := ReadMessage(bytes.NewReader(b))
		if err == nil {
			DecodeWords(body)
		}
	})
}

// helper 啟動真正的 scrubd-gpu。需要安裝任一種 OpenCL 驅動，沒有時略過。
func helper(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	bin, sock := filepath.Join(dir, "scrubd-gpu"), filepath.Join(dir, "s")
	c := exec.Command("go", "build", "-o", bin, "scrubd/cmd/scrubd-gpu")
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%s", b)
	}
	if b, err := exec.Command(bin, "-list", "-allow-cpu-device").CombinedOutput(); err != nil || !strings.Contains(string(b), "正常") {
		t.Skipf("這台主機沒有 OpenCL：%s", b)
	}
	c = exec.Command(bin, "-listen", sock, "-allow-cpu-device")
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	for range 300 {
		if _, err := os.Stat(sock); err == nil {
			return sock
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("scrubd-gpu 沒有啟動")
	return ""
}

// TestOpenCLMatchesCPU 用真正的 OpenCL 執行亂數測試，結果必須與標準答案完全相同。
func TestOpenCLMatchesCPU(t *testing.T) {
	g, err := dialGPU(t.Context(), helper(t))
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	t.Logf("裝置：%+v", g.dev)
	r := rand.New(rand.NewPCG(5, 6))
	for range 200 {
		ps, data := randomCase(r)
		n := copy(g.mem, data)
		got, err := g.scan(mustCompile(t, ps...), n)
		if err != nil {
			t.Fatal(err)
		}
		if want := naive(ps, data); !slices.Equal(got, want) {
			t.Fatalf("結果不同：得到 %d 筆，應為 %d 筆", len(got), len(want))
		}
	}
	// 整塊滿載，並使用大量字串。
	set, err := trialData(g.mem[:BlockSize])
	if err != nil {
		t.Fatal(err)
	}
	want, _ := set.scanCPU(t.Context(), g.mem[:BlockSize])
	got, err := g.scan(set, BlockSize)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("滿載時結果不同：%d／%d，%v", len(got), len(want), err)
	}
	// 候選過多時要明確回報，不可以給出不完整的結果。
	clear(g.mem[:BlockSize])
	if _, err := g.scan(mustCompile(t, Pattern{make([]byte, 8), false}), BlockSize); err != errOverflow {
		t.Fatal("應該回報候選過多：", err)
	}
	// 發生過候選過多之後仍要能正常使用。
	copy(g.mem[100:], "needle")
	if got, err := g.scan(mustCompile(t, Pattern{[]byte("needle"), false}), 4096); err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
}

// TestSharedMemoryReadOnly 確認對方拿到的共用記憶體不能寫入，也不能縮小。
func TestSharedMemoryReadOnly(t *testing.T) {
	mem, f, err := sharedMemory(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(mem)
	defer f.Close()
	fd := int(f.Fd())
	if _, err := unix.Mmap(fd, 0, 4096, unix.PROT_WRITE, unix.MAP_SHARED); err == nil {
		t.Error("不應該能以寫入模式對應")
	}
	if unix.Ftruncate(fd, 0) == nil {
		t.Error("不應該能縮小")
	}
	if fi, _ := f.Stat(); fi.Mode().Perm() != 0o600 {
		t.Error("權限過寬", fi.Mode())
	}
}

// fakeGPU 模擬行為異常的 scrubd-gpu。scan 收到共用記憶體內容，回傳候選位置；回傳 nil 代表斷線。
func fakeGPU(t *testing.T, scan func(call int, mem []byte, keys []uint32) []uint32) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	calls := 0
	serve := func(c *net.UnixConn) {
		defer c.Close()
		b, oob := make([]byte, 5), make([]byte, unix.CmsgSpace(4))
		_, n, _, _, err := c.ReadMsgUnix(b, oob)
		if err != nil {
			return
		}
		ms, _ := unix.ParseSocketControlMessage(oob[:n])
		fds, _ := unix.ParseUnixRights(&ms[0])
		defer unix.Close(fds[0])
		mem, err := unix.Mmap(fds[0], 0, BlockSize+guardZone, unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			t.Error(err)
			return
		}
		defer unix.Munmap(mem)
		j, _ := json.Marshal(Device{Name: "fake"})
		WriteMessage(c, OpHello, j)
		var keys []uint32
		for {
			op, body, err := ReadMessage(c)
			if err != nil {
				return
			}
			v, _ := DecodeWords(body)
			if op == OpKeys {
				keys = v
				WriteMessage(c, op, nil)
				continue
			}
			calls++
			out := scan(calls, mem[:v[0]], keys)
			if out == nil {
				return
			}
			WriteMessage(c, OpScan, EncodeWords(out))
		}
	}
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			serve(c)
		}
	}()
	return sock
}

// honest 是正確的實作：找出所有鍵值的位置。
func honest(mem []byte, keys []uint32) []uint32 {
	bloom, m := Bloom(keys), map[uint32]bool{}
	for _, k := range keys {
		m[k] = true
	}
	out := []uint32{}
	for i := 0; i+4 <= len(mem); i++ {
		k := Key(mem[i:])
		if h := k * hashMul >> (32 - BloomBits); bloom[h>>5]>>(h&31)&1 != 0 && m[k] {
			out = append(out, uint32(i))
		}
	}
	return out
}

// runJob 執行一個工作：每個區塊的第 1000 個位元組放一個字串，每次都應該剛好找到一筆。
func runJob(t *testing.T, a *Accel, blocks int) (usedGPU bool) {
	t.Helper()
	s := a.Open(t.Context(), mustCompile(t, Pattern{[]byte("needle"), false}), smallJob)
	defer s.Close()
	usedGPU = s.UsingGPU()
	for range blocks {
		clear(s.Buf[:1<<20])
		copy(s.Buf[1000:], "needle")
		got, err := s.Scan(t.Context(), 1<<20)
		if err != nil || !slices.Equal(got, []Hit{{1000, 0}}) {
			t.Fatalf("結果不正確：%v %v", got, err)
		}
	}
	return usedGPU
}

// TestFaults 確認 GPU 出現各種異常時，結果依然正確，並改用 CPU。
func TestFaults(t *testing.T) {
	for name, tc := range map[string]struct {
		scan   func(call int, mem []byte, keys []uint32) []uint32
		faults uint64
	}{
		"正常": {func(_ int, m []byte, k []uint32) []uint32 { return honest(m, k) }, 0},
		"捏造位置": {func(_ int, m []byte, k []uint32) []uint32 {
			return append(honest(m, k), 0, 5, 1<<31, 1<<32-1, uint32(len(m)), uint32(len(m)-1))
		}, 0},
		"重複回報": {func(_ int, m []byte, k []uint32) []uint32 { h := honest(m, k); return append(h, h...) }, 0},
		"中途斷線": {func(n int, m []byte, k []uint32) []uint32 {
			if n > 4 {
				return nil
			}
			return honest(m, k)
		}, 1},
		"什麼都沒找到": {func(n int, m []byte, k []uint32) []uint32 {
			if n > 4 {
				return []uint32{}
			}
			return honest(m, k)
		}, 1},
		"一開始就算錯": {func(n int, m []byte, k []uint32) []uint32 { h := honest(m, k); return append(h[:3:3], h[len(h)-1]) }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var notes []string
			a := New(Prefer, fakeGPU(t, tc.scan), func(_, s string) { notes = append(notes, s) })
			runJob(t, a, 4)
			st := a.Status()
			if st.Faults != tc.faults || len(notes) != int(tc.faults) {
				t.Fatalf("故障次數 %d，應為 %d；%v", st.Faults, tc.faults, notes)
			}
			if (st.Using == "gpu") != (tc.faults == 0) {
				t.Fatalf("狀態不正確：%+v", st)
			}
			// 故障後的下一個工作直接使用 CPU，不再嘗試。
			if used := runJob(t, a, 1); used != (tc.faults == 0) {
				t.Fatal("故障後不應再使用 GPU")
			}
		})
	}
}

// TestNoService 確認沒有安裝 GPU 服務時照常使用 CPU，而且不發出警告。
func TestNoService(t *testing.T) {
	a := New(Auto, filepath.Join(t.TempDir(), "none"), func(_, s string) { t.Error("不應該警告：", s) })
	if runJob(t, a, 1) {
		t.Fatal("不可能使用 GPU")
	}
	if st := a.Status(); st.Using != "cpu" || st.Faults != 0 {
		t.Fatalf("%+v", st)
	}
}

// TestCancel 確認取消工作時會回報，而且不會誤認為 GPU 故障。
func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a := New(Off, "", nil)
	s := a.Open(ctx, mustCompile(t, Pattern{[]byte("needle"), false}), 1)
	defer s.Close()
	if _, err := s.Scan(ctx, 100); err == nil {
		t.Fatal("應該回報已取消")
	}
}

// TestMainBinaryHasNoDriver 確認主程式沒有引用會載入驅動的套件；
// 這會破壞 CGO_ENABLED=0 的前提，讓 XDP 載入後無法放棄權限。
func TestMainBinaryHasNoDriver(t *testing.T) {
	b, err := exec.Command("go", "list", "-deps", "scrubd/cmd/scrubd").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"purego", "scrubd/internal/opencl"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("scrubd 不可引用 %s", bad)
		}
	}
}

// BenchmarkCPU 量測 CPU 搜尋的速度。
func BenchmarkCPU(b *testing.B) {
	buf := make([]byte, trialSize)
	set, err := trialData(buf)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(trialSize)
	for b.Loop() {
		set.scanCPU(b.Context(), buf)
	}
}
