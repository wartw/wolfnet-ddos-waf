package accel

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	// smallJob 以下的工作直接用 CPU，喚醒 GPU 的時間比搜尋還長。
	smallJob   = 32 << 20
	trialSize  = 32 << 20
	trialEvery = 6 * time.Hour    // 隔多久重新比較 CPU 與 GPU
	retryAfter = 10 * time.Minute // GPU 故障後隔多久再試
)

// 使用 GPU 的方式。
const (
	Auto   = "auto"   // 實測比 CPU 快才使用
	Prefer = "prefer" // 只要正常就使用，把 CPU 留給清洗
	Off    = "off"
)

// Status 是加速功能的狀態，供管理介面顯示。
type Status struct {
	Mode    string    `json:"mode"`
	Using   string    `json:"using"` // gpu、cpu；尚未測試時為空
	Reason  string    `json:"reason"`
	Device  *Device   `json:"device"`
	CPURate float64   `json:"cpu_rate"` // 每秒位元組數
	GPURate float64   `json:"gpu_rate"`
	Workers int       `json:"workers"` // CPU 搜尋使用的執行緒數
	Tested  time.Time `json:"tested"`
	Blocks  uint64    `json:"blocks"` // 由 GPU 完成的區塊數
	Faults  uint64    `json:"faults"`
}

// Accel 決定搜尋由 GPU 或 CPU 執行，並在 GPU 出錯時改用 CPU。
type Accel struct {
	path   string
	notify func(level, text string)

	busy sync.Mutex // 同時只有一個工作使用 GPU
	mu   sync.Mutex // 保護 st 與 retry
	st   Status
	// retry 之前不再嘗試 GPU。
	retry time.Time
}

// New 建立加速功能。notify 用來通知 GPU 故障等狀況。
func New(mode, path string, notify func(level, text string)) *Accel {
	a := &Accel{path: path, notify: notify, st: Status{Mode: mode, Workers: cpuWorkers()}}
	if mode == Off {
		a.st.Using, a.st.Reason = "cpu", "設定檔已停用 GPU"
	}
	return a
}

// Status 回傳目前狀態。
func (a *Accel) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.st
}

// Session 是一次搜尋工作，不可同時由多個 goroutine 使用。
type Session struct {
	// Buf 是放資料的緩衝區。使用 GPU 時是共用記憶體，直接讀檔到這裡就不必再複製。
	Buf []byte

	a    *Accel
	set  *Set
	gpu  *gpuConn
	held bool
}

// Open 開始一個工作。size 是預計的資料總量，用來決定值不值得使用 GPU。
func (a *Accel) Open(ctx context.Context, s *Set, size int64) *Session {
	x := &Session{a: a, set: s}
	if size >= smallJob && a.wanted() && a.busy.TryLock() {
		x.held = true
		if g, err := a.connect(ctx, false); err != nil {
			a.fault(ctx, err)
		} else if g != nil {
			x.gpu, x.Buf = g, g.mem[:BlockSize]
			return x
		}
		x.release()
	}
	x.Buf = make([]byte, min(int64(BlockSize), max(size, 1<<20)))
	return x
}

// Scan 搜尋 Buf 的前 n 個位元組，結果依位置排序。GPU 出錯時由 CPU 重做，呼叫者不會察覺。
func (x *Session) Scan(ctx context.Context, n int) ([]Hit, error) {
	if x.gpu != nil {
		hits, err := x.gpu.scan(x.set, n)
		if err == nil {
			x.a.mu.Lock()
			x.a.st.Blocks++
			x.a.mu.Unlock()
			return hits, nil
		}
		if errors.Is(err, ErrTooMany) {
			return nil, err
		}
		if !errors.Is(err, errOverflow) {
			x.a.fault(ctx, err)
			// 共用記憶體在 Close 才釋放，因為 Buf 還在使用。
			x.gpu.conn.Close()
			hits, cerr := x.set.scanCPU(ctx, x.Buf[:n])
			keep := x.gpu
			x.gpu = nil
			// 之後的區塊改用一般記憶體；內容不必保留，呼叫者每次都會重新填入。
			x.Buf = slices.Clone(x.Buf)
			keep.close()
			x.release()
			return hits, cerr
		}
	}
	return x.set.scanCPU(ctx, x.Buf[:n])
}

// UsingGPU 回傳這個工作目前是否由 GPU 執行。
func (x *Session) UsingGPU() bool { return x.gpu != nil }

// Close 結束工作；之後不可再使用 Buf。
func (x *Session) Close() {
	x.Buf = nil
	if x.gpu != nil {
		x.gpu.close()
		x.gpu = nil
	}
	x.release()
}

// release 讓其他工作可以使用 GPU。
func (x *Session) release() {
	if x.held {
		x.held = false
		x.a.busy.Unlock()
	}
}

// wanted 判斷目前是否該嘗試 GPU。
func (a *Accel) wanted() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.Mode == Off {
		return false
	}
	if !a.retry.IsZero() { // 上次故障，時間到了再試
		return time.Now().After(a.retry)
	}
	// 剛測試過而且 CPU 較快，就不必再喚醒 GPU。
	return a.st.Tested.IsZero() || a.st.Using == "gpu" || time.Since(a.st.Tested) > trialEvery
}

// ErrBusy 代表 GPU 正在執行其他工作。
var ErrBusy = errors.New("GPU 正在執行其他工作，請稍後再試")

// Test 立即重新測試，不管先前的結果。
func (a *Accel) Test(ctx context.Context) error {
	if a.Status().Mode == Off {
		return nil
	}
	if !a.busy.TryLock() {
		return ErrBusy
	}
	defer a.busy.Unlock()
	g, err := a.connect(ctx, true)
	if err != nil {
		a.fault(ctx, err)
		return nil
	}
	if g != nil {
		g.close()
	}
	return nil
}

// connect 連上 GPU，必要時先測試。GPU 正常但不該使用時回傳 nil, nil。呼叫者必須持有 busy。
func (a *Accel) connect(ctx context.Context, force bool) (*gpuConn, error) {
	g, err := dialGPU(ctx, a.path)
	if err != nil {
		return nil, err
	}
	st := a.Status()
	if force || st.Device == nil || *st.Device != g.dev || time.Since(st.Tested) > trialEvery {
		if err := a.trial(ctx, g); err != nil {
			g.close()
			return nil, err
		}
	}
	if a.Status().Using != "gpu" {
		g.close()
		return nil, nil
	}
	return g, nil
}

// trial 用同一份資料比較 CPU 與 GPU：結果必須完全相同，並記錄各自的速度。
func (a *Accel) trial(ctx context.Context, g *gpuConn) error {
	set, err := trialData(g.mem[:trialSize])
	if err != nil {
		return err
	}
	want, cpu, err := best(func() ([]Hit, error) { return set.scanCPU(ctx, g.mem[:trialSize]) })
	if err != nil {
		return err
	}
	got, gpu, err := best(func() ([]Hit, error) { return g.scan(set, trialSize) })
	if err != nil {
		return err
	}
	if !slices.Equal(want, got) {
		return fmt.Errorf("測試結果與 CPU 不同（CPU %d 筆、GPU %d 筆）", len(want), len(got))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st := &a.st
	dev := g.dev
	st.Device, st.Tested, st.CPURate, st.GPURate = &dev, time.Now(), trialSize/cpu.Seconds(), trialSize/gpu.Seconds()
	a.retry = time.Time{}
	switch {
	case st.Mode == Prefer:
		st.Using, st.Reason = "gpu", "設定為優先使用 GPU"
	case st.GPURate > st.CPURate:
		st.Using, st.Reason = "gpu", "實測比 CPU 快"
	default:
		st.Using, st.Reason = "cpu", "GPU 正常，但實測沒有比 CPU 快"
	}
	return nil
}

// best 執行三次並取最快的時間，排除第一次的準備時間。
func best(fn func() ([]Hit, error)) (hits []Hit, fastest time.Duration, err error) {
	for range 3 {
		t := time.Now()
		if hits, err = fn(); err != nil {
			return nil, 0, err
		}
		if d := time.Since(t); fastest == 0 || d < fastest {
			fastest = d
		}
	}
	return hits, max(fastest, time.Microsecond), nil
}

// trialData 在 buf 填入測試資料，並回傳要搜尋的字串：一半是亂數、一半是文字，
// 字串埋在不同的對齊位置，包含開頭與結尾。
func trialData(buf []byte) (*Set, error) {
	const words = "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i+8 <= len(buf)/2; i += 8 {
		v := r.Uint64()
		for j := range 8 {
			buf[i+j] = byte(v >> (8 * j))
		}
	}
	for i := len(buf) / 2; i < len(buf); i += len(words) {
		copy(buf[i:], words)
	}
	ps := make([]Pattern, 500)
	for i := range ps {
		b := make([]byte, 6+r.IntN(20))
		for j := range b {
			b[j] = byte('A' + r.IntN(58))
		}
		ps[i] = Pattern{b, i%2 == 0}
		for range 8 {
			copy(buf[r.IntN(len(buf)-len(b)):], b)
		}
	}
	copy(buf, ps[0].Bytes)
	copy(buf[len(buf)-len(ps[1].Bytes):], ps[1].Bytes)
	return Compile(ps)
}

// fault 記錄 GPU 無法使用，隔一段時間再試。沒有安裝 GPU 服務是正常情況，不發出警告。
func (a *Accel) fault(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return // 使用者取消工作，不是 GPU 的問題
	}
	a.mu.Lock()
	first := a.st.Using != "cpu" || a.st.Device != nil
	a.st.Using, a.st.Tested, a.st.GPURate, a.st.Device = "cpu", time.Now(), 0, nil
	a.retry = time.Now().Add(retryAfter)
	if errors.Is(err, os.ErrNotExist) {
		a.st.Reason = "沒有安裝 GPU 服務"
		a.mu.Unlock()
		return
	}
	a.st.Reason = "GPU 無法使用：" + err.Error()
	a.st.Faults++
	a.mu.Unlock()
	if first && a.notify != nil {
		a.notify("warn", fmt.Sprintf("GPU 無法使用，已改用 CPU：%v", err))
	}
}
