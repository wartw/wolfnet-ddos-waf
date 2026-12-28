//go:build linux && (amd64 || arm64)

// scrubd-gpu 是獨立的 GPU 運算服務，由 systemd 在 scrubd 需要時才啟動，閒置後自動結束。
//
// 顯示卡驅動只會載入這個程序。它以臨時帳號執行，沒有任何特權、網路或寫入檔案的權限，
// 而且只能讀取 scrubd 交給它的資料；就算驅動有漏洞，也碰不到清洗與堡壘機。
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"scrubd/internal/accel"
	"scrubd/internal/opencl"
)

// version 在編譯時由 -ldflags 填入。
var version = "dev"

const (
	idleExit = 5 * time.Minute  // 沒有工作多久後結束，釋放顯示卡
	stuck    = 20 * time.Second // 單一工作最長時間；驅動卡住時只能結束整個程序
)

func main() {
	list := flag.Bool("list", false, "列出可用的顯示卡與測試速度，然後結束")
	device := flag.String("device", "", "只使用名稱包含這段文字的顯示卡；空白代表自動選擇最快的")
	withCPU := flag.Bool("allow-cpu-device", false, "接受以 CPU 模擬的裝置，只供測試")
	listen := flag.String("listen", "", "自行建立 socket，只供測試；平常由 systemd 提供")
	flag.Parse()
	var err error
	if *list {
		err = printDevices(*device, *withCPU)
	} else {
		err = serve(*listen, *device, *withCPU)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "錯誤："+err.Error())
		os.Exit(1)
	}
}

// guarded 執行一項驅動工作；超過時間就結束程序，因為卡在驅動裡的執行緒無法中斷。
func guarded[T any](limit time.Duration, fn func() (T, error)) (T, error) {
	t := time.AfterFunc(limit, func() {
		fmt.Fprintln(os.Stderr, "錯誤：顯示卡驅動沒有回應，結束服務")
		os.Exit(3)
	})
	defer t.Stop()
	return fn()
}

// candidate 是一張通過測試的顯示卡。
type candidate struct {
	dev  opencl.Device
	scan *opencl.Scanner
	rate float64
}

// probe 測試一張顯示卡：確認結果正確並量測速度。
func probe(d opencl.Device) (*candidate, error) {
	s, err := opencl.Open(d)
	if err != nil {
		return nil, err
	}
	c := &candidate{d, s, 0}
	if err := c.measure(); err != nil {
		s.Close()
		return nil, err
	}
	return c, nil
}

// measure 在一整塊資料的開頭、中間與結尾各放一個鍵值，確認都能找到。
func (c *candidate) measure() error {
	const n = accel.BlockSize
	mem := make([]byte, n+4)
	key := []byte("k3y!")
	want := map[uint32]bool{0: true, n/2 + 1: true, n - 4: true}
	for at := range want {
		copy(mem[at:], key)
	}
	if err := c.scan.SetKeys([]uint32{accel.Key(key)}); err != nil {
		return err
	}
	for range 3 {
		t := time.Now()
		got, err := c.scan.Scan(mem, n)
		if err != nil {
			return err
		}
		c.rate = max(c.rate, n/time.Since(t).Seconds())
		ok := len(got) == len(want)
		for _, at := range got {
			ok = ok && want[at]
		}
		if !ok {
			return errors.New("計算結果不正確")
		}
	}
	return nil
}

// devices 載入驅動並列出符合條件的顯示卡。
func devices(name string, withCPU bool) ([]opencl.Device, error) {
	if err := opencl.Load(); err != nil {
		return nil, err
	}
	all, err := opencl.Devices(withCPU)
	if err != nil {
		return nil, err
	}
	var out []opencl.Device
	for _, d := range all {
		if strings.Contains(strings.ToLower(d.Name+" "+d.Platform), strings.ToLower(name)) {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("找不到可用的顯示卡，請確認已安裝支援 OpenCL 的驅動")
	}
	return out, nil
}

// choose 測試所有顯示卡，選出最快的一張。
func choose(name string, withCPU bool) (*candidate, error) {
	ds, err := guarded(stuck, func() ([]opencl.Device, error) { return devices(name, withCPU) })
	if err != nil {
		return nil, err
	}
	var best *candidate
	var errs []error
	for _, d := range ds {
		c, err := guarded(stuck, func() (*candidate, error) { return probe(d) })
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s：%w", d.Name, err))
		case best == nil || c.rate > best.rate:
			if best != nil {
				best.scan.Close()
			}
			best = c
		default:
			c.scan.Close()
		}
	}
	if best == nil {
		return nil, errors.Join(errs...)
	}
	return best, nil
}

// printDevices 列出顯示卡與測試結果，供安裝後確認。
func printDevices(name string, withCPU bool) error {
	fmt.Println("scrubd-gpu", version)
	ds, err := devices(name, withCPU)
	if err != nil {
		return err
	}
	for _, d := range ds {
		c, err := guarded(stuck, func() (*candidate, error) { return probe(d) })
		if err != nil {
			fmt.Printf("%s（%s）：無法使用，%v\n", d.Name, d.Platform, err)
			continue
		}
		fmt.Printf("%s（%s，驅動 %s）：正常，每秒 %.1f GB\n", d.Name, d.Platform, d.Driver, c.rate/1e9)
		c.scan.Close()
	}
	return nil
}

// listener 取得 systemd 交付的 socket；測試時自行建立。
func listener(path string) (*net.UnixListener, error) {
	if path != "" {
		return net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	}
	if os.Getenv("LISTEN_PID") != fmt.Sprint(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("這個程式由 systemd 啟動；要查看顯示卡請執行 scrubd-gpu -list")
	}
	f := os.NewFile(3, "systemd")
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	u, ok := l.(*net.UnixListener)
	if !ok {
		return nil, errors.New("systemd 提供的不是 unix socket")
	}
	return u, nil
}

// serve 逐一服務連線；scrubd 本來就一次只使用一條。
func serve(path, device string, withCPU bool) error {
	l, err := listener(path)
	if err != nil {
		return err
	}
	defer l.Close()
	best, cause := choose(device, withCPU)
	if cause != nil {
		fmt.Fprintln(os.Stderr, "錯誤："+cause.Error())
	} else {
		fmt.Printf("使用 %s，每秒 %.1f GB\n", best.dev.Name, best.rate/1e9)
	}
	for {
		l.SetDeadline(time.Now().Add(idleExit))
		c, err := l.AcceptUnix()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return err
		}
		if best == nil {
			// 沒有可用的顯示卡時，把原因告訴 scrubd 後結束，下次連線再重新尋找。
			accel.WriteMessage(c, accel.OpError, []byte(cause.Error()))
			c.Close()
			return nil
		}
		if err := handle(c, best); err != nil && !errors.Is(err, io.EOF) {
			fmt.Fprintln(os.Stderr, "連線結束："+err.Error())
		}
		debug.FreeOSMemory()
	}
}

// receive 讀取第一則訊息，以及隨附的共用記憶體。
func receive(c *net.UnixConn) (*os.File, error) {
	b, oob := make([]byte, 5), make([]byte, unix.CmsgSpace(4))
	n, on, flags, _, err := c.ReadMsgUnix(b, oob)
	if err != nil {
		return nil, err
	}
	if n != 5 || b[4] != accel.OpHello || flags&unix.MSG_CTRUNC != 0 {
		return nil, errors.New("第一則訊息不正確")
	}
	ms, err := unix.ParseSocketControlMessage(oob[:on])
	if err != nil || len(ms) != 1 {
		return nil, errors.New("沒有收到共用記憶體")
	}
	fds, err := unix.ParseUnixRights(&ms[0])
	if err != nil || len(fds) != 1 {
		return nil, errors.New("共用記憶體的數量不正確")
	}
	return os.NewFile(uintptr(fds[0]), "shared"), nil
}

// handle 服務一條連線直到對方結束。
func handle(c *net.UnixConn, best *candidate) error {
	defer c.Close()
	c.SetDeadline(time.Now().Add(idleExit))
	f, err := receive(c)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < 4096 || fi.Size() > accel.BlockSize+4096 {
		return errors.New("共用記憶體的大小不正確")
	}
	mem, err := unix.Mmap(int(f.Fd()), 0, int(fi.Size()), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	defer unix.Munmap(mem)
	info, err := json.Marshal(best.dev.Device)
	if err != nil {
		return err
	}
	if err := accel.WriteMessage(c, accel.OpHello, info); err != nil {
		return err
	}
	for {
		c.SetDeadline(time.Now().Add(idleExit))
		op, body, err := accel.ReadMessage(c)
		if err != nil {
			return err
		}
		out, err := guarded(stuck, func() ([]byte, error) { return work(best.scan, mem, op, body) })
		if err != nil {
			op, out = accel.OpError, []byte(err.Error())
		}
		if err := accel.WriteMessage(c, op, out); err != nil {
			return err
		}
	}
}

// work 執行一項要求。
func work(s *opencl.Scanner, mem []byte, op byte, body []byte) ([]byte, error) {
	v, err := accel.DecodeWords(body)
	if err != nil {
		return nil, err
	}
	switch op {
	case accel.OpKeys:
		if len(v) == 0 || len(v) > accel.MaxPatterns+1 {
			return nil, errors.New("字串數量不正確")
		}
		return nil, s.SetKeys(v)
	case accel.OpScan:
		if len(v) != 1 {
			return nil, errors.New("搜尋要求不正確")
		}
		at, err := s.Scan(mem, int(v[0]))
		if err != nil {
			return nil, err
		}
		return accel.EncodeWords(at), nil
	}
	return nil, fmt.Errorf("不認得的要求 %d", op)
}
