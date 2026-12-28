//go:build linux && (amd64 || arm64)

// Package opencl 以 OpenCL 執行鍵值搜尋。OpenCL 是 NVIDIA、AMD 與 Intel 都支援的共同標準。
//
// 這個套件會把顯示卡驅動載入目前的程序，因此只能由獨立的 scrubd-gpu 使用，不可用在 scrubd 本體。
package opencl

import (
	_ "embed"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"github.com/ebitengine/purego"

	"scrubd/internal/accel"
)

//go:embed scan.cl
var source string

// OpenCL 標頭檔 CL/cl.h 定義的常數。
const (
	typeCPU         = 1 << 1
	typeGPU         = 1 << 2
	typeAccelerator = 1 << 3

	deviceMaxUnits  = 0x1002
	deviceMaxAlloc  = 0x1010
	deviceMemory    = 0x101F
	deviceLittle    = 0x1026
	deviceAvailable = 0x1027
	deviceName      = 0x102B
	deviceVendor    = 0x102C
	driverVersion   = 0x102D
	platformName    = 0x0902
	buildLog        = 0x1183

	memReadWrite = 1 << 0
	memWriteOnly = 1 << 1
	memReadOnly  = 1 << 2
	memCopyHost  = 1 << 5
)

// handle 是驅動回傳的物件，內容對本程式沒有意義。
type handle = uintptr

// 從 libOpenCL 載入的函式，參數順序與 OpenCL 規格相同。
var (
	clGetPlatformIDs       func(n uint32, out *handle, num *uint32) int32
	clGetPlatformInfo      func(p handle, param uint32, size uintptr, out unsafe.Pointer, ret *uintptr) int32
	clGetDeviceIDs         func(p handle, kind uint64, n uint32, out *handle, num *uint32) int32
	clGetDeviceInfo        func(d handle, param uint32, size uintptr, out unsafe.Pointer, ret *uintptr) int32
	clCreateContext        func(props unsafe.Pointer, n uint32, devs *handle, notify, user uintptr, err *int32) handle
	clCreateCommandQueue   func(c, d handle, props uint64, err *int32) handle
	clCreateProgramSource  func(c handle, n uint32, src *unsafe.Pointer, size *uintptr, err *int32) handle
	clBuildProgram         func(p handle, n uint32, devs *handle, options string, notify, user uintptr) int32
	clGetProgramBuildInfo  func(p, d handle, param uint32, size uintptr, out unsafe.Pointer, ret *uintptr) int32
	clCreateKernel         func(p handle, name string, err *int32) handle
	clSetKernelArg         func(k handle, i uint32, size uintptr, v unsafe.Pointer) int32
	clCreateBuffer         func(c handle, flags uint64, size uintptr, host unsafe.Pointer, err *int32) handle
	clEnqueueWriteBuffer   func(q, m handle, block uint32, off, size uintptr, p unsafe.Pointer, n uint32, wait, ev uintptr) int32
	clEnqueueReadBuffer    func(q, m handle, block uint32, off, size uintptr, p unsafe.Pointer, n uint32, wait, ev uintptr) int32
	clEnqueueNDRangeKernel func(q, k handle, dim uint32, off, global, local *uintptr, n uint32, wait, ev uintptr) int32
	clReleaseMemObject     func(m handle) int32
	clReleaseKernel        func(k handle) int32
	clReleaseProgram       func(p handle) int32
	clReleaseCommandQueue  func(q handle) int32
	clReleaseContext       func(c handle) int32
)

// Load 載入系統的 OpenCL 程式庫。
func Load() error {
	var lib uintptr
	var err error
	for _, name := range []string{"libOpenCL.so.1", "libOpenCL.so"} {
		if lib, err = purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL); err == nil {
			break
		}
	}
	if err != nil {
		return errors.New("找不到 OpenCL 程式庫（libOpenCL.so.1），請安裝顯示卡驅動")
	}
	for _, f := range []struct {
		name string
		fn   any
	}{
		{"clGetPlatformIDs", &clGetPlatformIDs}, {"clGetPlatformInfo", &clGetPlatformInfo},
		{"clGetDeviceIDs", &clGetDeviceIDs}, {"clGetDeviceInfo", &clGetDeviceInfo},
		{"clCreateContext", &clCreateContext}, {"clCreateCommandQueue", &clCreateCommandQueue},
		{"clCreateProgramWithSource", &clCreateProgramSource}, {"clBuildProgram", &clBuildProgram},
		{"clGetProgramBuildInfo", &clGetProgramBuildInfo}, {"clCreateKernel", &clCreateKernel},
		{"clSetKernelArg", &clSetKernelArg}, {"clCreateBuffer", &clCreateBuffer},
		{"clEnqueueWriteBuffer", &clEnqueueWriteBuffer}, {"clEnqueueReadBuffer", &clEnqueueReadBuffer},
		{"clEnqueueNDRangeKernel", &clEnqueueNDRangeKernel}, {"clReleaseMemObject", &clReleaseMemObject},
		{"clReleaseKernel", &clReleaseKernel}, {"clReleaseProgram", &clReleaseProgram},
		{"clReleaseCommandQueue", &clReleaseCommandQueue}, {"clReleaseContext", &clReleaseContext},
	} {
		p, err := purego.Dlsym(lib, f.name)
		if err != nil {
			return fmt.Errorf("OpenCL 程式庫缺少 %s", f.name)
		}
		purego.RegisterFunc(f.fn, p)
	}
	return nil
}

// check 把 OpenCL 的錯誤碼轉成錯誤。
func check(what string, code int32) error {
	if code != 0 {
		return fmt.Errorf("%s 失敗（OpenCL 錯誤 %d）", what, code)
	}
	return nil
}

// Device 是一個可用的運算裝置。
type Device struct {
	accel.Device
	Platform string
	id       handle
}

// text 讀取裝置的文字屬性。
func text(d handle, param uint32) string {
	b := make([]byte, 512)
	var n uintptr
	if clGetDeviceInfo(d, param, uintptr(len(b)), unsafe.Pointer(&b[0]), &n) != 0 || n > uintptr(len(b)) {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(string(b[:n]), "\x00"))
}

// number 讀取裝置的數值屬性；失敗時為 0。
func number[T uint32 | uint64](d handle, param uint32) T {
	var v T
	if clGetDeviceInfo(d, param, unsafe.Sizeof(v), unsafe.Pointer(&v), nil) != 0 {
		return 0
	}
	return v
}

// Devices 列出可用的顯示卡。withCPU 為 true 時也列出以 CPU 模擬的裝置，只供測試。
func Devices(withCPU bool) ([]Device, error) {
	var n uint32
	if code := clGetPlatformIDs(0, nil, &n); code != 0 || n == 0 {
		return nil, errors.New("沒有安裝任何 OpenCL 驅動")
	}
	n = min(n, 32)
	ps := make([]handle, n)
	if err := check("列出驅動", clGetPlatformIDs(n, &ps[0], nil)); err != nil {
		return nil, err
	}
	kind := uint64(typeGPU | typeAccelerator)
	if withCPU {
		kind |= typeCPU
	}
	var out []Device
	for _, p := range ps {
		b := make([]byte, 256)
		var size uintptr
		clGetPlatformInfo(p, platformName, uintptr(len(b)), unsafe.Pointer(&b[0]), &size)
		platform := strings.TrimRight(string(b[:min(size, uintptr(len(b)))]), "\x00")
		var m uint32
		if clGetDeviceIDs(p, kind, 0, nil, &m) != 0 || m == 0 {
			continue
		}
		m = min(m, 64)
		ds := make([]handle, m)
		if clGetDeviceIDs(p, kind, m, &ds[0], nil) != 0 {
			continue
		}
		for _, d := range ds {
			// 資料以小端序直接交給裝置；目前的顯示卡都是小端序。
			if number[uint32](d, deviceAvailable) == 0 || number[uint32](d, deviceLittle) == 0 || number[uint64](d, deviceMaxAlloc) < accel.BlockSize+4096 {
				continue
			}
			out = append(out, Device{accel.Device{Name: text(d, deviceName), Vendor: text(d, deviceVendor), Driver: text(d, driverVersion),
				Memory: number[uint64](d, deviceMemory), Units: number[uint32](d, deviceMaxUnits)}, platform, d})
		}
	}
	return out, nil
}

// Scanner 在一個裝置上執行搜尋，不可同時由多個 goroutine 使用。
type Scanner struct {
	ctx, queue, prog, kernel handle
	data, count, out         handle
	bloom, table             handle
}

// Open 在裝置上編譯程式並配置記憶體。
func Open(d Device) (_ *Scanner, err error) {
	s := &Scanner{}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	var code int32
	s.ctx = clCreateContext(nil, 1, &d.id, 0, 0, &code)
	if err := check("建立運算環境", code); err != nil {
		return nil, err
	}
	s.queue = clCreateCommandQueue(s.ctx, d.id, 0, &code)
	if err := check("建立工作佇列", code); err != nil {
		return nil, err
	}
	src := append([]byte(source), 0)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&src[0])
	ptr, size := unsafe.Pointer(&src[0]), uintptr(len(source))
	s.prog = clCreateProgramSource(s.ctx, 1, &ptr, &size, &code)
	if err := check("載入運算程式", code); err != nil {
		return nil, err
	}
	if code := clBuildProgram(s.prog, 1, &d.id, fmt.Sprintf("-DBLOOM_BITS=%d", accel.BloomBits), 0, 0); code != 0 {
		b := make([]byte, 4096)
		var n uintptr
		clGetProgramBuildInfo(s.prog, d.id, buildLog, uintptr(len(b)), unsafe.Pointer(&b[0]), &n)
		return nil, fmt.Errorf("編譯運算程式失敗（OpenCL 錯誤 %d）：%s", code, strings.TrimRight(string(b[:min(n, uintptr(len(b)))]), "\x00\n"))
	}
	s.kernel = clCreateKernel(s.prog, "scan", &code)
	if err := check("建立運算核心", code); err != nil {
		return nil, err
	}
	for _, b := range []struct {
		to    *handle
		flags uint64
		size  uintptr
	}{{&s.data, memReadOnly, accel.BlockSize + 64}, {&s.count, memReadWrite, 4}, {&s.out, memWriteOnly, 4 * accel.MaxCandidates}} {
		*b.to = clCreateBuffer(s.ctx, b.flags, b.size, nil, &code)
		if err := check("配置顯示卡記憶體", code); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// SetKeys 設定要尋找的鍵值。
func (s *Scanner) SetKeys(keys []uint32) error {
	table := accel.Table(keys)
	for _, b := range []struct {
		to   *handle
		data []uint32
	}{{&s.bloom, accel.Bloom(keys)}, {&s.table, table}} {
		var code int32
		m := clCreateBuffer(s.ctx, memReadOnly|memCopyHost, uintptr(4*len(b.data)), unsafe.Pointer(&b.data[0]), &code)
		if err := check("載入字串", code); err != nil {
			return err
		}
		if *b.to != 0 {
			clReleaseMemObject(*b.to)
		}
		*b.to = m
	}
	mask, capacity := uint32(len(table)-1), uint32(accel.MaxCandidates)
	for i, a := range []struct {
		size uintptr
		p    unsafe.Pointer
	}{{8, unsafe.Pointer(&s.data)}, {8, unsafe.Pointer(&s.bloom)}, {8, unsafe.Pointer(&s.table)}, {4, unsafe.Pointer(&mask)},
		{8, unsafe.Pointer(&s.count)}, {8, unsafe.Pointer(&s.out)}, {4, unsafe.Pointer(&capacity)}} {
		if err := check("設定參數", clSetKernelArg(s.kernel, uint32(i), a.size, a.p)); err != nil {
			return err
		}
	}
	return nil
}

// Scan 搜尋 mem 的前 n 個位元組，回傳鍵值出現的位置，沒有排序。
// n 必須是 4 的倍數，而且 mem 至少要多 4 個位元組。結果達到 MaxCandidates 筆代表已經滿了。
func (s *Scanner) Scan(mem []byte, n int) ([]uint32, error) {
	if s.table == 0 {
		return nil, errors.New("尚未設定字串")
	}
	if n < 4 || n%4 != 0 || n+4 > len(mem) || n+4 > accel.BlockSize+64 {
		return nil, fmt.Errorf("資料長度 %d 不合理", n)
	}
	var found uint32
	global := uintptr(n / 4)
	if err := check("傳送資料", clEnqueueWriteBuffer(s.queue, s.data, 1, 0, uintptr(n+4), unsafe.Pointer(&mem[0]), 0, 0, 0)); err != nil {
		return nil, err
	}
	if err := check("清除計數", clEnqueueWriteBuffer(s.queue, s.count, 1, 0, 4, unsafe.Pointer(&found), 0, 0, 0)); err != nil {
		return nil, err
	}
	if err := check("執行運算", clEnqueueNDRangeKernel(s.queue, s.kernel, 1, nil, &global, nil, 0, 0, 0)); err != nil {
		return nil, err
	}
	if err := check("讀取計數", clEnqueueReadBuffer(s.queue, s.count, 1, 0, 4, unsafe.Pointer(&found), 0, 0, 0)); err != nil {
		return nil, err
	}
	out := make([]uint32, min(found, accel.MaxCandidates))
	if len(out) == 0 {
		return out, nil
	}
	return out, check("讀取結果", clEnqueueReadBuffer(s.queue, s.out, 1, 0, uintptr(4*len(out)), unsafe.Pointer(&out[0]), 0, 0, 0))
}

// Close 釋放顯示卡資源。
func (s *Scanner) Close() {
	for _, m := range []handle{s.data, s.count, s.out, s.bloom, s.table} {
		if m != 0 {
			clReleaseMemObject(m)
		}
	}
	if s.kernel != 0 {
		clReleaseKernel(s.kernel)
	}
	if s.prog != 0 {
		clReleaseProgram(s.prog)
	}
	if s.queue != 0 {
		clReleaseCommandQueue(s.queue)
	}
	if s.ctx != 0 {
		clReleaseContext(s.ctx)
	}
	*s = Scanner{}
}
