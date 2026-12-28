//go:build linux

package accel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	helloTimeout = 60 * time.Second // 第一次連線時，驅動要初始化並編譯程式
	scanTimeout  = 15 * time.Second
	// guardZone 是放在資料之後的檢查點所占的空間。
	guardZone = 64
)

// gpuConn 是與 scrubd-gpu 的一條連線，以及兩邊共用的記憶體。
type gpuConn struct {
	conn   *net.UnixConn
	mem    []byte
	dev    Device
	set    *Set
	canary uint32
}

// dialGPU 連上 scrubd-gpu 並交出共用記憶體。沒有安裝或沒有可用的 GPU 時回傳錯誤。
func dialGPU(ctx context.Context, path string) (*gpuConn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	g := &gpuConn{conn: c.(*net.UnixConn)}
	mem, shared, err := sharedMemory(BlockSize + guardZone)
	if err != nil {
		g.close()
		return nil, err
	}
	defer shared.Close()
	g.mem = mem
	g.conn.SetDeadline(time.Now().Add(helloTimeout))
	msg := []byte{1, 0, 0, 0, OpHello}
	if _, _, err := g.conn.WriteMsgUnix(msg, unix.UnixRights(int(shared.Fd())), nil); err != nil {
		g.close()
		return nil, err
	}
	b, err := g.reply(OpHello)
	if err == nil {
		err = json.Unmarshal(b, &g.dev)
	}
	if err != nil {
		g.close()
		return nil, err
	}
	return g, nil
}

// sharedMemory 建立共用記憶體。交給對方的是唯讀的檔案，大小也已鎖定，
// 對方無法竄改內容，也無法縮小檔案讓主程式當掉。
func sharedMemory(size int) ([]byte, *os.File, error) {
	fd, err := unix.MemfdCreate("scrubd-gpu", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(fd)
	if err := errors.Join(unix.Fchmod(fd, 0o600), unix.Ftruncate(fd, int64(size))); err != nil {
		return nil, nil, err
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL); err != nil {
		return nil, nil, err
	}
	ro, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return nil, nil, err
	}
	mem, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		ro.Close()
		return nil, nil, err
	}
	return mem, ro, nil
}

// close 結束連線並釋放共用記憶體；之後不可再使用 mem。
func (g *gpuConn) close() {
	g.conn.Close()
	if g.mem != nil {
		unix.Munmap(g.mem)
		g.mem = nil
	}
}

// reply 讀取回覆並確認種類。
func (g *gpuConn) reply(want byte) ([]byte, error) {
	op, b, err := ReadMessage(g.conn)
	if err != nil {
		return nil, err
	}
	if op == OpError {
		return nil, errors.New(strings.ToValidUTF8(string(b[:min(len(b), 600)]), ""))
	}
	if op != want {
		return nil, fmt.Errorf("回覆種類 %d 不正確", op)
	}
	return b, nil
}

// load 送出要搜尋的鍵值，並加入一個隨機的檢查點。
func (g *gpuConn) load(s *Set) error {
	if g.set == s {
		return nil
	}
	for {
		var r [4]byte
		rand.Read(r[:])
		g.canary = Key(r[:])
		if s.refs[g.canary] == nil {
			break
		}
	}
	g.conn.SetDeadline(time.Now().Add(scanTimeout))
	if err := WriteMessage(g.conn, OpKeys, EncodeWords(append(slices.Clone(s.keys), g.canary))); err != nil {
		return err
	}
	if _, err := g.reply(OpKeys); err != nil {
		return err
	}
	g.set = s
	return nil
}

// errOverflow 代表候選太多，這個區塊改由 CPU 處理；GPU 本身沒有故障。
var errOverflow = errors.New("候選位置過多")

// scan 讓 GPU 搜尋 mem 的前 n 個位元組，再由 CPU 確認每個位置。
func (g *gpuConn) scan(s *Set, n int) ([]Hit, error) {
	if err := g.load(s); err != nil {
		return nil, err
	}
	// 檢查點與資料隔開，且清空其餘空間，避免讀到上一個區塊留下的內容。
	clear(g.mem[n : n+guardZone])
	mark := (n+3)&^3 + 8
	binary.LittleEndian.PutUint32(g.mem[mark:], g.canary)
	g.conn.SetDeadline(time.Now().Add(scanTimeout))
	if err := WriteMessage(g.conn, OpScan, EncodeWords([]uint32{uint32((n+3)&^3 + 16)})); err != nil {
		return nil, err
	}
	b, err := g.reply(OpScan)
	if err != nil {
		return nil, err
	}
	at, err := DecodeWords(b)
	if err != nil {
		return nil, err
	}
	if len(at) >= MaxCandidates {
		return nil, errOverflow
	}
	var hits []Hit
	seen := false
	for _, p := range at {
		if int(p) == mark {
			seen = true
			continue
		}
		if hits = s.verify(g.mem[:n], int(p), hits); len(hits) > MaxHits {
			return nil, ErrTooMany
		}
	}
	if !seen {
		return nil, errors.New("GPU 沒有找到檢查點，計算結果不可信")
	}
	return sorted(hits), nil
}
