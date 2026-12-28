package accel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// scrubd 與 scrubd-gpu 之間的協定。每則訊息是 4 個位元組的長度加上內容，內容的第一個位元組是種類。
// 要搜尋的資料放在共用記憶體，不經過 socket。
const (
	// Socket 是 scrubd-gpu 的位址，由 systemd 建立，只有 root 能連線。
	Socket = "/run/scrubd-gpu.sock"
	// BlockSize 是一次交給 GPU 的資料上限；OpenCL 規定裝置至少能配置 128 MB。
	BlockSize = 64 << 20
	// MaxCandidates 是 GPU 每次最多回報的候選位置；超過就由 CPU 處理該區塊。
	MaxCandidates = 1 << 20

	OpHello = 1 // 附上共用記憶體；回覆裝置資訊（JSON）
	OpKeys  = 2 // 設定鍵值；回覆空白
	OpScan  = 3 // 搜尋共用記憶體的前 n 個位元組；回覆候選位置
	OpError = 255

	maxMessage = 1 + 4*MaxCandidates
)

// Device 是 scrubd-gpu 選用的顯示卡。
type Device struct {
	Name   string `json:"name"`
	Vendor string `json:"vendor"`
	Driver string `json:"driver"`
	Memory uint64 `json:"memory"`
	Units  uint32 `json:"units"`
}

// WriteMessage 寫出一則訊息。
func WriteMessage(w io.Writer, op byte, body []byte) error {
	b := make([]byte, 5, 5+len(body))
	binary.LittleEndian.PutUint32(b, uint32(1+len(body)))
	b[4] = op
	_, err := w.Write(append(b, body...))
	return err
}

// ReadMessage 讀取一則訊息；長度不合理時回傳錯誤。
func ReadMessage(r io.Reader) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.LittleEndian.Uint32(h[:])
	if n == 0 || n > maxMessage {
		return 0, nil, fmt.Errorf("訊息長度 %d 不合理", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return b[0], b[1:], nil
}

// EncodeWords 把整數轉成位元組。
func EncodeWords(v []uint32) []byte {
	b := make([]byte, 0, 4*len(v))
	for _, x := range v {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

// DecodeWords 把位元組轉回整數。
func DecodeWords(b []byte) ([]uint32, error) {
	if len(b)%4 != 0 {
		return nil, errors.New("訊息長度不是 4 的倍數")
	}
	v := make([]uint32, len(b)/4)
	for i := range v {
		v[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return v, nil
}
