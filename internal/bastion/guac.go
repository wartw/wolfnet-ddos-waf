package bastion

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
	"unicode/utf8"
)

// Guacamole 協定的指令格式為「長度.內容,長度.內容,...;」，長度以 Unicode 字元計。
const (
	maxInstr    = 64 << 10 // 單一指令上限；guacd 本身的上限是 8192 字元
	maxElements = 256
)

var (
	errShort = errors.New("指令尚未完整")
	errGuac  = errors.New("Guacamole 協定格式錯誤")
)

// scanInstr 解析 b 開頭的一個指令，回傳它的位元組長度。
// elems 不為 nil 時附加每個欄位的內容；資料不足時回傳 errShort。
func scanInstr(b []byte, elems *[]string) (int, error) {
	i := 0
	for range maxElements {
		n, digits := 0, 0
		for ; ; i++ {
			if i >= len(b) {
				return 0, errShort
			}
			if b[i] == '.' && digits > 0 {
				i++
				break
			}
			if b[i] < '0' || b[i] > '9' || digits >= 5 {
				return 0, errGuac
			}
			n = n*10 + int(b[i]-'0')
			digits++
		}
		start := i
		for ; n > 0; n-- {
			if i >= len(b) || !utf8.FullRune(b[i:]) {
				return 0, errShort
			}
			_, size := utf8.DecodeRune(b[i:])
			i += size
		}
		if i >= len(b) {
			return 0, errShort
		}
		if elems != nil {
			*elems = append(*elems, string(b[start:i]))
		}
		i++
		switch b[i-1] {
		case ';':
			return i, nil
		case ',':
		default:
			return 0, errGuac
		}
	}
	return 0, errGuac
}

// instr 組出一個指令。
func instr(elems ...string) []byte {
	var b bytes.Buffer
	for i, e := range elems {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(e)))
		b.WriteByte('.')
		b.WriteString(e)
	}
	b.WriteByte(';')
	return b.Bytes()
}

// guacStream 從 guacd 讀取資料，每次交出一段由完整指令組成的內容。
type guacStream struct {
	r   io.Reader
	buf []byte
	n   int // buf 中尚未交出的位元組數
	out int // 上次交出的長度，下次讀取前移除
}

// newGuacStream 建立讀取器。
func newGuacStream(r io.Reader) *guacStream { return &guacStream{r: r, buf: make([]byte, 2*maxInstr)} }

// next 回傳目前收到的所有完整指令；內容在下次呼叫前有效。
// each 會收到每個指令的原始內容，回傳錯誤時中止。
func (g *guacStream) next(each func([]byte) error) ([]byte, error) {
	g.n = copy(g.buf, g.buf[g.out:g.n])
	g.out = 0
	for {
		for g.out < g.n {
			size, err := scanInstr(g.buf[g.out:g.n], nil)
			if err == errShort {
				break
			}
			if err != nil {
				return nil, err
			}
			if each != nil {
				if err := each(g.buf[g.out : g.out+size]); err != nil {
					return nil, err
				}
			}
			g.out += size
		}
		if g.out > 0 {
			return g.buf[:g.out], nil
		}
		if g.n >= maxInstr {
			return nil, errGuac
		}
		k, err := g.r.Read(g.buf[g.n:])
		g.n += k
		if k == 0 && err != nil {
			return nil, err
		}
	}
}

// guacHandshake 請 guacd 建立連線：select、回答參數、等待 ready。
// params 只提供有值的參數，guacd 詢問但沒有提供的一律回答空白（使用 guacd 預設值）。
func guacHandshake(c net.Conn, protocol string, width, height, dpi int, params map[string]string) (*guacStream, error) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write(instr("select", protocol)); err != nil {
		return nil, err
	}
	g := newGuacStream(c)
	args, err := g.expect("args")
	if err != nil {
		return nil, err
	}
	if len(args) == 0 {
		return nil, errGuac
	}
	reply := []string{"connect", args[0]} // 第一個參數是協定版本，原樣回覆
	known := map[string]bool{}
	for _, a := range args[1:] {
		known[a] = true
		reply = append(reply, params[a])
	}
	for k := range params {
		if !known[k] { // 例如舊版 guacd 不認得憑證指紋參數：寧可不連，也不要在缺少保護時連線
			return nil, fmt.Errorf("guacd 不支援參數 %s，請使用 1.6.0 以上版本", k)
		}
	}
	msg := bytes.Join([][]byte{
		instr("size", strconv.Itoa(width), strconv.Itoa(height), strconv.Itoa(dpi)),
		instr("audio"), instr("video"), instr("image", "image/png", "image/jpeg", "image/webp"), instr(reply...)}, nil)
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	_, err = g.expect("ready")
	return g, err
}

// expect 讀取單一指令並確認名稱，回傳其參數。只用在一問一答的握手階段。
func (g *guacStream) expect(op string) ([]string, error) {
	var got []string
	_, err := g.next(func(raw []byte) error {
		if got != nil {
			return errGuac
		}
		_, err := scanInstr(raw, &got)
		return err
	})
	if err != nil {
		return nil, err
	}
	if got[0] == "error" && len(got) > 1 {
		return nil, fmt.Errorf("guacd：%s", got[1])
	}
	if got[0] != op {
		return nil, errGuac
	}
	return got[1:], nil
}
