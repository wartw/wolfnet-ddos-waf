package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// peerKey 是連線者的使用者編號在 context 中的鍵。
type peerKey struct{}

// listen 建立控制用的通訊端。任何人都能連線，但連線者的身分由核心確認，只回應指定的使用者。
func listen(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o666)
}

// peer 向核心查詢連線者的使用者編號。
func peer(ctx context.Context, c net.Conn) context.Context {
	uid := -1
	if u, ok := c.(*net.UnixConn); ok {
		if raw, err := u.SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) {
				if x, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
					uid = int(x.Uid)
				}
			})
		}
	}
	return context.WithValue(ctx, peerKey{}, uid)
}

// routes 是控制介面。狀態包含 AdGuard Home 的密碼，因此只回應指定的使用者。
func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /state", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(s.state()) })
	m.HandleFunc("POST /change", func(w http.ResponseWriter, r *http.Request) {
		var c Change
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if err := d.Decode(&c); err != nil {
			http.Error(w, "格式不正確", http.StatusBadRequest)
			return
		}
		if err := s.apply(c); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(s.state())
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if uid, _ := r.Context().Value(peerKey{}).(int); uid != s.o.UID {
			http.Error(w, "沒有權限", http.StatusForbidden)
			return
		}
		m.ServeHTTP(w, r)
	})
}

// Link 是主程式這一端，用來查詢狀態與下達指令。
type Link struct{ http *http.Client }

// NewLink 建立連到 scrubd-dns 服務的用戶端。
func NewLink(socket string) *Link {
	return &Link{&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}}}}
}

// call 呼叫控制介面。
func (l *Link) call(ctx context.Context, method, path string, in any) (State, error) {
	var st State
	b, err := json.Marshal(in)
	if err != nil {
		return st, err
	}
	r, err := http.NewRequestWithContext(ctx, method, "http://dns"+path, bytes.NewReader(b))
	if err != nil {
		return st, err
	}
	res, err := l.http.Do(r)
	if err != nil {
		return st, fmt.Errorf("DNS 服務（scrubd-dns）沒有回應：%w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		m, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return st, errors.New("DNS 服務：" + strings.TrimSpace(string(m)))
	}
	return st, json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&st)
}

// State 查詢目前狀態。
func (l *Link) State(ctx context.Context) (State, error) {
	return l.call(ctx, http.MethodGet, "/state", nil)
}

// Change 下達變更；立即返回，實際動作在背景執行。
func (l *Link) Change(ctx context.Context, c Change) (State, error) {
	return l.call(ctx, http.MethodPost, "/change", c)
}

// healthy 確認 API 正常，而且真的能回答 DNS 查詢。檢查不經過上游，對外線路中斷不算失敗。
func healthy(ctx context.Context, url, password string, port int) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/control/status", nil)
	if err != nil {
		return err
	}
	r.SetBasicAuth(User, password)
	res, err := (&http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}).Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var st struct {
		Running bool `json:"running"`
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("API 回應 %d", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&st); err != nil {
		return err
	}
	if !st.Running {
		return errors.New("DNS 服務沒有執行")
	}
	return ask(ctx, port)
}

// ask 送出一個 DNS 查詢並等待任何有效的回應。這個網域專供健康檢查，由 AdGuard Home 自己回答，對外線路不通時也能使用。
func ask(ctx context.Context, port int) error {
	name := dnsmessage.MustNewName("healthcheck.adguardhome.test.")
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 4711, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := q.Pack()
	if err != nil {
		return err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	defer c.Close()
	if t, ok := ctx.Deadline(); ok {
		c.SetDeadline(t)
	}
	if _, err := c.Write(b); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return fmt.Errorf("沒有回答 DNS 查詢：%w", err)
	}
	var a dnsmessage.Message
	if err := a.Unpack(buf[:n]); err != nil || a.ID != 4711 || !a.Response {
		return errors.New("DNS 回應不正確")
	}
	return nil
}

// lockThread 讓目前的 goroutine 固定在同一個執行緒。
func lockThread() { runtime.LockOSThread() }

// lastLines 保留程式最後的輸出，啟動失敗時用來說明原因。
type lastLines struct {
	mu  sync.Mutex
	b   []byte
	off bool
}

// Write 實作 io.Writer。
func (l *lastLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.off {
		l.b = append(l.b, p...)
		if len(l.b) > 2000 {
			l.b = l.b[len(l.b)-2000:]
		}
	}
	return len(p), nil
}

// quiet 在啟動成功後停止保留，查詢內容不會寫進日誌。
func (l *lastLines) quiet() {
	l.mu.Lock()
	l.b, l.off = nil, true
	l.mu.Unlock()
}

// String 優先回傳錯誤訊息的部分。
func (l *lastLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := strings.Split(strings.TrimSpace(string(l.b)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if x := strings.ToLower(lines[i]); strings.Contains(x, "fatal") || strings.Contains(x, "panic") || strings.Contains(x, "error") {
			return strings.TrimSpace(lines[i])
		}
	}
	return strings.TrimSpace(lines[len(lines)-1])
}
