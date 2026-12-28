// Package httpx 是管理介面與 RDP 入口共用的 WEB 基礎：HTTPS、安全標頭、登入狀態與 JSON 處理。
// 安全相關的做法只寫在這裡，兩個網站不會各做各的而出現落差。
package httpx

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.org/x/net/netutil"
)

//go:embed shared
var sharedFS embed.FS

// csp 只允許載入本站內容；blob: 圖片是 RDP 畫面解碼所需。
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// APIError 是可以直接顯示給使用者的錯誤。
type APIError struct {
	Code int
	Msg  string
}

// Error 實作 error 介面。
func (e APIError) Error() string { return e.Msg }

// Bad 把一般錯誤包成 400 回應；訊息來自輸入驗證，可以顯示給使用者。
func Bad(err error) error { return APIError{http.StatusBadRequest, err.Error()} }

// WriteJSON 輸出 JSON。
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// WriteError 輸出錯誤；內部錯誤只寫日誌，不把細節回傳給瀏覽器。
func WriteError(w http.ResponseWriter, err error) {
	var e APIError
	if !errors.As(err, &e) {
		slog.Error("WEB 介面內部錯誤", "err", err)
		e = APIError{http.StatusInternalServerError, "系統發生錯誤，詳細內容請看伺服器日誌"}
	}
	WriteJSON(w, e.Code, map[string]string{"error": e.Msg})
}

// Decode 解析 JSON 內容；要求正確的內容類型並拒絕未知欄位。
func Decode(r *http.Request, v any) error {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		return APIError{http.StatusUnsupportedMediaType, "內容類型必須是 application/json"}
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return APIError{http.StatusBadRequest, "輸入格式不正確：" + err.Error()}
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return APIError{http.StatusBadRequest, "輸入格式不正確"}
	}
	return nil
}

// Source 回傳連線來源位址。
func Source(r *http.Request) netip.Addr {
	ap, _ := netip.ParseAddrPort(r.RemoteAddr)
	return ap.Addr().Unmap().WithZone("")
}

// Local 回傳本機收到這個請求的位址。
func Local(r *http.Request) netip.Addr {
	a, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return addrOf(a)
}

// addrOf 取出網路位址中的 IP；無法辨識時回傳零值。
func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort().Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

// Admit 依遠端與本機位址決定是否接受連線。
type Admit func(remote, local netip.Addr) bool

// gated 是會先檢查來源的監聽器。
type gated struct {
	net.Listener
	admit Admit
}

// Accept 只回傳允許的連線；其餘直接重設，不留下等待關閉的連線。
func (g gated) Accept() (net.Conn, error) {
	for {
		c, err := g.Listener.Accept()
		if err != nil || g.admit(addrOf(c.RemoteAddr()), addrOf(c.LocalAddr())) {
			return c, err
		}
		if t, ok := c.(*net.TCPConn); ok {
			t.SetLinger(0)
		}
		c.Close()
	}
}

// Static 掛上網站自己的頁面，以及兩個網站共用的樣式與程式庫。
func Static(mux *http.ServeMux, site embed.FS, dir string) {
	pages, err := fs.Sub(site, dir)
	if err != nil {
		panic(err) // 內嵌檔案在編譯時就已固定
	}
	mux.Handle("GET /", http.FileServerFS(pages))
	mux.Handle("GET /shared/", http.FileServerFS(sharedFS))
}

// Harden 拒絕跨站請求、加上安全標頭並限制請求大小。
func Harden(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		WriteError(w, APIError{http.StatusForbidden, "拒絕來自其他網站的請求"})
	}))
	next = cop.Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		next.ServeHTTP(w, r)
	})
}

// CertSource 依連線選擇憑證；沒有合適的憑證時回傳 nil。
type CertSource func(*tls.ClientHelloInfo) *tls.Certificate

// Serve 啟動 HTTPS 服務直到 ctx 結束。auto 是自動申請的憑證，可為 nil；
// 還沒申請到，或使用 IP 連入時，改用 cert，管理者才不會因為憑證問題而進不來。
// admit 決定是否接受連線，可為 nil；被拒絕的來源在 TLS 交握之前就會中斷。
func Serve(ctx context.Context, listen string, cert tls.Certificate, auto CertSource, admit Admit, h http.Handler) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	if admit != nil {
		ln = gated{ln, admit}
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute,
		IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(i *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if auto != nil {
				if c := auto(i); c != nil {
					return c, nil
				}
			}
			return &cert, nil
		}},
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	stop := context.AfterFunc(ctx, func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			srv.Close()
		}
	})
	defer stop()
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ServePlain 啟動 HTTP 服務直到 ctx 結束；用於網域驗證，以及把訪客轉到 HTTPS。
func ServePlain(ctx context.Context, listen string, h http.Handler) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 5 * time.Minute,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	stop := context.AfterFunc(ctx, func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			srv.Close()
		}
	})
	defer stop()
	if err := srv.Serve(netutil.LimitListener(ln, 10000)); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
