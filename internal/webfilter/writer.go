package webfilter

import (
	"bufio"
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// reqInfo 是處理單一請求期間共用的資料。
type reqInfo struct {
	id     string
	site   *site
	src    netip.Addr
	uri    string // 原始網址，供紀錄使用
	passed bool   // 已通過 WAF 並交給後端
}

type infoKey struct{}

// infoOf 取出請求附帶的資料。
func infoOf(ctx context.Context) *reqInfo {
	i, _ := ctx.Value(infoKey{}).(*reqInfo)
	return i
}

const (
	writeBudget = 5 * time.Minute // 回應的基本時限
	minRate     = 4096            // 大型下載超過基本時限後，仍須維持的平均速度（位元組／秒）
	budgetStep  = 1 << 20         // 每送出多少內容就重新計算時限
)

// writer 包住回應：WAF 阻擋時補上說明頁面，並讓正常的大型下載不會被固定時限切斷。
type writer struct {
	http.ResponseWriter
	info    *reqInfo
	start   time.Time
	sent    int64
	next    int64
	blocked bool
}

// WriteHeader 送出狀態碼；請求還沒交給後端就要回應，代表被 WAF 擋下。
func (w *writer) WriteHeader(code int) {
	if w.info.passed || code < 400 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.blocked = true
	blockPage(w.ResponseWriter, code, w.info.id)
}

// Write 送出內容，並依已送出的量延長時限；速度過慢的連線仍會中斷，避免被用來佔住資源。
func (w *writer) Write(b []byte) (int, error) {
	if w.blocked {
		return len(b), nil
	}
	n, err := w.ResponseWriter.Write(b)
	w.sent += int64(n)
	if w.sent >= w.next+budgetStep {
		w.next = w.sent
		end := w.start.Add(writeBudget + time.Duration(w.sent/minRate)*time.Second)
		http.NewResponseController(w.ResponseWriter).SetWriteDeadline(end)
	}
	return n, err
}

// Flush 立即送出緩衝的內容。
func (w *writer) Flush() { http.NewResponseController(w.ResponseWriter).Flush() }

// Unwrap 讓標準函式庫可以取得底層的回應。
func (w *writer) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// hijackWriter 另外支援 WebSocket 接手連線；HTTP/2 沒有這個功能，所以分成兩種。
type hijackWriter struct {
	*writer
	h http.Hijacker
}

// Hijack 交出底層連線。
func (w hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { return w.h.Hijack() }

// newWriter 依底層是否支援接手連線選擇包裝方式。
func newWriter(w http.ResponseWriter, info *reqInfo) http.ResponseWriter {
	x := &writer{ResponseWriter: w, info: info, start: time.Now()}
	if h, ok := w.(http.Hijacker); ok {
		return hijackWriter{x, h}
	}
	return x
}

// blockPage 顯示阻擋說明。編號與攻擊紀錄相同，但不透露是哪條規則，以免協助攻擊者試探。
func blockPage(w http.ResponseWriter, code int, id string) {
	title, text := "這個請求已被阻擋", "內容觸發了網站的安全規則。如果你認為這是誤判，請把下面的編號告訴網站管理者。"
	if code == http.StatusRequestEntityTooLarge {
		title, text = "上傳的內容過大", "請縮小檔案後再試，或聯絡網站管理者。"
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	h.Del("Content-Length")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>%s</title>`+
		`<style>body{font:16px/1.7 system-ui,sans-serif;max-width:560px;margin:15vh auto;padding:0 20px;color:#222}code{background:#eee;padding:2px 6px;border-radius:4px}</style>`+
		`<h1>%s</h1><p>%s</p><p>編號：<code>%s</code></p></html>`, title, title, text, html.EscapeString(id))
}
