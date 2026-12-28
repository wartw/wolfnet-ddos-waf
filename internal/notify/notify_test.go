package notify

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrubd/internal/core"
)

const token = "12345678:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh"

// evil 是帶有攻擊內容的告警。
var evil = Message{Time: time.Now(), Severity: 1, Case: "C1", Title: "壞\r\nBcc: x@evil.test", Text: "內文\r\n.\r\nMAIL FROM:<x>\"]"}

// caOf 取出測試伺服器的憑證。
func caOf(s *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

// TestWebhook 確認簽章正確、拒絕不受信任的憑證與轉址，錯誤訊息不含網址中的金鑰。
func TestWebhook(t *testing.T) {
	key, moved := strings.Repeat("k", 20), false
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			b, _ := io.ReadAll(r.Body)
			m := hmac.New(sha256.New, []byte(key))
			m.Write([]byte(r.Header.Get("X-Scrubd-Timestamp") + "."))
			m.Write(b)
			if r.Header.Get("X-Scrubd-Signature") != "sha256="+hex.EncodeToString(m.Sum(nil)) || !json.Valid(b) {
				w.WriteHeader(400)
			}
		case "/moved":
			moved = true
		default:
			http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
		}
	}))
	defer s.Close()
	c := Channel{Name: "w", Kind: Webhook, Severity: 3, Target: s.URL + "/ok", Secret: key, CA: caOf(s)}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if err := send(t.Context(), c, evil, "n"); err != nil {
		t.Fatal(err)
	}
	c.Target = s.URL + "/redirect"
	if send(t.Context(), c, evil, "n") == nil || moved {
		t.Fatal("跟隨轉址")
	}
	c.CA, c.Target = "", s.URL+"/hooks/TOPSECRET"
	if err := send(t.Context(), c, evil, "n"); err == nil || strings.Contains(err.Error(), "TOPSECRET") {
		t.Fatal("憑證驗證或錯誤訊息不正確：", err)
	}
}

// TestTelegram 確認內容格式，並確認權杖不會出現在錯誤訊息中。
func TestTelegram(t *testing.T) {
	var got map[string]any
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot"+token+"/sendMessage" {
			w.WriteHeader(404)
		}
		json.NewDecoder(r.Body).Decode(&got)
	}))
	old := telegramAPI
	defer func() { telegramAPI = old }()
	telegramAPI = s.URL
	c := Channel{Name: "t", Kind: Telegram, Severity: 3, Target: "-1001", Secret: token}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if err := send(t.Context(), c, evil, "n"); err != nil || got["chat_id"] != "-1001" || got["parse_mode"] != nil {
		t.Fatal(err, got)
	}
	s.Close()
	if err := send(t.Context(), c, evil, "n"); err == nil || strings.Contains(err.Error(), token) {
		t.Fatal("錯誤訊息洩漏權杖：", err)
	}
}

// smtpServer 是最小的 SMTP 伺服器，回傳收到的內容；secure 決定是否支援加密。
func smtpServer(t *testing.T, conf *tls.Config, secure bool) (string, chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { c.Close() }()
				r, log := bufio.NewReader(c), ""
				fmt.Fprint(c, "220 x\r\n")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						out <- log
						return
					}
					log += l
					switch {
					case strings.HasPrefix(l, "EHLO"):
						if secure {
							fmt.Fprint(c, "250-x\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")
						} else {
							fmt.Fprint(c, "250-x\r\n250 AUTH PLAIN\r\n")
						}
					case strings.HasPrefix(l, "STARTTLS") && secure:
						fmt.Fprint(c, "220 go\r\n")
						c = tls.Server(c, conf)
						r = bufio.NewReader(c)
						log += "[tls]\n"
					case strings.HasPrefix(l, "AUTH"):
						fmt.Fprint(c, "235 ok\r\n")
					case strings.HasPrefix(l, "DATA"):
						fmt.Fprint(c, "354 go\r\n")
						for {
							d, err := r.ReadString('\n')
							if err != nil || d == ".\r\n" {
								break
							}
							log += d
						}
						fmt.Fprint(c, "250 ok\r\n")
					case strings.HasPrefix(l, "QUIT"):
						fmt.Fprint(c, "221 bye\r\n")
						out <- log
						return
					default:
						fmt.Fprint(c, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), out
}

// TestEmail 確認加密、標頭不可注入，且伺服器不支援加密時不會送出密碼。
func TestEmail(t *testing.T) {
	hs := httptest.NewTLSServer(nil)
	defer hs.Close()
	addr, got := smtpServer(t, hs.TLS, true)
	c := Channel{Name: "m", Kind: Email, Severity: 3, Target: "a@example.com, b@example.com", From: "s@example.com", Server: addr, Proto: "starttls", User: "u", Secret: "hunter22", CA: caOf(hs)}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if err := send(t.Context(), c, evil, "節點"); err != nil {
		t.Fatal(err)
	}
	log := <-got
	i, j := strings.Index(log, "[tls]"), strings.Index(log, "AUTH")
	if i < 0 || j < i || strings.Count(log, "RCPT TO") != 2 {
		t.Fatal("流程不正確：", log)
	}
	m, err := mail.ReadMessage(strings.NewReader(log[strings.Index(log, "From:"):]))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
	if m.Header.Get("Bcc") != "" || !strings.Contains(string(b), "案件：C1") {
		t.Fatal("郵件內容不正確：", m.Header, string(b))
	}
	addr, got = smtpServer(t, nil, false)
	c.Server = addr
	if send(t.Context(), c, evil, "n") == nil {
		t.Fatal("以明文寄出")
	}
	if log := <-got; strings.Contains(log, "AUTH") {
		t.Fatal("明文送出密碼：", log)
	}
}

// TestSyslog 確認格式為單一行，且特殊字元已處理。
func TestSyslog(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c := Channel{Name: "s", Kind: Syslog, Severity: 3, Target: pc.LocalAddr().String(), Proto: "udp"}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	m := evil
	m.Case = `C"]1`
	if err := send(t.Context(), c, m, "node 1"); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 9000)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(b)
	s := string(b[:n])
	if err != nil || !strings.HasPrefix(s, "<161>1 ") || strings.ContainsAny(s, "\r\n") || !strings.Contains(s, `case="C\"\]1"`) || !strings.Contains(s, " node-1 scrubd ") {
		t.Fatal(err, s)
	}
}

// TestValidate 確認拒絕不安全的設定。
func TestValidate(t *testing.T) {
	for name, c := range map[string]Channel{
		"明文 Webhook": {Kind: Webhook, Target: "http://example.com"}, "網址帶帳密": {Kind: Webhook, Target: "https://a:b@example.com"},
		"明文 SMTP": {Kind: Email, Target: "a@b.c", From: "a@b.c", Server: "x:25", Proto: "plain"},
		"寄件人注入":   {Kind: Email, Target: "a@b.c", From: "a@b.c\r\nBcc: d@e.f", Server: "x:25", Proto: "tls"},
		"收件人注入":   {Kind: Email, Target: "a@b.c\r\nDATA", From: "a@b.c", Server: "x:25", Proto: "tls"},
		"權杖含路徑":   {Kind: Telegram, Target: "1", Secret: token + "/../x"}, "Syslog 無埠": {Kind: Syslog, Target: "1.2.3.4", Proto: "udp"}, "不明種類": {Kind: "exec"},
	} {
		c.Name, c.Severity = "x", 3
		if c.validate() == nil {
			t.Error("接受了", name)
		}
	}
}

// TestStore 確認密碼不會回傳，變更對象時必須重新輸入，檔案權限正確，且重新載入後相同。
func TestStore(t *testing.T) {
	dir := t.TempDir()
	n, err := New(dir, "n", core.NewEvents(10))
	if err != nil {
		t.Fatal(err)
	}
	c := Channel{Name: "w", Kind: Webhook, Enabled: true, Severity: 3, Target: "https://a.example/x", Secret: strings.Repeat("s", 20)}
	if err := n.Save(c); err != nil {
		t.Fatal(err)
	}
	got := n.List()[0]
	if b, _ := json.Marshal(got); strings.Contains(string(b), c.Secret) || !got.HasSecret {
		t.Fatal("密碼回傳給介面")
	}
	c = got.Channel
	c.Name = "新名稱"
	if err := n.Save(c); err != nil || n.list[0].Secret == "" {
		t.Fatal("沒有沿用密碼", err)
	}
	c.Target = "https://evil.example/x"
	if n.Save(c) == nil || n.Test(t.Context(), c) == nil {
		t.Fatal("可以把既有密碼送到新的對象")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "notify.json")); fi.Mode().Perm() != 0o600 {
		t.Fatal("檔案權限過寬", fi.Mode())
	}
	if m, err := New(dir, "n", core.NewEvents(10)); err != nil || m.list[0].Name != "新名稱" {
		t.Fatal(err)
	}
}

// TestRouting 確認等級、升級與系統警示的篩選，以及相同警示不重複。
func TestRouting(t *testing.T) {
	n, _ := New(t.TempDir(), "n", core.NewEvents(10))
	mk := func(id string, c Channel) *worker {
		w := &worker{ch: c, box: newBox(), cancel: func() {}}
		n.workers[id] = w
		return w
	}
	all, high, boss := mk("a", Channel{Severity: 4, System: true}), mk("b", Channel{Severity: 2}), mk("c", Channel{Severity: 4, Escalate: true})
	n.Send(Message{Severity: 3, Case: "C1"})
	n.Send(Message{Severity: 1, Case: "C1", Escalate: true})
	for range 3 {
		n.OnEvent(core.Event{Time: time.Now(), Level: "alert", Module: "engine", Text: "x"})
	}
	n.OnEvent(core.Event{Time: time.Now(), Level: "alert", Module: "edr", Text: "y"})
	n.OnEvent(core.Event{Time: time.Now(), Level: "warn", Module: "netguard", Text: "已擋下 UDP 洪水：5000 個封包，主要來源 192.0.2.1"})
	n.OnEvent(core.Event{Time: time.Now(), Level: "warn", Module: "netguard", Text: "已擋下 UDP 洪水：9000 個封包，主要來源 2001:db8::7"})
	if a, b, c := all.box.waiting(), high.box.waiting(), boss.box.waiting(); a != 4 || b != 1 || c != 1 {
		t.Fatal(a, b, c)
	}
}

// TestDelivery 確認實際執行時會送達，失敗後會重試。
func TestDelivery(t *testing.T) {
	hits := make(chan int, 10)
	n := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			w.WriteHeader(500)
		}
		hits <- n
	}))
	defer s.Close()
	x, _ := New(t.TempDir(), "n", core.NewEvents(10))
	if err := x.Save(Channel{Name: "w", Kind: Webhook, Enabled: true, Severity: 3, Target: s.URL, CA: caOf(s)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- x.Run(ctx) }()
	for len(x.List()) == 0 || func() bool { x.mu.Lock(); defer x.mu.Unlock(); return len(x.workers) == 0 }() {
		time.Sleep(5 * time.Millisecond)
	}
	x.Send(Message{Severity: 1, Case: "C1", Title: "t"})
	for range 2 {
		select {
		case <-hits:
		case <-time.After(20 * time.Second):
			t.Fatal("沒有重試")
		}
	}
	cancel()
	<-done
}
