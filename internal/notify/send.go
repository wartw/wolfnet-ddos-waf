package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// telegramAPI 是 Telegram 的 API 位址；測試時替換。
var telegramAPI = "https://api.telegram.org"

var (
	chatRE  = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z0-9_]{5,64})$`)
	tokenRE = regexp.MustCompile(`^\d{5,20}:[A-Za-z0-9_-]{30,64}$`)
)

// severityText 是嚴重度的名稱。
func severityText(n int) string {
	if n < 1 || n > 4 {
		return "一般"
	}
	return []string{"嚴重", "高", "中", "低"}[n-1]
}

// validate 檢查並整理通道設定。
func (c *Channel) validate() error {
	for _, p := range []*string{&c.Name, &c.Target, &c.Secret, &c.Server, &c.User, &c.From, &c.CA} {
		*p = strings.TrimSpace(*p)
		if len(*p) > 20000 {
			return errors.New("內容過長")
		}
	}
	if n := len([]rune(c.Name)); n < 1 || n > 60 || oneLine(c.Name, 100) != c.Name {
		return errors.New("名稱必須為 1 到 60 個字")
	}
	if c.Severity < 1 || c.Severity > 4 {
		return errors.New("通知等級不正確")
	}
	if c.Gap < 0 || c.Gap > 3600 {
		return errors.New("最短間隔必須為 0 到 3600 秒")
	}
	if c.PerHour < 0 || c.PerHour > 3600 {
		return errors.New("每小時上限必須為 0 到 3600 則")
	}
	if c.CA != "" {
		if _, err := roots(c.CA); err != nil {
			return err
		}
	}
	switch c.Kind {
	case Telegram:
		if !chatRE.MatchString(c.Target) {
			return errors.New("Telegram 聊天室編號不正確，例如 -1001234567890 或 @頻道名稱")
		}
		if !tokenRE.MatchString(c.Secret) {
			return errors.New("Telegram 機器人權杖不正確，請從 @BotFather 完整複製")
		}
		c.Server, c.User, c.From, c.Proto, c.CA = "", "", "", "", ""
	case Email:
		if _, err := addresses(c.Target); err != nil {
			return err
		}
		if a, err := mail.ParseAddress(c.From); err != nil || a.Address != c.From {
			return errors.New("寄件人必須是單一電子郵件地址")
		}
		if err := checkHostPort(c.Server); err != nil {
			return fmt.Errorf("SMTP 伺服器%w", err)
		}
		if c.Proto != "starttls" && c.Proto != "tls" {
			return errors.New("SMTP 必須使用 STARTTLS 或 TLS 加密")
		}
		if (c.User == "") != (c.Secret == "") {
			return errors.New("SMTP 帳號與密碼必須同時填寫")
		}
	case Syslog:
		if err := checkHostPort(c.Target); err != nil {
			return fmt.Errorf("Syslog 位址%w", err)
		}
		if c.Proto != "udp" && c.Proto != "tcp" && c.Proto != "tls" {
			return errors.New("Syslog 協定只能是 udp、tcp 或 tls")
		}
		c.Server, c.User, c.From, c.Secret = "", "", "", ""
	case Webhook:
		u, err := url.Parse(c.Target)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("Webhook 必須是 https 網址，且不可內含帳密")
		}
		if c.Secret != "" && len(c.Secret) < 16 {
			return errors.New("Webhook 簽章金鑰至少 16 個字元")
		}
		c.Server, c.User, c.From, c.Proto = "", "", "", ""
	default:
		return errors.New("不支援的通道種類")
	}
	return nil
}

// checkHostPort 檢查「主機:連接埠」格式。
func checkHostPort(s string) error {
	h, p, err := net.SplitHostPort(s)
	n, perr := strconv.Atoi(p)
	if err != nil || perr != nil || h == "" || n < 1 || n > 65535 || strings.ContainsAny(h, " /@\r\n") {
		return errors.New("必須是 主機:連接埠，例如 192.0.2.10:514")
	}
	return nil
}

// addresses 解析以逗號分隔的收件人。
func addresses(s string) ([]string, error) {
	list, err := mail.ParseAddressList(s)
	if err != nil || len(list) > 20 {
		return nil, errors.New("收件人必須是電子郵件地址，多個以逗號分隔，最多 20 個")
	}
	out := make([]string, len(list))
	for i, a := range list {
		if strings.ContainsAny(a.Address, "\r\n") {
			return nil, errors.New("收件人不正確")
		}
		out[i] = a.Address
	}
	return out, nil
}

// roots 解析自訂的根憑證。
func roots(pem string) (*x509.CertPool, error) {
	if pem == "" {
		return nil, nil // 使用系統的根憑證
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM([]byte(pem)) {
		return nil, errors.New("根憑證必須是 PEM 格式")
	}
	return p, nil
}

// tlsFor 建立驗證對方身分的 TLS 設定。
func tlsFor(c Channel, host string) (*tls.Config, error) {
	r, err := roots(c.CA)
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: r}, err
}

// send 依種類送出一則告警。
func send(ctx context.Context, c Channel, m Message, node string) error {
	switch c.Kind {
	case Telegram:
		return sendTelegram(ctx, c, m, node)
	case Email:
		return sendEmail(ctx, c, m, node)
	case Syslog:
		return sendSyslog(ctx, c, m, node)
	case Webhook:
		return sendWebhook(ctx, c, m, node)
	}
	return errors.New("不支援的通道種類")
}

// subject 組出標題。
func subject(m Message, node string) string {
	s := "［" + severityText(m.Severity) + "］" + m.Title
	if m.Escalate {
		s = "［逾時未處理］" + s
	}
	return oneLine(strings.TrimSpace(node+" "+s), 250)
}

// body 組出純文字內容。
func body(m Message, node string) string {
	s := m.Text + "\n\n時間：" + m.Time.Local().Format("2006-01-02 15:04:05 -07:00") + "\n節點：" + node
	if m.Case != "" {
		s += "\n案件：" + m.Case + "\n詳細內容與處置請登入管理介面"
	}
	return s
}

// httpClient 建立不轉址的連線；轉址會讓內容送到設定以外的地方。
func httpClient(c Channel) (*http.Client, error) {
	conf, err := tlsFor(c, "")
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: conf, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// postJSON 送出 JSON。錯誤訊息不包含網址，因為 Telegram 的權杖與 Webhook 的金鑰常寫在網址裡。
func postJSON(ctx context.Context, c Channel, target string, b []byte, header map[string]string) error {
	hc, err := httpClient(c)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return errors.New("網址不正確")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "scrubd")
	for k, v := range header {
		r.Header.Set(k, v)
	}
	resp, err := hc.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("無法連線：%w", err)
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("對方回應 %d：%s", resp.StatusCode, oneLine(string(msg), 200))
	}
	return nil
}

// sendTelegram 以機器人送出純文字訊息；不使用 Markdown，避免攻擊者的內容影響格式。
func sendTelegram(ctx context.Context, c Channel, m Message, node string) error {
	b, err := json.Marshal(map[string]any{"chat_id": c.Target, "text": clip(subject(m, node)+"\n\n"+body(m, node), 4000), "link_preview_options": map[string]bool{"is_disabled": true}})
	if err != nil {
		return err
	}
	return postJSON(ctx, c, telegramAPI+"/bot"+c.Secret+"/sendMessage", b, nil)
}

// sendWebhook 送出 JSON。有設定金鑰時加上時間與 HMAC-SHA256 簽章，接收端可以確認來源並拒絕重送。
func sendWebhook(ctx context.Context, c Channel, m Message, node string) error {
	b, err := json.Marshal(struct {
		Message
		Node string `json:"node"`
		Body string `json:"message"` // 完整的純文字內容，方便直接轉貼到聊天軟體
	}{m, node, subject(m, node) + "\n" + body(m, node)})
	if err != nil {
		return err
	}
	head := map[string]string{}
	if c.Secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(c.Secret))
		mac.Write([]byte(ts + "."))
		mac.Write(b)
		head["X-Scrubd-Timestamp"], head["X-Scrubd-Signature"] = ts, "sha256="+hex.EncodeToString(mac.Sum(nil))
	}
	return postJSON(ctx, c, c.Target, b, head)
}

// sendSyslog 以 RFC 5424 格式送出。TCP 與 TLS 使用長度前置的分段方式（RFC 6587）。
func sendSyslog(ctx context.Context, c Channel, m Message, node string) error {
	host, _, _ := net.SplitHostPort(c.Target)
	var conn net.Conn
	var err error
	d := &net.Dialer{Timeout: 10 * time.Second}
	switch c.Proto {
	case "tls":
		conf, terr := tlsFor(c, host)
		if terr != nil {
			return terr
		}
		conn, err = (&tls.Dialer{NetDialer: d, Config: conf}).DialContext(ctx, "tcp", c.Target)
	default:
		conn, err = d.DialContext(ctx, c.Proto, c.Target)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if t, ok := ctx.Deadline(); ok {
		conn.SetDeadline(t)
	}
	line := syslogLine(m, node)
	if c.Proto != "udp" {
		line = strconv.Itoa(len(line)) + " " + line
	}
	_, err = conn.Write([]byte(line))
	return err
}

// sdEscape 處理結構化欄位中的特殊字元。
var sdEscape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`)

// syslogLine 組出一行訊息。設施為 local4；嚴重度 1 到 4 對應 alert、error、warning、notice。
func syslogLine(m Message, node string) string {
	sev := 6
	if m.Severity >= 1 && m.Severity <= 4 {
		sev = []int{1, 3, 4, 5}[m.Severity-1]
	}
	host := strings.Map(func(r rune) rune {
		if r > 32 && r < 127 {
			return r
		}
		return '-'
	}, node)
	id := "-"
	if m.Case != "" {
		id = "case"
	}
	return fmt.Sprintf("<%d>1 %s %s scrubd %d %s [scrubd@32473 case=\"%s\" severity=\"%d\" escalated=\"%t\"] \ufeff%s", 20*8+sev, m.Time.UTC().Format("2006-01-02T15:04:05.000Z"),
		clip(host, 200), os.Getpid(), id, sdEscape.Replace(oneLine(m.Case, 50)), m.Severity, m.Escalate, oneLine(subject(m, "")+"："+m.Text, 1200))
}

// sendEmail 以加密連線寄出郵件；伺服器不支援加密時直接失敗，不會改用明文。
func sendEmail(ctx context.Context, c Channel, m Message, node string) error {
	to, err := addresses(c.Target)
	if err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(c.Server)
	conf, err := tlsFor(c, host)
	if err != nil {
		return err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if c.Proto == "tls" {
		conn, err = (&tls.Dialer{NetDialer: d, Config: conf}).DialContext(ctx, "tcp", c.Server)
	} else {
		conn, err = d.DialContext(ctx, "tcp", c.Server)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if t, ok := ctx.Deadline(); ok {
		conn.SetDeadline(t)
	}
	s, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	if c.Proto == "starttls" {
		if err := s.StartTLS(conf); err != nil {
			return fmt.Errorf("STARTTLS 失敗：%w", err)
		}
	}
	if c.User != "" {
		if err := s.Auth(smtp.PlainAuth("", c.User, c.Secret, host)); err != nil {
			return fmt.Errorf("SMTP 登入失敗：%w", err)
		}
	}
	if err := s.Mail(c.From); err != nil {
		return err
	}
	for _, a := range to {
		if err := s.Rcpt(a); err != nil {
			return err
		}
	}
	w, err := s.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(mailBody(c.From, to, m, node)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return s.Quit()
}

// mailBody 組出郵件內容。標題與內文都經過編碼，攻擊者的文字無法插入額外的標頭。
func mailBody(from string, to []string, m Message, node string) []byte {
	var b bytes.Buffer
	domain := from[strings.LastIndexByte(from, '@')+1:]
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d.%d@%s>\r\n", from, strings.Join(to, ", "), mime.BEncoding.Encode("UTF-8", subject(m, node)),
		m.Time.Format(time.RFC1123Z), time.Now().UnixNano(), os.Getpid(), domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\nAuto-Submitted: auto-generated\r\n\r\n")
	e := base64.StdEncoding.EncodeToString([]byte(body(m, node)))
	for len(e) > 76 {
		b.WriteString(e[:76] + "\r\n")
		e = e[76:]
	}
	b.WriteString(e + "\r\n")
	return b.Bytes()
}
