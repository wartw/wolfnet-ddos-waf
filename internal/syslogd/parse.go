package syslogd

import (
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxFrame = 64 << 10 // 單一訊息的接收上限
	maxText  = 32 << 10 // 保存的內容上限
)

// Message 是一則整理後的日誌。
type Message struct {
	Time     time.Time `json:"time"` // 收到的時間；設備自己的時間可能不準，也可能被竄改
	From     string    `json:"from"` // 實際送來的位址
	Host     string    `json:"host"` // 訊息自稱的主機名稱
	App      string    `json:"app"`
	Severity int       `json:"severity"` // 0 最嚴重，7 為除錯
	Text     string    `json:"text"`

	sd string // RFC 5424 的結構化資料；與內容分開，才不會被內容中的文字冒充
}

// parse 解析 RFC 5424、RFC 3164 與常見設備的變體。無法辨識的部分原樣放進 Text，不會丟棄。
func parse(b []byte) Message {
	s := clean(b)
	m := Message{Severity: 5} // 沒有標示時依 RFC 3164 視為 notice
	if pri, rest, ok := priority(s); ok {
		m.Severity, s = pri%8, rest
	}
	if rest, ok := strings.CutPrefix(s, "1 "); ok {
		parse5424(&m, rest)
	} else {
		parse3164(&m, s)
	}
	m.Host, m.App = clip(m.Host, 255), clip(m.App, 100)
	m.Text = clip(strings.TrimSpace(m.Text), maxText)
	return m
}

// clean 移除控制字元與不合法的編碼，避免畫面或終端機顯示時被動手腳。
func clean(b []byte) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || r == '\ufeff' {
			return -1
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, string(b)))
}

// priority 取出開頭的 <PRI>。
func priority(s string) (int, string, bool) {
	if len(s) < 3 || s[0] != '<' {
		return 0, s, false
	}
	i := strings.IndexByte(s[:min(len(s), 5)], '>')
	if i < 2 {
		return 0, s, false
	}
	n, err := strconv.ParseUint(s[1:i], 10, 8)
	if err != nil || n > 191 {
		return 0, s, false
	}
	return int(n), s[i+1:], true
}

// nilable 把 RFC 5424 的「-」轉成空字串。
func nilable(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// parse5424 解析版本號之後的內容：時間 主機 程式 程序 編號 結構化資料 內容。
func parse5424(m *Message, s string) {
	f := strings.SplitN(s, " ", 6)
	if len(f) < 6 {
		m.Text = s
		return
	}
	m.Host, m.App = nilable(f[1]), nilable(f[2])
	rest := f[5]
	if after, ok := strings.CutPrefix(rest, "-"); ok {
		m.Text = after
		return
	}
	// 結構化資料可能含有設備特有的欄位，因此一併保留在內容中，但仍要正確找到結尾。
	end := structured(rest)
	m.Text = strings.TrimSpace(rest[end:])
	if sd := rest[:end]; sd != "" {
		m.sd = clip(sd, maxText)
		m.Text = strings.TrimSpace(m.Text + " " + sd)
	}
}

// structured 回傳結構化資料結束的位置；引號內的 ] 不算結尾。
func structured(s string) int {
	i := 0
	for i < len(s) && s[i] == '[' {
		quoted := false
		j := i + 1
		for ; j < len(s); j++ {
			switch {
			case s[j] == '\\' && quoted:
				j++
			case s[j] == '"':
				quoted = !quoted
			case s[j] == ']' && !quoted:
				goto closed
			}
		}
		return i // 沒有結尾，當成一般內容
	closed:
		i = j + 1
	}
	return i
}

// parse3164 解析「時間 主機 程式[程序]: 內容」，時間可為傳統或 RFC 3339 格式。
func parse3164(m *Message, s string) {
	rest, ok := cutTime(s)
	if !ok { // 許多設備（例如 FortiGate）省略標頭，整段都是內容
		m.Text = s
		return
	}
	host, rest2, ok := strings.Cut(rest, " ")
	if ok && !strings.ContainsAny(host, ":[=%") {
		m.Host, rest = host, strings.TrimLeft(rest2, " ")
	}
	// 程式名稱到冒號或左括號為止。
	if i := strings.IndexAny(rest, ":[ "); i > 0 && rest[i] != ' ' {
		name, tail := rest[:i], rest[i:]
		if tail[0] == '[' {
			if j := strings.IndexByte(tail, ']'); j > 0 {
				tail = tail[j+1:]
			}
		}
		if text, ok := strings.CutPrefix(tail, ":"); ok && name[0] != '%' { // % 開頭的是 Cisco 的訊息代碼，屬於內容
			m.App, m.Text = name, text
			return
		}
	}
	m.Text = rest
}

// cutTime 去除開頭的時間。
func cutTime(s string) (string, bool) {
	if first, rest, ok := strings.Cut(s, " "); ok && len(first) >= 20 {
		if _, err := time.Parse(time.RFC3339, first); err == nil {
			return strings.TrimLeft(rest, " "), true
		}
	}
	for _, layout := range []string{time.Stamp, "Jan _2 2006 15:04:05"} { // 後者是 Cisco 的格式
		if n := len(layout); len(s) > n {
			if _, err := time.Parse(layout, s[:n]); err == nil {
				return strings.TrimLeft(s[n:], " :"), true
			}
		}
	}
	return s, false
}

// clip 把文字截短到 n 個位元組以內，不切斷字元。
func clip(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}
