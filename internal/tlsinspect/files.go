package tlsinspect

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
)

// fileBlocked 代表下載內容因檔案類型被封鎖。
type fileBlocked struct{ kind string }

// Error 說明被封鎖的檔案類型。
func (e fileBlocked) Error() string { return "不允許下載" + e.kind }

// magics 是以檔案開頭辨識的執行檔類型。
var magics = []struct{ prefix, kind string }{
	{"MZ", "Windows 執行檔"}, {"\x7fELF", "Linux 執行檔"},
	{"\xcf\xfa\xed\xfe", "macOS 執行檔"}, {"\xce\xfa\xed\xfe", "macOS 執行檔"}, {"\xca\xfe\xba\xbe", "macOS 執行檔或 Java 程式"},
	{"!<arch>\n", "Linux 安裝套件"}, {"\xed\xab\xee\xdb", "Linux 安裝套件"}, {"xar!", "macOS 安裝套件"},
}

// extensions 是內容無法單靠開頭分辨，因此以副檔名判斷的類型。
var extensions = map[string]string{
	".exe": "Windows 執行檔", ".msi": "Windows 安裝檔", ".msix": "Windows 安裝檔", ".appx": "Windows 安裝檔", ".scr": "Windows 執行檔", ".com": "Windows 執行檔",
	".bat": "指令檔", ".cmd": "指令檔", ".ps1": "指令檔", ".vbs": "指令檔", ".hta": "指令檔", ".wsf": "指令檔", ".lnk": "Windows 捷徑",
	".apk": "Android 安裝檔", ".jar": "Java 程式", ".dmg": "macOS 安裝檔", ".pkg": "macOS 安裝檔", ".deb": "Linux 安裝套件", ".rpm": "Linux 安裝套件",
	".iso": "光碟映像檔", ".img": "磁碟映像檔", ".vhd": "磁碟映像檔", ".vhdx": "磁碟映像檔",
}

// headSize 是判斷檔案類型時讀取的長度。
const headSize = 8

// checkFile 檢查下載內容是否為執行檔。先看檔名，再看實際內容，因此改副檔名也躲不掉。
func checkFile(r *http.Response) error {
	names := []string{r.Request.URL.Path}
	if _, p, err := mime.ParseMediaType(r.Header.Get("Content-Disposition")); err == nil {
		names = append(names, p["filename"])
	}
	html := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "text/html")
	if r.StatusCode == http.StatusOK || r.StatusCode == http.StatusPartialContent {
		for i, n := range names {
			ext := strings.ToLower(path.Ext(strings.TrimRight(n, ". ")))
			if kind, ok := extensions[ext]; ok && !(i == 0 && (html || ext == ".com")) { // 例如 /download/app.exe 的說明網頁
				return fileBlocked{kind}
			}
		}
	}
	if r.Request.Method == http.MethodHead || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 || r.StatusCode < 200 || r.StatusCode == http.StatusNoContent || r.StatusCode == http.StatusNotModified {
		return nil
	}
	body := bufio.NewReaderSize(r.Body, 4096)
	var head []byte
	switch enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); enc {
	case "", "identity":
		head, _ = body.Peek(headSize)
	case "gzip", "x-gzip":
		// 合法的 gzip 至少 18 位元組；先從已到達的部分解壓縮開頭，解不出來才多等一些。
		for _, want := range []int{18, 1024, 4096} {
			body.Peek(want)
			raw, _ := body.Peek(body.Buffered())
			if head = gunzipHead(raw); len(head) >= 2 || len(raw) < want {
				break
			}
		}
	default: // 送出的請求已限定壓縮方式，伺服器仍使用其他方式時無法檢查
		return fileBlocked{fmt.Sprintf("無法檢查的壓縮內容（%s）", enc)}
	}
	for _, m := range magics {
		if bytes.HasPrefix(head, []byte(m.prefix)) {
			return fileBlocked{m.kind}
		}
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{body, r.Body}
	return nil
}

// gunzipHead 解壓縮開頭幾個位元組；資料不完整時回傳已解出的部分。
func gunzipHead(raw []byte) []byte {
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	buf := make([]byte, headSize)
	n, _ := io.ReadFull(z, buf)
	return buf[:n]
}
