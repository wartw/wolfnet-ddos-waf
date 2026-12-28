package autoopen

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// find 只從系統目錄尋找執行檔，不受 PATH 影響；找不到時回傳空字串。
func find(name string) string {
	for _, d := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/"} {
		if fi, err := os.Stat(d + name); err == nil && fi.Mode()&0o111 != 0 {
			return d + name
		}
	}
	return ""
}

// run 執行系統工具。內容一律由標準輸入或獨立參數傳入，不經過 shell。
func run(ctx context.Context, stdin, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = strings.NewReader(stdin)
	var errs bytes.Buffer
	cmd.Stderr = &errs
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(errs.String())
		return "", fmt.Errorf("%s 執行失敗：%w：%s", bin[strings.LastIndexByte(bin, '/')+1:], err, msg[:min(len(msg), 300)])
	}
	return string(out), nil
}
