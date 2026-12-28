package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"scrubd/internal/config"
)

// sysctls 是閘道模式需要的核心設定；第一組一定要有，第二組只在管理者沒有自訂時套用。
var (
	forwarding = [][2]string{{"net/ipv4/ip_forward", "1"}, {"net/ipv6/conf/all/forwarding", "1"},
		{"net/ipv4/conf/all/src_valid_mark", "1"}} // 多線路的線路標記要納入來源檢查
	tuning = [][2]string{{"net/ipv4/tcp_syncookies", "1"}, {"net/netfilter/nf_conntrack_max", "1048576"},
		{"net/ipv4/conf/all/accept_redirects", "0"}, {"net/ipv4/conf/all/send_redirects", "0"}, {"net/ipv6/conf/all/accept_redirects", "0"}}
)

// customSysctl 是管理者可以自行調整的核心設定檔，由安裝腳本建立。
const customSysctl = "/etc/sysctl.d/99-scrubd.conf"

// prepareKernel 依防護範圍準備核心設定，由系統服務在每次啟動前以完整權限執行。
// 主程式本身沒有修改核心設定的權限；設定檔的內容只用來判斷是不是閘道模式。
// 改回只保護本機時不會關閉轉送，因為主機上的其他軟體（例如容器）可能正在使用。
func prepareKernel(path, root, custom string) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	if c.Scrub.Mode != "gateway" {
		return nil
	}
	set := forwarding
	if _, err := os.Stat(custom); errors.Is(err, os.ErrNotExist) {
		if root == "/proc/sys/" {
			exec.Command("/sbin/modprobe", "-q", "nf_conntrack").Run() // 內建在核心時會失敗，不影響後續設定
		}
		set = append(tuning, forwarding...)
	}
	var errs []error
	for _, s := range set {
		// 沒有啟用 IPv6 或連線追蹤的核心沒有對應的檔案。
		if err := os.WriteFile(root+s[0], []byte(s[1]), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("無法設定 %s：%w", s[0], err))
		}
	}
	return errors.Join(errs...)
}
