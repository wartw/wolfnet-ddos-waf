package hostctl

import (
	"embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed units
var unitFS embed.FS

// unitNames 是本套件的 systemd 服務。
var unitNames = []string{"scrubd-host.service", "scrubd-update@.service", "scrubd-console@.service"}

// InstallUnits 寫入並啟用主機維護的服務，不會啟動。可以在 chroot 內執行。
func InstallUnits() error {
	bin, err := executable()
	if err != nil {
		return err
	}
	for _, n := range unitNames {
		b, err := unitFS.ReadFile("units/" + n)
		if err != nil {
			return err
		}
		if err := writeSystem(unitDir+n, strings.ReplaceAll(string(b), "@BIN@", bin), 0o644); err != nil {
			return err
		}
	}
	// 直接建立連結而不呼叫 systemctl，安裝光碟的環境才能使用。
	return link("/etc/systemd/system/multi-user.target.wants/scrubd-host.service", unitDir+"scrubd-host.service")
}

// link 建立符號連結，已存在時取代。
func link(path, to string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(to, path)
}

// RemoveUnits 停止並移除服務。主機仍關閉登入時拒絕，否則會再也無法管理。
func RemoveUnits() error {
	l, err := loadLock()
	if err != nil {
		return err
	}
	if l != nil {
		return errors.New("主機已關閉登入，請先在主機操作畫面選擇「恢復主機登入」再移除")
	}
	exec.Command("systemctl", "stop", "scrubd-host.service", "scrubd-console@*.service").Run()
	os.Remove("/etc/systemd/system/multi-user.target.wants/scrubd-host.service")
	os.Remove(aptNoReboot)
	for _, n := range unitNames {
		if err := os.Remove(unitDir + n); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return exec.Command("systemctl", "daemon-reload").Run()
}
