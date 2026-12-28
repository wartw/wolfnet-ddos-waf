package hostctl

import (
	"bufio"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"scrubd/internal/authn"
	"scrubd/internal/policy"
)

const (
	// lockDir 放在 /etc 而不是 /var：開機失敗進入救援畫面時，/var 可能還沒有掛載。
	// 不放在 /etc/scrubd，因為主程式可以改寫那裡，而這裡的內容會以 root 權限執行。
	lockDir  = "/etc/scrubd-host"
	lockPath = lockDir + "/lock.json"
	unitDir  = "/etc/systemd/system/"
	noLogin  = "/etc/nologin"

	grubScript   = "/etc/grub.d/01_scrubd"
	grubDefaults = "/etc/default/grub.d/90-scrubd.cfg"
	aptNoReboot  = "/etc/apt/apt.conf.d/99zz-scrubd"
	sshGenerator = "/etc/systemd/system-generators/systemd-ssh-generator"
	ownerMark    = "scrubd 產生，請勿修改"
)

// loginUnits 是所有能登入主機的服務；沒有安裝的也一併停用，日後裝上時才不會自動開放。
var loginUnits = []string{
	"getty@.service", "autovt@.service", "serial-getty@.service", "console-getty.service", "container-getty@.service", "debug-shell.service",
	"ssh.service", "ssh.socket", "ssh@.service", "sshd.service", "sshd.socket", "sshd@.service", "sshd-unix-local.socket", "sshd-vsock.socket", "dropbear.service", "dropbear.socket",
	"cockpit.socket", "cockpit.service", "webmin.service", "telnet.socket", "xrdp.service", "xrdp-sesman.service", "vncserver@.service",
	"display-manager.service", "gdm.service", "gdm3.service", "sddm.service", "lightdm.service",
}

// rescueUnits 是開機失敗或選擇救援模式時執行的服務，原本會提供 root 的指令列。
var rescueUnits = []string{"rescue.service", "emergency.service", "friendly-recovery.service"}

// masked 記錄一個被停用的服務，供解除時還原。
type masked struct {
	Name  string `json:"name"`
	Link  string `json:"link"`  // 原本的符號連結；沒有時為空白
	Saved bool   `json:"saved"` // 原本是一般檔案，已改名保留
}

// Lock 記錄主機已關閉登入，以及解除時要還原的內容。
type Lock struct {
	Since  time.Time `json:"since"`
	Rescue string    `json:"rescue"` // 救援碼的雜湊
	Units  []masked  `json:"units"`
	Roots  []string  `json:"roots"`   // 由本系統鎖定密碼的帳號
	NoFile bool      `json:"no_file"` // /etc/nologin 由本系統建立
}

// loadLock 讀取關閉登入的紀錄；沒有關閉時回傳 nil。
func loadLock() (*Lock, error) {
	b, err := os.ReadFile(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	l := new(Lock)
	if err := json.Unmarshal(b, l); err != nil {
		return nil, fmt.Errorf("%s 損壞：%w", lockPath, err)
	}
	return l, nil
}

var rescueText = base32.StdEncoding.WithPadding(base32.NoPadding)

// newRescue 產生 125 位元的救援碼，回傳給人抄寫的格式與雜湊。
func newRescue() (code, hash string, err error) {
	raw := make([]byte, 16)
	rand.Read(raw)
	s := rescueText.EncodeToString(raw)[:25]
	hash, err = authn.HashPassword(s)
	var parts []string
	for c := range slices.Chunk([]byte(s), 5) {
		parts = append(parts, string(c))
	}
	return strings.Join(parts, "-"), hash, err
}

// checkRescue 比對救援碼；忽略大小寫、空白與連字號，也接受容易看錯的字元。
func (l *Lock) checkRescue(code string) bool {
	s := strings.NewReplacer("-", "", " ", "", "0", "O", "1", "I", "8", "B").Replace(strings.ToUpper(code))
	return len(s) == 25 && authn.VerifyPassword(l.Rescue, s)
}

// account 是 /etc/passwd 或 /etc/shadow 的一行。
type account []string

// accounts 讀取帳號檔案。
func accounts(path string) ([]account, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []account
	for l := range strings.Lines(string(b)) {
		if f := strings.Split(strings.TrimRight(l, "\n"), ":"); len(f) >= 7 {
			out = append(out, f)
		}
	}
	return out, nil
}

// openRoots 列出 UID 為 0、密碼還沒有鎖定的帳號。
func openRoots() ([]string, error) {
	pw, err := accounts("/etc/passwd")
	sh, err2 := accounts("/etc/shadow")
	if err := errors.Join(err, err2); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range pw {
		if p[2] != "0" {
			continue
		}
		i := slices.IndexFunc(sh, func(s account) bool { return s[0] == p[0] })
		if i >= 0 && !strings.HasPrefix(sh[i][1], "!") && !strings.HasPrefix(sh[i][1], "*") {
			out = append(out, p[0])
		}
	}
	return out, nil
}

// People 列出能以指令列登入的一般帳號，讓管理者知道誰會受影響。
func People() []string {
	pw, _ := accounts("/etc/passwd")
	out := []string{}
	for _, p := range pw {
		uid, err := strconv.Atoi(p[2])
		if err == nil && uid >= 1000 && uid != 65534 && !strings.HasSuffix(p[6], "nologin") && !strings.HasSuffix(p[6], "false") {
			out = append(out, p[0])
		}
	}
	return out
}

// executable 回傳本程式的實際位置。
func executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// applyLock 關閉所有登入，並把還原需要的資料加進 l。可以重複執行，已完成的部分不會再變更。
// 只寫檔案，不操作執行中的服務，因此也能在安裝光碟的 chroot 內使用。回傳有變更的項目。
func applyLock(l *Lock, log io.Writer) ([]string, error) {
	var changed []string
	for _, u := range loginUnits {
		did, err := mask(l, u)
		if err != nil {
			return changed, fmt.Errorf("停用 %s：%w", u, err)
		}
		if did {
			changed = append(changed, u)
		}
	}
	roots, err := openRoots()
	if err != nil {
		return changed, err
	}
	for _, r := range roots {
		// 以 ! 鎖定密碼；不設定帳號到期，否則 root 的排程工作也會停止。
		if out, err := exec.Command("usermod", "-L", "--", r).CombinedOutput(); err != nil {
			return changed, fmt.Errorf("鎖定帳號 %s：%s", r, strings.TrimSpace(string(out)))
		}
		changed = append(changed, "帳號 "+r)
		if !slices.Contains(l.Roots, r) {
			l.Roots = append(l.Roots, r)
		}
	}
	if left, err := openRoots(); err != nil || len(left) > 0 { // 沒有設定密碼的帳號 usermod 可能不處理
		return changed, errors.Join(err, fmt.Errorf("帳號 %s 仍可登入", strings.Join(left, "、")))
	}
	if _, err := os.Stat(noLogin); errors.Is(err, os.ErrNotExist) {
		if err := writeSystem(noLogin, "This host is managed by scrubd. Logins are disabled.\n", 0o644); err != nil {
			return changed, err
		}
		l.NoFile = true
		changed = append(changed, noLogin)
	}
	bin, err := executable()
	if err != nil {
		return changed, err
	}
	files := map[string]string{}
	// Type 必須覆寫：friendly-recovery 原本等待程式回報就緒，逾時會把操作畫面關掉。
	for _, u := range rescueUnits {
		files[unitDir+u+".d/scrubd.conf"] = "# " + ownerMark + "\n[Service]\nExecStartPre=\nExecStart=\nExecStart=" + bin + " console rescue\nType=idle\nTimeoutStartSec=infinity\nRestart=on-failure\nRestartSec=3\nStandardInput=tty-force\nStandardOutput=inherit\nStandardError=inherit\n"
	}
	for p, body := range files {
		if b, err := os.ReadFile(p); err == nil && string(b) == body {
			continue
		}
		if err := writeSystem(p, body, 0o644); err != nil {
			return changed, err
		}
		changed = append(changed, filepath.Base(filepath.Dir(p)))
	}
	return changed, nil
}

// writeSystem 寫入系統設定檔，必要時建立目錄。
func writeSystem(path, body string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := policy.WriteFileAtomic(path, []byte(body)); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	relabel(path)
	return nil
}

// relabel 還原 SELinux 標籤；沒有啟用 SELinux 的主機不需要。
func relabel(path string) {
	if p := firstExisting("/usr/sbin/restorecon", "/sbin/restorecon"); p != "" {
		exec.Command(p, path).Run()
	}
}

// maskPath 決定服務的停用位置。產生器在另一個目錄。
func maskPath(unit string) string {
	if unit == filepath.Base(sshGenerator) {
		return sshGenerator
	}
	return unitDir + unit
}

// mask 停用一個服務並記錄原本的狀態；已停用時回傳 false。
func mask(l *Lock, unit string) (bool, error) {
	p := maskPath(unit)
	m := masked{Name: unit}
	fi, err := os.Lstat(p)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			if m.Link, err = os.Readlink(p); err != nil {
				return false, err
			}
			if m.Link == "/dev/null" {
				return false, nil
			}
			err = os.Remove(p)
		} else {
			m.Saved = true
			err = os.Rename(p, p+".scrubd-saved")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		err = os.MkdirAll(filepath.Dir(p), 0o755)
	}
	if err != nil {
		return false, err
	}
	// 重複停用時保留第一次的紀錄，解除後才會回到最初的狀態。
	if !slices.ContainsFunc(l.Units, func(x masked) bool { return x.Name == unit }) {
		l.Units = append(l.Units, m)
	}
	return true, os.Symlink("/dev/null", p)
}

// unmask 還原一個服務。
func unmask(m masked) error {
	p := maskPath(m.Name)
	if to, err := os.Readlink(p); err != nil || to != "/dev/null" {
		return nil // 已被其他人改過，不處理
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	switch {
	case m.Saved:
		return os.Rename(p+".scrubd-saved", p)
	case m.Link != "":
		return os.Symlink(m.Link, p)
	}
	return nil
}

func init() { loginUnits = append(loginUnits, filepath.Base(sshGenerator)) }

// grubConfigs 列出 RHEL 系列的開機選單設定目錄。
func grubConfigs() []string {
	var out []string
	efi, _ := filepath.Glob("/boot/efi/EFI/*/grub.cfg")
	for _, p := range append([]string{"/boot/grub2/grub.cfg"}, efi...) {
		if _, err := os.Stat(p); err == nil {
			out = append(out, filepath.Dir(p))
		}
	}
	return out
}

// lockBoot 禁止在開機選單修改參數，否則任何人在主機螢幕前都能取得 root 的指令列。
// 選擇不同的核心或救援模式仍不需要密碼。
func lockBoot(log io.Writer) error {
	if p := firstExisting("/usr/sbin/update-grub"); p != "" {
		// 指定沒有密碼的管理者，因此沒有人能通過編輯選單的驗證；選單項目本身則不設限。
		script := "#!/bin/sh\n# " + ownerMark + "\ncat <<'END'\nset superusers=\"scrubd\"\nexport superusers\nset menuentry_id_option=\"--unrestricted --id\"\nexport menuentry_id_option\nEND\n"
		// panic=30：開機早期失敗時重新開機，不提供指令列。
		// 選單改用文字輸出：圖形選單會切換解析度，在 UEFI 主機上會讓不載入顯示驅動的救援模式變成黑畫面。
		// 管理者已指定文字或序列埠輸出時不更動。
		conf := "# " + ownerMark + "\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX panic=30\"\nGRUB_TIMEOUT_STYLE=menu\nGRUB_TIMEOUT=5\nGRUB_RECORDFAIL_TIMEOUT=10\n" +
			"case \"$GRUB_TERMINAL$GRUB_TERMINAL_OUTPUT\" in ''|*gfxterm*) GRUB_TERMINAL=console ;; esac\n"
		a, _ := os.ReadFile(grubScript)
		b, _ := os.ReadFile(grubDefaults)
		if string(a) == script && string(b) == conf {
			return nil // 核心更新時系統會自行重新產生選單
		}
		if err := errors.Join(writeSystem(grubScript, script, 0o755), writeSystem(grubDefaults, conf, 0o644)); err != nil {
			return err
		}
		return runLogged(log, p)
	}
	dirs := grubConfigs()
	if len(dirs) == 0 {
		return errors.New("不支援這台主機的開機程式，無法鎖定開機選單")
	}
	for _, d := range dirs {
		p := d + "/user.cfg"
		if _, err := os.Stat(p); err == nil {
			continue // 已設定過密碼
		}
		// 使用隨機產生且不保存的密碼，結果與沒有密碼的管理者相同。
		raw := make([]byte, 96)
		rand.Read(raw)
		key, err := pbkdf2.Key(sha512.New, hex.EncodeToString(raw[64:]), raw[:64], 10000, 64)
		if err != nil {
			return err
		}
		if err := writeSystem(p, fmt.Sprintf("GRUB2_PASSWORD=grub.pbkdf2.sha512.10000.%X.%X\n", raw[:64], key), 0o600); err != nil {
			return err
		}
	}
	// 套用到所有核心，日後安裝的核心也會沿用。
	return runLogged(log, "grubby", "--update-kernel=ALL", "--args=rd.shell=0 panic=30")
}

// unlockBoot 還原開機選單。
func unlockBoot(log io.Writer) error {
	if p := firstExisting("/usr/sbin/update-grub"); p != "" {
		os.Remove(grubScript)
		os.Remove(grubDefaults)
		return runLogged(log, p)
	}
	for _, d := range grubConfigs() {
		os.Remove(d + "/user.cfg")
	}
	return runLogged(log, "grubby", "--update-kernel=ALL", "--remove-args=rd.shell=0 panic=30")
}

// runLogged 執行指令，輸出寫入 log。
func runLogged(log io.Writer, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = log, log
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s：%w", name, err)
	}
	return nil
}

// LockHost 關閉主機的所有登入並回傳救援碼。offline 用於安裝光碟的 chroot，不操作執行中的服務。
// 已關閉過時只補上缺少的部分，救援碼為空白。
func LockHost(offline bool, actor string, log io.Writer) (string, error) {
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return "", err
	}
	unlock, err := lockFile(lockDir+"/.lock", true)
	if err != nil {
		return "", err
	}
	defer unlock()
	l, err := loadLock()
	if err != nil {
		return "", err
	}
	code := ""
	if l == nil {
		l = &Lock{Since: time.Now()}
		if code, l.Rescue, err = newRescue(); err != nil {
			return "", err
		}
		// 先存檔再動手：中途斷電時，救援畫面才知道主機已開始鎖定。
		if err := writeJSON(lockPath, l); err != nil {
			return "", err
		}
	}
	_, err = applyLock(l, log)
	if err := errors.Join(err, writeJSON(lockPath, l)); err != nil {
		// 沒有全部完成就還原，避免停在「關了一半」的狀態。
		if code != "" {
			err = errors.Join(err, undo(l, log))
		}
		return "", err
	}
	if err := lockBoot(log); err != nil {
		fmt.Fprintln(log, "警告：", err)
		if !offline {
			record("warn", "host.lock.boot", "system", "開機選單沒有鎖定：%v", err)
		}
	}
	if offline {
		return code, nil
	}
	if code != "" {
		record("warn", "host.lock", actor, "已關閉主機的所有登入")
	}
	return code, exec.Command("systemctl", "daemon-reload").Run()
}

// undo 還原所有設定並刪除紀錄。
func undo(l *Lock, log io.Writer) error {
	var errs []error
	for _, m := range l.Units {
		errs = append(errs, unmask(m))
	}
	for _, r := range l.Roots {
		if out, err := exec.Command("usermod", "-U", "--", r).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("帳號 %s：%s", r, strings.TrimSpace(string(out))))
		}
	}
	for _, u := range rescueUnits {
		os.Remove(unitDir + u + ".d/scrubd.conf")
		os.Remove(unitDir + u + ".d")
	}
	if l.NoFile {
		os.Remove(noLogin)
	}
	if err := unlockBoot(log); err != nil {
		fmt.Fprintln(log, "警告：", err)
	}
	return errors.Join(append(errs, os.Remove(lockPath))...)
}

// UnlockHost 還原主機原本的登入方式。
func UnlockHost(actor string, log io.Writer) error {
	if l, err := loadLock(); err != nil || l == nil {
		return err
	}
	unlock, err := lockFile(lockDir+"/.lock", true)
	if err != nil {
		return err
	}
	defer unlock()
	l, err := loadLock()
	if err != nil || l == nil {
		return err
	}
	if err := undo(l, log); err != nil {
		return err
	}
	record("alert", "host.unlock", actor, "已恢復主機的登入")
	exec.Command("systemctl", "daemon-reload").Run()
	if !active("multi-user.target") {
		return nil // 救援模式：現在啟動服務會中斷操作畫面，留到正常開機
	}
	// 只重新啟動開機時本來就會執行的登入服務。
	for _, u := range []string{"ssh.socket", "ssh.service", "sshd.service", "cockpit.socket"} {
		if exec.Command("systemctl", "is-enabled", "--quiet", u).Run() == nil {
			exec.Command("systemctl", "start", u).Run()
		}
	}
	return nil
}

// closeSessions 停止登入服務並中斷所有現有的登入，然後啟動主機操作畫面。
func closeSessions() {
	args := []string{"stop"}
	for _, u := range loginUnits {
		args = append(args, strings.Replace(u, "@.", "@*.", 1))
	}
	exec.Command("systemctl", args...).Run()
	exec.Command("systemctl", "stop", "user.slice").Run() // 所有登入者的程序都在這裡
	startConsoles()
}

// consoleTTYs 列出主機螢幕與序列主控台。
func consoleTTYs() []string {
	ttys := []string{"tty1"}
	if f, err := os.Open("/proc/consoles"); err == nil {
		for sc := bufio.NewScanner(f); sc.Scan(); {
			name, _, _ := strings.Cut(sc.Text(), " ")
			if !strings.HasPrefix(name, "tty") || strings.HasPrefix(name, "ttyS") || strings.HasPrefix(name, "ttyAMA") || strings.HasPrefix(name, "ttyUSB") {
				ttys = append(ttys, name)
			}
		}
		f.Close()
	}
	return slices.DeleteFunc(ttys, func(t string) bool {
		_, err := os.Stat("/dev/" + t)
		return err != nil || t == "tty0"
	})
}

// startConsoles 在主機螢幕與序列主控台啟動操作畫面。
func startConsoles() {
	for _, t := range consoleTTYs() {
		exec.Command("systemctl", "start", "scrubd-console@"+t+".service").Run()
	}
}

// startLogins 把主機螢幕換回原本的登入畫面。呼叫端可能就在這些畫面中執行，因此不等待完成。
func startLogins() {
	// 啟動登入畫面時，systemd 會先停止同一個螢幕的操作畫面（見 scrubd-console@.service 的 Conflicts）。
	// 自己所在的螢幕排在最後，否則自己先被停止，其他螢幕就不會處理。
	ttys, own := consoleTTYs(), ""
	if p, err := os.Readlink("/proc/self/fd/0"); err == nil {
		own = filepath.Base(p)
	}
	if i := slices.Index(ttys, own); i >= 0 {
		ttys = append(slices.Delete(ttys, i, i+1), own)
	}
	args := []string{"--no-block", "start"}
	for _, t := range ttys {
		if t == "tty1" {
			args = append(args, "getty@tty1.service")
		} else {
			args = append(args, "serial-getty@"+t+".service")
		}
	}
	exec.Command("systemctl", args...).Run()
}
