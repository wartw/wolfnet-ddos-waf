package hostctl

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"scrubd/internal/authn"
	"scrubd/internal/config"
	"scrubd/internal/policy"
)

const (
	idleLimit = 5 * time.Minute // 登入後沒有操作就回到首頁
	maxTries  = 5               // 連續錯誤次數，超過就暫停
	pauseTime = 5 * time.Minute
)

// errIdle 代表閒置過久。
var errIdle = errors.New("閒置過久")

// errResume 表示要離開救援模式並繼續開機。
var errResume = errors.New("繼續開機")

// console 是主機螢幕上的操作畫面。它取代系統原本的登入畫面，不提供任何指令列。
type console struct {
	in      *bufio.Reader
	zh      bool // 主機螢幕的內建字型沒有中文，這時改用英文
	rescue  bool // 開機失敗或選擇救援模式時啟動
	version string
	fails   int
	totp    *authn.TOTPVerifier
	actor   string
}

// t 依畫面能否顯示中文選擇文字。
func (c *console) t(zh, en string) string {
	if c.zh {
		return zh
	}
	return en
}

// say 顯示一行文字。
func (c *console) say(zh, en string, args ...any) { fmt.Printf(c.t(zh, en)+"\n", args...) }

// fail 顯示錯誤。
func (c *console) fail(err error) { c.say("失敗：%v", "Failed: %v", err) }

// Console 執行操作畫面，直到選擇離開。
func Console(version string, rescue bool) error {
	if !term.IsTerminal(0) {
		return errors.New("請在主機螢幕上執行")
	}
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP)
	c := &console{in: bufio.NewReader(os.Stdin), rescue: rescue, version: version, totp: authn.NewTOTPVerifier()}
	tty, _ := os.Readlink("/proc/self/fd/0")
	active, _ := os.ReadFile("/sys/class/tty/console/active")
	c.zh = showsChinese(tty, string(active))
	if rescue {
		// 救援模式的根目錄可能是唯讀的。
		if err := unix.Access("/etc", unix.W_OK); err != nil {
			exec.Command("mount", "-o", "remount,rw", "/").Run()
		}
	}
	for {
		lineMode()
		c.home()
		s, err := c.read(0)
		if err != nil {
			return err // 終端機已中斷，由 systemd 重新啟動
		}
		if strings.TrimSpace(s) == "" && !c.rescue {
			continue // 按 Enter 重新整理
		}
		if !c.login() {
			continue
		}
		if err := c.menu(); errors.Is(err, errResume) {
			return nil
		} else if err != nil && !errors.Is(err, errIdle) {
			return err
		}
		c.actor = ""
	}
}

// showsChinese 判斷終端機能不能顯示中文。主機螢幕的字型最多 512 個字元，無法顯示；
// 序列埠與 kmscon 由另一端的程式顯示。救援模式使用 /dev/console，實際裝置是 consoles 的最後一個。
func showsChinese(tty, consoles string) bool {
	name := strings.TrimPrefix(tty, "/dev/")
	if f := strings.Fields(consoles); name == "console" && len(f) > 0 {
		name = f[len(f)-1]
	}
	n, ok := strings.CutPrefix(name, "tty")
	return name != "console" && !(ok && n != "" && n[0] >= '0' && n[0] <= '9')
}

// home 顯示不需登入就能看的資訊。
func (c *console) home() {
	fmt.Print("\033[2J\033[H")
	name, _ := os.Hostname()
	c.say("═══ 防護系統 %s ═══  %s", "=== Protection system %s ===  %s", c.version, name)
	if c.rescue {
		c.say("救援模式：系統沒有正常開機，防護可能沒有執行。", "RESCUE MODE: the system did not boot normally. Protection may be down.")
	}
	fmt.Println()
	state := c.t("沒有執行", "NOT RUNNING")
	if active("scrubd") {
		state = c.t("執行中", "running")
	}
	c.say("防護服務：%s", "Service:   %s", state)
	c.say("核心：    %s", "Kernel:    %s", running())
	c.say("時間：    %s", "Time:      %s", time.Now().Format("2006-01-02 15:04 MST"))
	for _, u := range adminURLs() {
		c.say("管理介面：%s", "Web admin: %s", u)
	}
	fmt.Println()
	if c.rescue {
		c.say("按 Enter 登入救援功能。", "Press Enter to sign in for rescue.")
	} else {
		c.say("輸入 m 再按 Enter 登入操作功能；只按 Enter 重新整理。", "Type m and press Enter to sign in. Press Enter to refresh.")
	}
	fmt.Print("> ")
}

// adminURLs 列出可以開啟管理介面的網址。
func adminURLs() []string {
	cfg, err := config.Load(config.DefaultPath)
	if err != nil || !cfg.Admin.Enabled {
		return nil
	}
	host, port, err := net.SplitHostPort(cfg.Admin.Listen)
	if err != nil {
		return nil
	}
	if a, err := netip.ParseAddr(host); host != "" && (err != nil || !a.IsUnspecified()) {
		return []string{"https://" + net.JoinHostPort(host, port)}
	}
	var out []string
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			out = append(out, "https://"+net.JoinHostPort(p.Addr().Unmap().String(), port))
		}
	}
	return out
}

// read 讀取一行；limit 大於零時，逾時就回傳 errIdle。
func (c *console) read(limit time.Duration) (string, error) {
	if limit > 0 && c.in.Buffered() == 0 {
		end := time.Now().Add(limit)
		for {
			p := []unix.PollFd{{Fd: 0, Events: unix.POLLIN}}
			n, err := unix.Poll(p, int(max(0, time.Until(end)).Milliseconds()))
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return "", err
			}
			if n == 0 {
				return "", errIdle
			}
			break
		}
	}
	s, err := c.in.ReadString('\n')
	return strings.TrimSpace(s), err
}

// ask 詢問一項內容。
func (c *console) ask(zh, en string) (string, error) {
	fmt.Print(c.t(zh, en))
	return c.read(idleLimit)
}

// lineMode 讓終端機以「整行」方式輸入並顯示輸入的字。
// 序列埠原本的登入程式會關閉這些設定，而且停止後不會還原，按 Enter 就沒有作用。
func lineMode() {
	t, err := unix.IoctlGetTermios(0, unix.TCGETS)
	if err != nil {
		return
	}
	t.Iflag = t.Iflag&^(unix.IGNCR|unix.INLCR) | unix.ICRNL
	t.Oflag |= unix.OPOST | unix.ONLCR
	t.Lflag |= unix.ICANON | unix.ECHO | unix.ECHOE | unix.ECHOK | unix.ISIG | unix.IEXTEN
	unix.IoctlSetTermios(0, unix.TCSETS, t)
}

// secret 詢問不顯示在畫面上的內容。
func (c *console) secret(zh, en string) (string, error) {
	old, err := unix.IoctlGetTermios(0, unix.TCGETS)
	if err != nil {
		return "", err
	}
	hidden := *old
	hidden.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(0, unix.TCSETS, &hidden); err != nil {
		return "", err
	}
	defer func() { unix.IoctlSetTermios(0, unix.TCSETS, old); fmt.Println() }()
	return c.ask(zh, en)
}

// yes 要求輸入 yes 才繼續。
func (c *console) yes(zh, en string) (bool, error) {
	s, err := c.ask(zh+"輸入 yes 繼續：", en+"Type yes to continue: ")
	return s == "yes", err
}

// login 驗證身分：管理員帳號、密碼加動態碼，或救援碼。
func (c *console) login() bool {
	if c.fails >= maxTries {
		c.say("錯誤次數過多，請等 5 分鐘。", "Too many failures. Wait 5 minutes.")
		time.Sleep(pauseTime)
		c.fails = 0
		unix.IoctlSetInt(0, unix.TCFLSH, unix.TCIFLUSH)
		c.in.Reset(os.Stdin)
	}
	name, err := c.ask("管理員帳號（要用救援碼時直接按 Enter）：", "Admin name (press Enter to use the rescue code): ")
	if err != nil {
		return false
	}
	ok := false
	if name == "" {
		code, err := c.secret("救援碼：", "Rescue code: ")
		if err != nil {
			return false
		}
		l, err := loadLock()
		ok = err == nil && l != nil && l.checkRescue(code)
		c.actor = "rescue"
	} else {
		pass, err := c.secret("密碼：", "Password: ")
		if err != nil {
			return false
		}
		code, err := c.ask("動態碼：", "One-time code: ")
		if err != nil {
			return false
		}
		cfg, err := config.Load(config.DefaultPath)
		if err != nil {
			c.say("設定檔無法使用，請改用救援碼。", "The configuration is unusable. Use the rescue code instead.")
			cfg = &config.Config{}
		}
		var u config.AdminUser
		if i := slices.IndexFunc(cfg.Admin.Users, func(u config.AdminUser) bool { return u.Name == name && u.Role == "admin" }); i >= 0 {
			u = cfg.Admin.Users[i]
		}
		// 帳號不存在時也計算一次，回應時間才不會透露帳號是否存在。
		ok = authn.VerifyPassword(u.PasswordHash, pass) && u.Name != "" && c.totp.Verify(u.Name, u.TOTPSecret, code)
		c.actor = u.Name
	}
	if !ok {
		c.fails++
		c.actor = ""
		record("warn", "host.console.denied", "system", "主機操作畫面登入失敗")
		c.say("登入失敗。", "Sign-in failed.")
		time.Sleep(time.Duration(c.fails) * 2 * time.Second)
		return false
	}
	c.fails = 0
	record("info", "host.console", c.actor, "登入主機操作畫面")
	return true
}

// item 是一個選單項目。
type item struct {
	key, zh, en string
	run         func() error
}

// menu 顯示功能選單，直到登出或閒置過久。
func (c *console) menu() error {
	items := []item{
		{"1", "設定網路（IP、閘道、DNS）", "Network settings (IP, gateway, DNS)", c.network},
		{"2", "重設管理員密碼與動態碼", "Reset the web admin password and one-time code", c.resetAdmin},
		{"3", "解除管理介面的登入限制與封鎖", "Clear web sign-in limits and bans", c.clearAccess},
		{"4", "清除防火牆規則（先備份）", "Clear firewall rules (a backup is kept)", c.clearPolicy},
		{"5", "重新啟動防護服務", "Restart the protection service", c.restart},
		{"6", "查看服務紀錄", "Show service logs", c.logs},
		{"7", "立即更新套件與核心", "Update packages and kernel now", c.update},
		{"8", "換回先前的版本", "Restore a previous version", c.restore},
		{"9", "恢復主機登入（解除鎖定）", "Re-enable host logins (unlock)", c.unlock},
		{"r", "重新開機", "Reboot", func() error { return c.power("reboot") }},
		{"p", "關機", "Power off", func() error { return c.power("poweroff") }},
	}
	if c.rescue {
		items = append(items, item{"b", "繼續正常開機", "Continue normal boot", c.resume})
	}
	for {
		fmt.Println()
		for _, i := range items {
			fmt.Printf("  %s) %s\n", i.key, c.t(i.zh, i.en))
		}
		s, err := c.ask("  q) 登出\n\n請選擇：", "  q) Sign out\n\nChoose: ")
		if err != nil {
			return err
		}
		if s == "q" {
			return nil
		}
		n := slices.IndexFunc(items, func(i item) bool { return i.key == s })
		if n < 0 {
			continue
		}
		fmt.Println()
		if err := items[n].run(); err != nil {
			if errors.Is(err, errIdle) || errors.Is(err, errResume) {
				return err
			}
			c.fail(err)
		}
	}
}

// resume 離開救援模式，繼續正常開機。
func (c *console) resume() error {
	// Ubuntu 的救援選項會把預設目標換成救援模式，有這個檔案才會換回來。
	if err := os.WriteFile("/run/friendly_recovery.resume", nil, 0o600); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "--no-block", "isolate", "default.target").Run(); err != nil {
		return err
	}
	return errResume
}

// done 顯示完成並寫入紀錄。
func (c *console) done(action, format string, args ...any) {
	record("warn", action, c.actor, "主機操作畫面："+format, args...)
	c.say("完成。", "Done.")
}

// restartService 重新啟動防護服務。救援模式下其他服務沒有執行，留到正常開機時再啟動。
func (c *console) restartService() error {
	if c.rescue {
		return nil
	}
	return exec.Command("systemctl", "restart", "scrubd").Run()
}

// network 修改網路設定。
func (c *console) network() error {
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 {
			as, _ := i.Addrs()
			fmt.Printf("  %-16s %v\n", i.Name, as)
		}
	}
	n := NetConfig{Mode: ModeDHCP}
	if n.Iface, err = c.ask("介面名稱：", "Interface: "); err != nil || n.Iface == "" {
		return err
	}
	ip, err := c.ask("IP 與網段，例如 192.168.1.10/24（按 Enter 使用 DHCP）：", "IP with prefix, e.g. 192.168.1.10/24 (Enter for DHCP): ")
	if err != nil {
		return err
	}
	if ip != "" {
		n.Mode, n.Addrs = ModeStatic, make([]netip.Prefix, 1)
		if n.Addrs[0], err = netip.ParsePrefix(ip); err != nil {
			return errors.New(c.t("IP 不正確，格式應為 192.168.1.10/24", "invalid address; expected 192.168.1.10/24"))
		}
		gw, err := c.ask("閘道（可留空）：", "Gateway (optional): ")
		if err != nil {
			return err
		}
		if gw != "" {
			g, err := netip.ParseAddr(gw)
			if err != nil {
				return err
			}
			n.Gateways = []netip.Addr{g}
		}
	}
	dns, err := c.ask("DNS，以空白分隔（可留空）：", "DNS servers, space separated (optional): ")
	if err != nil {
		return err
	}
	for f := range strings.FieldsSeq(dns) {
		a, err := netip.ParseAddr(f)
		if err != nil {
			return err
		}
		n.DNS = append(n.DNS, a)
	}
	// 管理介面若有等待確認的網路設定，逾時會換回舊的，蓋掉這次的修改。
	if err := keepNet(); err != nil {
		return err
	}
	if err := n.Apply(os.Stdout); err != nil {
		return err
	}
	c.done("host.network", "修改 %s 的網路設定", n.Iface)
	// 管理介面若綁在舊的 IP，換了位址就會連不上。
	cfg, err := config.Load(config.DefaultPath)
	if err != nil {
		return err
	}
	host, port, _ := net.SplitHostPort(cfg.Admin.Listen)
	if a, err := netip.ParseAddr(host); err != nil || a.IsUnspecified() {
		return nil
	}
	ok, err := c.yes("管理介面目前只聽 "+cfg.Admin.Listen+"。要改為所有介面嗎？", "The web admin listens only on "+cfg.Admin.Listen+". Listen on all interfaces? ")
	if err != nil || !ok {
		return err
	}
	if err := editConfig(map[string]any{"admin.listen": ":" + port}); err != nil {
		return err
	}
	c.done("host.listen", "管理介面改為聽所有介面")
	return c.restartService()
}

// resetAdmin 為管理員產生新的密碼與動態碼密鑰。
func (c *console) resetAdmin() error {
	cfg, err := config.Load(config.DefaultPath)
	if err != nil {
		return err
	}
	for _, u := range cfg.Admin.Users {
		if u.Role == "admin" {
			fmt.Println("  " + u.Name)
		}
	}
	name, err := c.ask("要重設的帳號：", "Account to reset: ")
	if err != nil || name == "" {
		return err
	}
	raw := make([]byte, 15)
	rand.Read(raw)
	pass, secret := base64.RawURLEncoding.EncodeToString(raw), authn.NewTOTPSecret()
	hash, err := authn.HashPassword(pass)
	if err != nil {
		return err
	}
	changes, err := adminUser(cfg, name, map[string]any{"password_hash": hash, "totp_secret": secret})
	if err != nil {
		return err
	}
	err = editConfig(changes)
	if err != nil {
		return err
	}
	c.say("新密碼：%s\n動態碼密鑰：%s", "New password: %s\nOne-time code secret: %s", pass, secret)
	c.done("host.reset", "重設管理員 %s 的密碼與動態碼", name)
	err = c.restartService()
	_, e := c.ask("抄下後按 Enter，這些資料不會再顯示。", "Write these down, then press Enter. They are not shown again.")
	fmt.Print("\033[2J\033[H")
	return errors.Join(err, e)
}

// clearAccess 移除登入來源限制與封鎖。原檔改名保留。
func (c *console) clearAccess() error {
	return c.setAside("admin-access.json", "host.access", "解除管理介面的登入限制", "This removes the allowed-source list and all sign-in bans. ", "這會移除允許登入的來源與所有登入封鎖。")
}

// clearPolicy 移除防火牆規則。清洗與動態封鎖不受影響。
func (c *console) clearPolicy() error {
	return c.setAside("policy.json", "host.policy", "清除防火牆規則", "This removes all firewall, forwarding and NAT rules. ", "這會移除所有防火牆、轉發與 NAT 規則。")
}

// setAside 停止服務，把一個設定檔改名保留，再啟動服務；服務會改用預設值。
func (c *console) setAside(name, action, what, en, zh string) error {
	ok, err := c.yes(zh, en)
	if err != nil || !ok {
		return err
	}
	dir := config.DefaultDataDir
	if cfg, err := config.Load(config.DefaultPath); err == nil {
		dir = cfg.Node.DataDir
	}
	exec.Command("systemctl", "stop", "scrubd").Run()
	p := filepath.Join(dir, name)
	err = os.Rename(p, p+".bak-"+time.Now().Format("20060102-150405"))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err = errors.Join(err, c.restartService()); err == nil {
		c.done(action, "%s", what)
	}
	return err
}

// restart 重新啟動防護服務。
func (c *console) restart() error {
	if c.rescue {
		return errors.New(c.t("救援模式下無法啟動，請選擇繼續正常開機", "not available in rescue mode; continue normal boot instead"))
	}
	if err := c.restartService(); err != nil {
		return err
	}
	c.done("host.restart", "重新啟動防護服務")
	return nil
}

// logs 顯示最近的紀錄。直接印出，不使用分頁程式，因為分頁程式可以執行其他指令。
func (c *console) logs() error {
	out, err := exec.Command("journalctl", "--no-pager", "-q", "-n", "60", "-o", "short-iso", "-u", "scrubd", "-u", "scrubd-wan", "-u", "scrubd-host", "-u", "scrubd-update@*").Output()
	fmt.Println(printable(string(out)))
	return err
}

// printable 去掉控制字元，避免日誌內容操控終端機。
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
}

// update 立即更新套件，並等待完成。
func (c *console) update() error {
	if c.rescue {
		return RunUpdate(context.Background(), "packages", c.version)
	}
	if err := startUpdate("packages"); err != nil {
		return err
	}
	c.say("更新已開始，完成後會寫入紀錄；可以在管理介面查看進度。", "The update has started. Check its progress in the web admin.")
	return nil
}

// restore 換回升級時備份的版本與設定。
func (c *console) restore() error {
	const dir = "/var/backups/scrubd"
	list, _ := filepath.Glob(dir + "/*/scrubd")
	if len(list) == 0 {
		return errors.New(c.t("沒有先前版本的備份", "no backup of a previous version"))
	}
	for i, p := range list {
		fmt.Printf("  %d) %s\n", i+1, filepath.Base(filepath.Dir(p)))
	}
	s, err := c.ask("要換回哪一份（按 Enter 取消）：", "Which one (Enter to cancel): ")
	if err != nil || s == "" {
		return err
	}
	var n int
	if _, err := fmt.Sscan(s, &n); err != nil || n < 1 || n > len(list) {
		return errors.New(c.t("編號不正確", "invalid number"))
	}
	from := filepath.Dir(list[n-1])
	bin, err := executable()
	if err != nil {
		return err
	}
	exec.Command("systemctl", "stop", "scrubd").Run()
	// 先複製到旁邊再改名，斷電也不會留下寫到一半的執行檔。
	if err := errors.Join(runLogged(os.Stdout, "cp", "-a", "--", list[n-1], bin+".restore"), os.Rename(bin+".restore", bin)); err != nil {
		return err
	}
	relabel(bin)
	if b, err := os.ReadFile(from + "/etc/scrubd.yaml"); err == nil {
		if err := policy.WriteFileAtomic(config.DefaultPath, b); err != nil {
			return err
		}
	}
	if err := c.restartService(); err != nil {
		return err
	}
	c.done("host.restore", "換回備份 %s", filepath.Base(from))
	return nil
}

// unlock 還原主機原本的登入方式。root 原本沒有密碼時，必須先設定一組，否則仍然無法登入。
func (c *console) unlock() error {
	l, err := loadLock()
	if err != nil {
		return err
	}
	if l == nil {
		return errors.New(c.t("主機沒有關閉登入", "host logins are not disabled"))
	}
	ok, err := c.yes("這會恢復主機原本的登入方式，任何有帳號的人都能登入。", "This restores the original logins. Anyone with an account can sign in. ")
	if err != nil || !ok {
		return err
	}
	pass := ""
	if !slices.Contains(l.Roots, "root") && len(People()) == 0 {
		c.say("這台主機沒有任何可以登入的帳號，請設定 root 密碼。", "This host has no login account. Set a root password.")
		a, err := c.secret("密碼（至少 12 個字元）：", "Password (12+ characters): ")
		if err != nil {
			return err
		}
		b, err := c.secret("再輸入一次：", "Repeat: ")
		if err != nil {
			return err
		}
		if a != b || len(a) < 12 || strings.ContainsAny(a, ":\n") {
			return errors.New(c.t("兩次輸入不同、太短，或含有冒號", "the passwords differ, are too short, or contain a colon"))
		}
		pass = a
	}
	if err := UnlockHost(c.actor, os.Stdout); err != nil {
		return err
	}
	if pass != "" {
		p := exec.Command("chpasswd")
		p.Stdin = strings.NewReader("root:" + pass + "\n")
		if err := p.Run(); err != nil {
			return err
		}
	}
	if c.rescue {
		c.say("完成。重新開機後會出現原本的登入畫面。", "Done. The original login screen returns after a reboot.")
		return nil
	}
	c.say("完成，正在換回原本的登入畫面。", "Done. Returning to the original login screen.")
	startLogins()
	return nil
}

// power 重新開機或關機。會換上新核心時先說明，並再確認一次。
func (c *console) power(action string) error {
	if k := pendingKernel(); k != "" {
		missing, fatal := checkKernel(k)
		c.say("下次開機會換上新核心 %s。", "The next boot switches to the new kernel %s.", kernelVersion(k))
		if fatal != "" {
			c.say("警告：%s", "WARNING: the new kernel is incomplete (%s)", fatal)
		}
		if len(missing) > 0 {
			c.say("新核心缺少使用中的模組：%s", "The new kernel lacks modules in use: %s", strings.Join(missing, ", "))
		}
	}
	if u := updating(); u != "" {
		return errors.New(c.t("更新正在執行，請等更新完成", "an update is running; wait for it to finish"))
	}
	ok, err := c.yes("防護會中斷。", "Protection will be interrupted. ")
	if err != nil || !ok {
		return err
	}
	c.done("host."+action, map[string]string{"reboot": "重新開機", "poweroff": "關機"}[action])
	return exec.Command("systemctl", action).Run()
}
