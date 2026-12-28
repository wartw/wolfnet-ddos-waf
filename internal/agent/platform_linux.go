package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"scrubd/internal/edrproto"
)

// safeOpenFlags 讓開檔時不跟隨連結，也不會卡在具名管線。
const safeOpenFlags = unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

// changeTime 取得檔案的狀態變更時間；內容修改時間可以任意偽造，這個不行。
func changeTime(fi fs.FileInfo) int64 {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(s.Ctim.Sec)*1e9 + int64(s.Ctim.Nsec)
	}
	return fi.ModTime().UnixNano()
}

// linuxWatch 是預設監看的檔案。順序代表優先權：同一個檔案只套用第一條符合的規則。
var linuxWatch = []watchRule{
	{globs: []string{"/etc/ld.so.preload"}, kind: edrproto.KindPersist, rule: "ld_preload", name: "劫持所有程式的載入設定（T1574.006）", severity: 1},
	{globs: []string{"/root/.ssh/authorized_keys*", "/home/*/.ssh/authorized_keys*", "/var/lib/*/.ssh/authorized_keys*"}, kind: edrproto.KindPersist, rule: "ssh_keys", name: "SSH 登入金鑰變更（T1098.004）", severity: 2},
	{globs: []string{"/etc/sudoers", "/etc/sudoers.d"}, kind: edrproto.KindAccount, rule: "sudoers", name: "sudo 權限變更（T1548.003）", severity: 2},
	{globs: []string{"/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs", "/etc/anacrontab"},
		kind: edrproto.KindPersist, rule: "cron", name: "排程變更（T1053.003）", severity: 3, content: true},
	{globs: []string{"/etc/systemd/system", "/etc/systemd/system/*.service.d", "/etc/init.d", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/udev/rules.d"},
		kind: edrproto.KindPersist, rule: "service", name: "開機服務變更（T1543.002）", severity: 3, content: true},
	{globs: []string{"/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/bashrc", "/root/.bashrc", "/root/.profile", "/root/.bash_profile", "/home/*/.bashrc", "/home/*/.profile", "/home/*/.bash_profile"},
		kind: edrproto.KindPersist, rule: "shell_profile", name: "登入腳本變更（T1546.004）", severity: 3, content: true},
	{globs: []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/etc/pam.d", "/etc/nsswitch.conf", "/etc/hosts", "/etc/resolv.conf"},
		kind: edrproto.KindFile, rule: "system_config", name: "系統安全設定變更（T1556）", severity: 3},
}

// platformSensors 列出 Linux 的偵測項目。
func platformSensors() []sensor {
	l := NewLogins()
	return []sensor{
		{"程序監看", watchProcs},
		{"登入監看", func(ctx context.Context, a *Agent) error { return watchLogins(ctx, a, l) }},
		loginSensor(l),
		fileSensor(linuxWatch),
		{"帳號監看", watchAccounts},
		{"連線監看", watchConns},
	}
}

// systemName 回傳發行版名稱。
var systemName = sync.OnceValue(func() string {
	b, _ := os.ReadFile("/etc/os-release")
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return "Linux"
})

// 程序事件連接器（proc connector）的常數，見核心的 linux/connector.h 與 cn_proc.h。
const (
	cnProc         = 1 // CN_IDX_PROC 與 CN_VAL_PROC
	procListen     = 1 // PROC_CN_MCAST_LISTEN
	procEventExec  = 2 // PROC_EVENT_EXEC
	nlHeader       = 16
	cnHeader       = 20
	procPollPeriod = 2 * time.Second
)

// watchProcs 由核心即時通知每個新程序；核心不支援時改為每 2 秒掃描一次。
func watchProcs(ctx context.Context, a *Agent) error {
	fd, err := openProcEvents()
	if err != nil {
		return pollProcs(ctx, a, err)
	}
	defer unix.Close(fd)
	// 定期逾時，才能發現 ctx 已結束。
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	names := userNames{}
	if err := sweepProcs(a, names); err != nil { // 先訂閱再掃描，中間啟動的程序才不會漏掉
		return err
	}
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ENOBUFS) { // 程序產生得太快，核心捨棄了部分通知
			a.setSensor("程序監看", errors.New("程序數量過多，部分程序沒有檢查"))
			continue
		}
		if err != nil {
			return err
		}
		if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 { // 只接受核心送來的訊息
			continue
		}
		for _, pid := range execPIDs(buf[:n]) {
			if p, ok := readProc(pid, names); ok && pid != os.Getpid() && p.PPID != os.Getpid() {
				if f, bad := Inspect("linux", p); bad {
					a.Emit(f)
				}
			}
		}
	}
	return nil
}

// openProcEvents 開啟程序事件連接器並要求開始通知。
func openProcEvents() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		return -1, err
	}
	fail := func(err error) (int, error) { unix.Close(fd); return -1, err }
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnProc}); err != nil {
		return fail(err)
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20) // 盡量加大緩衝；失敗不影響功能
	e := binary.NativeEndian
	m := make([]byte, nlHeader+cnHeader+4)
	e.PutUint32(m[0:], uint32(len(m)))
	e.PutUint16(m[4:], unix.NLMSG_DONE)
	e.PutUint32(m[12:], uint32(os.Getpid()))
	e.PutUint32(m[16:], cnProc)
	e.PutUint32(m[20:], cnProc)
	e.PutUint16(m[32:], 4) // 內容長度
	e.PutUint32(m[36:], procListen)
	if err := unix.Sendto(fd, m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fail(err)
	}
	return fd, probeProcEvents(fd)
}

// probeProcEvents 確認真的收得到通知。容器內可以開啟連接器卻永遠沒有事件，
// 若不檢查就會看似正常、實際上什麼都沒偵測。
func probeProcEvents(fd int) error {
	fail := func(err error) error { unix.Close(fd); return err }
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
		return fail(err)
	}
	c := exec.Command("/bin/sh", "-c", ":")
	if err := c.Start(); err != nil {
		return fail(err)
	}
	defer c.Wait()
	buf := make([]byte, 64<<10)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			break
		}
		if len(execPIDs(buf[:n])) > 0 {
			return nil
		}
	}
	return fail(errors.New("核心沒有送出程序通知"))
}

// execPIDs 從通知中取出「執行新程式」的 PID。
func execPIDs(b []byte) []int {
	e := binary.NativeEndian
	var out []int
	for len(b) >= nlHeader {
		size := int(e.Uint32(b))
		if size < nlHeader || size > len(b) {
			break
		}
		// 標頭之後是 what(4) cpu(4) timestamp(8) pid(4) tgid(4)。
		if m := b[nlHeader:size]; len(m) >= cnHeader+24 && e.Uint32(m) == cnProc && e.Uint32(m[cnHeader:]) == procEventExec {
			out = append(out, int(e.Uint32(m[cnHeader+20:])))
		}
		b = b[min((size+3)&^3, len(b)):]
	}
	return out
}

// sweepProcs 檢查代理啟動前就在執行的程序；主機可能在安裝代理之前就已遭入侵。
func sweepProcs(a *Agent, names userNames) error {
	ds, err := os.ReadDir("/proc")
	for _, d := range ds {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		if p, ok := readProc(pid, names); ok && p.PPID != os.Getpid() {
			if f, bad := Inspect("linux", p); bad {
				a.Emit(f)
			}
		}
	}
	return err
}

// pollProcs 以掃描方式找出新程序；執行時間短於掃描間隔的程序會漏掉，因此在狀態中說明。
func pollProcs(ctx context.Context, a *Agent, cause error) error {
	a.setSensor("程序監看", fmt.Errorf("無法使用核心通知（%v），改為每 2 秒掃描，可能漏掉很短暫的程序", cause))
	seen, names := map[int]uint64{}, userNames{}
	return every(ctx, procPollPeriod, func() error {
		ds, err := os.ReadDir("/proc")
		if err != nil {
			return err
		}
		next := make(map[int]uint64, len(seen))
		for _, d := range ds {
			pid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			_, start, ok := procStat(pid)
			if !ok {
				continue
			}
			next[pid] = start
			if seen[pid] == start || pid == os.Getpid() {
				continue
			}
			if p, ok := readProc(pid, names); ok && p.PPID != os.Getpid() {
				if f, bad := Inspect("linux", p); bad {
					a.Emit(f)
				}
			}
		}
		seen = next
		return nil
	})
}

// procStat 讀取父程序與啟動時間。程序名稱可能含有空白與括號，因此從最後一個右括號之後解析。
func procStat(pid int) (ppid int, start uint64, ok bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, false
	}
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 20 {
		return 0, 0, false
	}
	ppid, err1 := strconv.Atoi(f[1])
	start, err2 := strconv.ParseUint(f[19], 10, 64)
	return ppid, start, err1 == nil && err2 == nil
}

// userNames 快取 uid 對應的帳號名稱。
type userNames map[uint32]string

// get 查出帳號名稱；查不到時回傳 uid。
func (u userNames) get(uid uint32) string {
	if n, ok := u[uid]; ok {
		return n
	}
	n := strconv.Itoa(int(uid))
	if x, err := user.LookupId(n); err == nil {
		n = x.Username
	}
	if len(u) > 10000 {
		clear(u)
	}
	u[uid] = n
	return n
}

// readProc 讀取程序資料；程序已結束時回傳 false。
func readProc(pid int, names userNames) (Proc, bool) {
	dir := fmt.Sprintf("/proc/%d", pid)
	ppid, start, ok := procStat(pid)
	if !ok {
		return Proc{}, false
	}
	exe, err := os.Readlink(dir + "/exe")
	if err != nil {
		return Proc{}, false // 核心執行緒，或已經結束
	}
	p := Proc{PID: pid, PPID: ppid, Start: start, Exe: strings.TrimSuffix(exe, " (deleted)")}
	if f, err := os.Open(dir + "/cmdline"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(f, 16<<10))
		f.Close()
		p.Cmd = strings.TrimSpace(string(bytes.ReplaceAll(bytes.TrimRight(b, "\x00"), []byte{0}, []byte{' '})))
	}
	if ppid > 0 {
		p.Parent, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", ppid))
	}
	var st unix.Stat_t
	if unix.Stat(dir, &st) == nil {
		p.User = names.get(st.Uid)
	}
	return p, true
}

// killProcess 結束程序；啟動時間不符代表 PID 已被其他程序使用。
func killProcess(pid int, start uint64) error {
	if pid <= 1 || pid == os.Getpid() {
		return errors.New("不可結束這個程序")
	}
	// 先取得程序的固定參照再核對，避免核對之後 PID 剛好換人。
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer p.Release()
	if _, now, ok := procStat(pid); !ok || now != start {
		return errors.New("程序已經結束")
	}
	return p.Kill()
}

// watchLogins 讀取登入記錄：優先使用 systemd journal，沒有時改讀 auth.log 或 secure。
func watchLogins(ctx context.Context, a *Agent, l *Logins) error {
	handle := func(comm, msg string) {
		switch comm {
		case "sshd", "sshd-session", "sshd-auth":
			if x, ok := ParseSSHD(msg); ok {
				if f, now := l.Add(x, time.Now()); now {
					a.Emit(f)
				}
			}
		case "sudo":
			if u, ok := ParseSudo(msg); ok {
				a.Emit(edrproto.Finding{Kind: edrproto.KindLogin, Rule: "sudo_denied", Name: "sudo 遭到拒絕（T1548.003）", Severity: 3, Target: u, User: u, Text: "帳號 " + u + " 使用 sudo 被拒絕"})
			}
		}
	}
	if bin, err := exec.LookPath("journalctl"); err == nil {
		if fi, err := os.Stat("/run/systemd/journal/socket"); err == nil && !fi.IsDir() {
			return followJournal(ctx, bin, handle)
		}
	}
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if _, err := os.Stat(p); err == nil {
			return followFile(ctx, p, handle)
		}
	}
	return errors.New("找不到 systemd journal、/var/log/auth.log 或 /var/log/secure")
}

// followJournal 持續讀取 journal。_COMM 與 _UID 由系統填寫，一般使用者無法冒充 sshd 寫入假記錄。
func followJournal(ctx context.Context, bin string, handle func(comm, msg string)) error {
	c := exec.CommandContext(ctx, bin, "-f", "-n", "0", "-q", "-o", "json", "_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth", "_COMM=sudo")
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e struct {
			Comm string          `json:"_COMM"`
			Msg  json.RawMessage `json:"MESSAGE"`
		}
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			handle(e.Comm, journalText(e.Msg))
		}
	}
	c.Process.Kill()
	return errors.Join(errors.New("journalctl 已結束"), sc.Err(), c.Wait())
}

// journalText 解析訊息；含有特殊字元時 journal 會改用位元組陣列表示。
func journalText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var ns []int
	if json.Unmarshal(raw, &ns) != nil {
		return ""
	}
	b := make([]byte, len(ns))
	for i, n := range ns {
		b[i] = byte(n)
	}
	return strings.ToValidUTF8(string(b), "?")
}

// followFile 持續讀取傳統記錄檔，並處理檔案輪替。
func followFile(ctx context.Context, path string, handle func(comm, msg string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	rd := bufio.NewReader(f)
	line := ""
	return every(ctx, time.Second, func() error {
		for {
			s, err := rd.ReadString('\n')
			if line += s; len(line) > 64<<10 {
				line = ""
			}
			if err == nil {
				if comm, msg, ok := parseSyslog(line); ok {
					handle(comm, msg)
				}
				line = ""
				continue
			}
			if err != io.EOF {
				return err
			}
			break
		}
		old, err1 := f.Stat()
		now, err2 := os.Stat(path)
		pos, _ := f.Seek(0, io.SeekCurrent)
		if err1 == nil && err2 == nil && os.SameFile(old, now) && now.Size() >= pos {
			return nil
		}
		next, err := os.Open(path)
		if err != nil {
			return nil // 輪替途中，下一次再試
		}
		f.Close()
		f, line = next, ""
		rd.Reset(f)
		return nil
	})
}

// parseSyslog 從記錄檔的一行取出程式名稱與訊息。
func parseSyslog(line string) (comm, msg string, ok bool) {
	head, msg, ok := strings.Cut(strings.TrimRight(line, "\r\n"), ": ")
	if !ok {
		return "", "", false
	}
	tag := head[strings.LastIndexByte(head, ' ')+1:]
	comm, _, _ = strings.Cut(tag, "[")
	return comm, msg, true
}

// watchAccounts 定期比對帳號與高權限群組。
func watchAccounts(ctx context.Context, a *Agent) error {
	var acc Accounts
	return every(ctx, 15*time.Second, func() error {
		p, err := os.ReadFile("/etc/passwd")
		if err != nil {
			return err
		}
		g, err := os.ReadFile("/etc/group")
		if err != nil {
			return err
		}
		a.Emit(acc.Update(string(p), string(g))...)
		return nil
	})
}

// watchConns 定期檢查 TCP 連線與監聽埠。
func watchConns(ctx context.Context, a *Agent) error {
	var c Conns
	return every(ctx, 10*time.Second, func() error {
		var rows []conn
		for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			f, err := os.Open(p)
			if errors.Is(err, fs.ErrNotExist) { // 沒有啟用 IPv6
				continue
			}
			if err != nil {
				return err
			}
			rows = append(rows, parseProcTCP(f)...)
			f.Close()
		}
		finds, peers := c.Update(rows, time.Now(), socketOwner)
		a.Emit(finds...)
		a.addRemotes(peers)
		return nil
	})
}

// parseProcTCP 解析 /proc/net/tcp。只取已建立（01）與監聽（0A）的項目。
func parseProcTCP(r io.Reader) []conn {
	var out []conn
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || (f[3] != "01" && f[3] != "0A") {
			continue
		}
		local, ok1 := parseHexAddr(f[1])
		remote, ok2 := parseHexAddr(f[2])
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if ok1 && ok2 && err == nil {
			out = append(out, conn{local, remote, f[3] == "0A", inode})
		}
	}
	return out
}

// parseHexAddr 解析核心的十六進位位址；每 4 個位元組是本機位元組順序。
func parseHexAddr(s string) (netip.AddrPort, bool) {
	ip, port, ok := strings.Cut(s, ":")
	b, err1 := hex.DecodeString(ip)
	p, err2 := strconv.ParseUint(port, 16, 16)
	if !ok || err1 != nil || err2 != nil || len(b)%4 != 0 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
	}
	a, ok := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), ok
}

// socketOwner 找出持有某個 socket 的程序。
func socketOwner(inode uint64) (int, string) {
	want := fmt.Sprintf("socket:[%d]", inode)
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		if l, err := os.Readlink(fd); err == nil && l == want {
			pid, _ := strconv.Atoi(strings.Split(fd, "/")[2])
			exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			return pid, exe
		}
	}
	return 0, ""
}

// isolateTable 是代理專用的 nftables 表；與 scrubd 或其他防火牆互不影響。
const isolateTable = "scrubd_agent"

// isolateRules 產生隔離規則：只允許本機、scrubd、管理網段，以及維持網路所需的 DHCP 與 IPv6 鄰居探索。
// 不放行「已建立的連線」，攻擊者目前的連線才會立即中斷。
func isolateRules(server netip.AddrPort, allow []netip.Prefix) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	fam := func(a netip.Addr) string {
		if a.Is4() {
			return "ip"
		}
		return "ip6"
	}
	s := server.Addr().Unmap()
	w("table inet %s\ndelete table inet %s\ntable inet %s {", isolateTable, isolateTable, isolateTable)
	w(" chain iso_in {\n  type filter hook input priority -300; policy drop;\n  iifname \"lo\" accept")
	w("  %s saddr %s tcp sport %d accept", fam(s), s, server.Port())
	w("  udp dport { 68, 546 } accept\n  icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept")
	for _, p := range allow {
		w("  %s saddr %s accept", fam(p.Addr()), p.Masked())
	}
	w(" }\n chain iso_out {\n  type filter hook output priority -300; policy drop;\n  oifname \"lo\" accept")
	w("  %s daddr %s tcp dport %d accept", fam(s), s, server.Port())
	w("  udp dport { 67, 547 } accept\n  icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept")
	for _, p := range allow {
		w("  %s daddr %s accept", fam(p.Addr()), p.Masked())
	}
	w(" }\n chain iso_fwd { type filter hook forward priority -300; policy drop; }\n}")
	return b.String()
}

// nft 執行 nft；只從系統目錄尋找，避免執行到被放在其他位置的同名程式。
func nft(stdin string, args ...string) error {
	bin := ""
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if _, err := os.Stat(p); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		return errors.New("主機沒有 nft，請先安裝 nftables 套件")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.Stdin = strings.NewReader(stdin)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("nft：%w：%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// isolate 套用隔離規則；整份規則在同一筆交易中取代，不會有空窗。
func isolate(server netip.AddrPort, allow []netip.Prefix) error {
	return nft(isolateRules(server, allow), "-f", "-")
}

// release 解除隔離。
func release() error {
	if nft("", "list", "table", "inet", isolateTable) != nil {
		return nil // 沒有隔離
	}
	return nft("", "delete", "table", "inet", isolateTable)
}
