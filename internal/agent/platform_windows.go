package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"scrubd/internal/edrproto"
)

// safeOpenFlags 在 Windows 沒有對應的旗標；開啟後仍會確認檔案類型。
const safeOpenFlags = 0

// changeTime 取得檔案的修改時間。
func changeTime(fi fs.FileInfo) int64 { return fi.ModTime().UnixNano() }

// windowsWatch 依系統目錄產生預設監看的檔案。
func windowsWatch() []watchRule {
	root := cmpOr(os.Getenv("SystemRoot"), `C:\Windows`)
	data := cmpOr(os.Getenv("ProgramData"), `C:\ProgramData`)
	const startup = `\Microsoft\Windows\Start Menu\Programs\Startup`
	return []watchRule{
		{globs: []string{data + startup, `C:\Users\*\AppData\Roaming` + startup}, kind: edrproto.KindPersist, rule: "startup", name: "開機啟動項目變更（T1547.001）", severity: 2, content: true},
		{globs: []string{root + `\System32\drivers\etc\hosts`}, kind: edrproto.KindFile, rule: "system_config", name: "hosts 檔變更（T1565.001）", severity: 3},
		{globs: []string{data + `\ssh\administrators_authorized_keys`, data + `\ssh\sshd_config`, `C:\Users\*\.ssh\authorized_keys`}, kind: edrproto.KindPersist, rule: "ssh_keys", name: "SSH 登入設定變更（T1098.004）", severity: 2},
		{globs: []string{root + `\System32\GroupPolicy\Machine\Scripts`, root + `\System32\GroupPolicy\User\Scripts`}, recursive: true, kind: edrproto.KindPersist, rule: "logon_script", name: "登入腳本變更（T1037）", severity: 2, content: true},
	}
}

// platformSensors 列出 Windows 的偵測項目。
func platformSensors() []sensor {
	l := NewLogins()
	out := []sensor{{"程序監看", watchProcs}, loginSensor(l), fileSensor(windowsWatch()), {"自動執行監看", watchAutoruns}, {"連線監看", watchConns}}
	for ch := range winChannels {
		out = append(out, sensor{"事件記錄 " + ch, func(ctx context.Context, a *Agent) error { return watchChannel(ctx, a, l, ch) }})
	}
	return out
}

// systemName 回傳 Windows 版本。
var systemName = sync.OnceValue(func() string {
	v := windows.RtlGetVersion()
	name := "Windows"
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if s, _, err := k.GetStringValue("ProductName"); err == nil {
			name = s
		}
	}
	return fmt.Sprintf("%s（組建 %d）", name, v.BuildNumber)
})

// watchProcs 每秒掃描一次新程序；執行時間短於一秒的可能漏掉，PowerShell 等內容另由事件記錄補足。
func watchProcs(ctx context.Context, a *Agent) error {
	seen := map[uint32]uint64{}
	self := uint32(os.Getpid())
	return every(ctx, time.Second, func() error {
		ps, err := listProcs()
		if err != nil {
			return err
		}
		next := make(map[uint32]uint64, len(ps))
		for pid, entry := range ps {
			if pid == 0 || pid == 4 || pid == self { // 系統程序與自己
				continue
			}
			start, exe := procInfo(pid)
			next[pid] = start
			if old, ok := seen[pid]; ok && old == start {
				continue
			}
			ppid := entry.ParentProcessID
			p := Proc{PID: int(pid), PPID: int(ppid), Start: start, Exe: cmpOr(exe, windows.UTF16ToString(entry.ExeFile[:])), Cmd: commandLine(pid)}
			// 父程序的 PID 可能已被重複使用；比較早啟動的才可能是父程序。
			if pstart, pexe := procInfo(ppid); pstart != 0 && pstart <= start {
				p.Parent = pexe
			}
			p.User = processUser(pid)
			if f, bad := Inspect("windows", p); bad {
				a.Emit(f)
			}
		}
		seen = next
		return nil
	})
}

// listProcs 列出所有程序。
func listProcs() (map[uint32]windows.ProcessEntry32, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	out := map[uint32]windows.ProcessEntry32{}
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		out[e.ProcessID] = e
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return out, nil
}

// procInfo 取得程序的啟動時間與執行檔；無權限時回傳零值。
func procInfo(pid uint32) (uint64, string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, ""
	}
	defer windows.CloseHandle(h)
	start, _ := startTime(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return start, ""
	}
	return start, windows.UTF16ToString(buf[:n])
}

// startTime 取得程序的啟動時間。
func startTime(h windows.Handle) (uint64, error) {
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return 0, err
	}
	return uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime), nil
}

// processCommandLineInformation 是 NtQueryInformationProcess 查詢命令列的代號（Windows 8.1 起）。
const processCommandLineInformation = 60

// commandLine 取得程序的命令列；無法取得時回傳空字串。
func commandLine(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uintptr, (64<<10+64)/int(unsafe.Sizeof(uintptr(0)))) // 對齊指標；UNICODE_STRING 最長 64 KB
	size := uint32(len(buf)) * uint32(unsafe.Sizeof(uintptr(0)))
	var got uint32
	if windows.NtQueryInformationProcess(h, processCommandLineInformation, unsafe.Pointer(&buf[0]), size, &got) != nil {
		return ""
	}
	s := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	if s.Buffer == nil || uint32(s.Length) > size {
		return ""
	}
	return s.String()
}

// processUser 查出程序的擁有者。
func processUser(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var t windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &t) != nil {
		return ""
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return ""
	}
	name, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return u.User.Sid.String()
	}
	return domain + `\` + name
}

// killProcess 結束程序；以同一個控制代碼核對啟動時間，不會結束到重複使用 PID 的其他程序。
func killProcess(pid int, start uint64) error {
	if pid <= 4 || pid == os.Getpid() {
		return errors.New("不可結束這個程序")
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("無法開啟程序，可能已經結束：%w", err)
	}
	defer windows.CloseHandle(h)
	if now, err := startTime(h); err != nil || now != start {
		return errors.New("程序已經結束")
	}
	return windows.TerminateProcess(h, 1)
}

// 事件記錄的系統函式；標準函式庫沒有提供。
var (
	wevtapi       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath = 0x1
	evtQueryForward     = 0x100
	evtQueryReverse     = 0x200
	evtRenderXML        = 1
)

// queryEvents 查詢事件記錄，最多回傳 max 筆 XML。
func queryEvents(channel, query string, reverse bool, max int) ([]string, error) {
	if err := procEvtQuery.Find(); err != nil {
		return nil, err
	}
	c, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return nil, err
	}
	q, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return nil, err
	}
	dir := uintptr(evtQueryForward)
	if reverse {
		dir = evtQueryReverse
	}
	h, _, e := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|dir)
	if h == 0 {
		return nil, fmt.Errorf("無法讀取事件記錄 %s：%w", channel, e)
	}
	defer procEvtClose.Call(h)
	var out []string
	for len(out) < max {
		var ev [32]uintptr
		var n uint32
		ok, _, e := procEvtNext.Call(h, uintptr(min(len(ev), max-len(out))), uintptr(unsafe.Pointer(&ev[0])), 1000, 0, uintptr(unsafe.Pointer(&n)))
		if ok == 0 {
			if errors.Is(e, windows.ERROR_NO_MORE_ITEMS) || errors.Is(e, windows.ERROR_TIMEOUT) {
				break
			}
			return out, e
		}
		for _, x := range ev[:n] {
			if s, err := renderEvent(x); err == nil {
				out = append(out, s)
			}
			procEvtClose.Call(x)
		}
	}
	return out, nil
}

// renderEvent 把一筆事件轉成 XML。
func renderEvent(h uintptr) (string, error) {
	buf := make([]uint16, 16<<10)
	for {
		var used, props uint32
		ok, _, e := procEvtRender.Call(0, h, evtRenderXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if ok != 0 {
			return windows.UTF16ToString(buf), nil
		}
		if !errors.Is(e, windows.ERROR_INSUFFICIENT_BUFFER) || used > 1<<20 {
			return "", e
		}
		buf = make([]uint16, used/2+1)
	}
}

// watchChannel 每 3 秒讀取一個事件記錄的新內容。啟動前的舊事件不處理。
func watchChannel(ctx context.Context, a *Agent, l *Logins, channel string) error {
	var last uint64
	latest := func() (uint64, error) {
		xs, err := queryEvents(channel, "*", true, 1)
		if err != nil || len(xs) == 0 {
			return 0, err
		}
		e, _, _, err := parseWinEvent(xs[0])
		return e.System.RecordID, err
	}
	var err error
	if last, err = latest(); err != nil {
		return err
	}
	return every(ctx, 3*time.Second, func() error {
		for {
			xs, err := queryEvents(channel, fmt.Sprintf("*[System[(%s) and EventRecordID>%d]]", winChannels[channel], last), false, 500)
			if err != nil {
				return err
			}
			for _, x := range xs {
				login, f, id := judgeWinEvent(x)
				last = max(last, id)
				if login != nil {
					if g, now := l.Add(*login, time.Now()); now {
						a.Emit(g)
					}
				}
				if f != nil {
					a.Emit(*f)
				}
			}
			if len(xs) < 500 {
				break
			}
		}
		// 記錄遭到清除時編號會重新開始；最新編號比已處理的小就從頭讀起。
		if now, err := latest(); err == nil && now < last {
			last = 0
		}
		return nil
	})
}

// autorunKeys 是登入或開機時自動執行程式的登錄機碼。
var autorunKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
}

// readAutoruns 讀取全機與所有已載入使用者的自動執行項目。
func readAutoruns() (map[string]string, error) {
	out := map[string]string{}
	read := func(root registry.Key, prefix, path string) error {
		k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer k.Close()
		names, err := k.ReadValueNames(-1)
		if err != nil {
			return err
		}
		for _, n := range names {
			if v, _, err := k.GetStringValue(n); err == nil {
				out[prefix+path+`\`+n] = v
			}
		}
		return nil
	}
	var errs []error
	for _, p := range autorunKeys {
		errs = append(errs, read(registry.LOCAL_MACHINE, `HKLM\`, p))
	}
	users, err := registry.USERS.ReadSubKeyNames(-1)
	errs = append(errs, err)
	for _, u := range users {
		if strings.HasPrefix(u, "S-1-5-21-") && !strings.HasSuffix(u, "_Classes") {
			for _, p := range autorunKeys {
				errs = append(errs, read(registry.USERS, `HKU\`, u+`\`+p))
			}
		}
	}
	// 登入程式與偵錯工具劫持（T1547.004、T1546.012）。
	const winlogon = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, winlogon, registry.QUERY_VALUE); err == nil {
		for _, n := range []string{"Shell", "Userinit"} {
			if v, _, err := k.GetStringValue(n); err == nil {
				out[`HKLM\`+winlogon+`\`+n] = v
			}
		}
		k.Close()
	}
	return out, errors.Join(errs...)
}

// watchAutoruns 定期比對自動執行項目。
func watchAutoruns(ctx context.Context, a *Agent) error {
	var last map[string]string
	return every(ctx, 15*time.Second, func() error {
		now, err := readAutoruns()
		if err != nil {
			return err
		}
		for k, v := range now {
			if old, had := last[k]; last != nil && (!had || old != v) {
				f := edrproto.Finding{Kind: edrproto.KindPersist, Rule: "autorun", Name: "自動執行項目變更（T1547.001）", Severity: 3, Target: k, Text: "執行：" + Redact(v)}
				if why := suspiciousWinCommand(v); why != "" {
					f.Severity, f.Text = 1, f.Text+"；內容可疑："+why
				}
				a.Emit(f)
			}
		}
		last = now
		return nil
	})
}

var procGetExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	tcpTableOwnerPIDAll = 5
	tcpListen           = 2
	tcpEstablished      = 5
)

// tcpTable 讀取指定位址家族的 TCP 連線表。
func tcpTable(family uint32) ([]byte, error) {
	if err := procGetExtendedTCPTable.Find(); err != nil {
		return nil, err
	}
	size := uint32(64 << 10)
	for range 5 { // 連線數可能在兩次呼叫之間增加
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerPIDAll, 0)
		if r == 0 {
			return buf, nil
		}
		if e := windows.Errno(r); e != windows.ERROR_INSUFFICIENT_BUFFER {
			return nil, e
		}
		size += 16 << 10
	}
	return nil, errors.New("連線表持續變動，無法讀取")
}

// parseTCPTable 解析連線表。IPv4 每列 24 位元組，IPv6 每列 56 位元組；連接埠是網路位元組順序。
func parseTCPTable(b []byte, v6 bool) []conn {
	le, be := binary.LittleEndian, binary.BigEndian
	n, row := int(le.Uint32(b)), 24
	if v6 {
		row = 56
	}
	var out []conn
	for i := range n {
		at := 4 + i*row
		if at+row > len(b) {
			break
		}
		r := b[at : at+row]
		var c conn
		var state uint32
		if v6 {
			l, _ := netip.AddrFromSlice(r[0:16])
			m, _ := netip.AddrFromSlice(r[24:40])
			c.local, c.remote = netip.AddrPortFrom(l.Unmap(), be.Uint16(r[20:])), netip.AddrPortFrom(m.Unmap(), be.Uint16(r[44:]))
			state, c.owner = le.Uint32(r[48:]), uint64(le.Uint32(r[52:]))
		} else {
			state = le.Uint32(r)
			c.local = netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:8])), be.Uint16(r[8:]))
			c.remote = netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[12:16])), be.Uint16(r[16:]))
			c.owner = uint64(le.Uint32(r[20:]))
		}
		if c.listen = state == tcpListen; c.listen || state == tcpEstablished {
			out = append(out, c)
		}
	}
	return out
}

// watchConns 定期檢查 TCP 連線與監聽埠。
func watchConns(ctx context.Context, a *Agent) error {
	// 49152 以上是 Windows 的動態埠，RPC 服務會任意使用，不列為新的監聽埠。
	c := Conns{ignore: func(p uint16) bool { return p >= 49152 }}
	return every(ctx, 10*time.Second, func() error {
		t4, err := tcpTable(windows.AF_INET)
		if err != nil {
			return err
		}
		rows := parseTCPTable(t4, false)
		if t6, err := tcpTable(windows.AF_INET6); err == nil {
			rows = append(rows, parseTCPTable(t6, true)...)
		}
		finds, peers := c.Update(rows, time.Now(), func(pid uint64) (int, string) {
			_, exe := procInfo(uint32(pid))
			return int(pid), exe
		})
		a.Emit(finds...)
		a.addRemotes(peers)
		return nil
	})
}

// 隔離規則使用固定的編號，代理重新啟動後才能找到並移除上次建立的規則。
var (
	wfProvider = wf.ProviderID{Data1: 0x7f1b6c52, Data2: 0x3a0e, Data3: 0x4d5b, Data4: [8]byte{0x9c, 0x21, 0x5a, 0x7e, 0x11, 0xd4, 0x60, 0x01}}
	wfSublayer = wf.SublayerID{Data1: 0x7f1b6c52, Data2: 0x3a0e, Data3: 0x4d5b, Data4: [8]byte{0x9c, 0x21, 0x5a, 0x7e, 0x11, 0xd4, 0x60, 0x02}}
	wfDone     string // 目前已套用的內容，相同時不重做
)

// isolate 以 Windows 篩選平台（WFP）隔離主機。規則自成最高優先的一層，不受既有防火牆規則影響，
// 並設為永久，重新開機後在代理啟動之前就已經生效。
func isolate(server netip.AddrPort, allow []netip.Prefix) error {
	s, err := wf.New(&wf.Options{Name: "scrubd-agent"})
	if err != nil {
		return err
	}
	defer s.Close()
	want := fmt.Sprint(server, allow)
	if wfDone == want && countRules(s) > 0 {
		return nil
	}
	if err := clearWFP(s); err != nil {
		return err
	}
	if err := addWFP(s, server, allow); err != nil {
		return errors.Join(err, clearWFP(s)) // 只套用一半時全部撤回，並回報失敗
	}
	wfDone = want
	return nil
}

// addWFP 建立隔離規則。
func addWFP(s *wf.Session, server netip.AddrPort, allow []netip.Prefix) error {
	if err := s.AddProvider(&wf.Provider{ID: wfProvider, Name: "scrubd-agent", Persistent: true}); err != nil {
		return err
	}
	if err := s.AddSublayer(&wf.Sublayer{ID: wfSublayer, Name: "scrubd 主機隔離", Provider: wfProvider, Weight: math.MaxUint16, Persistent: true}); err != nil {
		return err
	}
	add := func(layer wf.LayerID, weight uint64, action wf.Action, name string, ms ...*wf.Match) error {
		id, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		if err := s.AddRule(&wf.Rule{ID: wf.RuleID(id), Name: "scrubd " + name, Layer: layer, Sublayer: wfSublayer, Provider: wfProvider, Weight: weight, Conditions: ms, Action: action, Persistent: true}); err != nil {
			return fmt.Errorf("隔離規則「%s」：%w", name, err)
		}
		return nil
	}
	eq := func(f wf.FieldID, v any) *wf.Match { return &wf.Match{Field: f, Op: wf.MatchTypeEqual, Value: v} }
	in4, in6, out4, out6 := wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6, wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6
	var errs []error
	for _, l := range []wf.LayerID{in4, in6, out4, out6} {
		errs = append(errs, add(l, 100, wf.ActionPermit, "本機", &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback}),
			add(l, 1, wf.ActionBlock, "隔離"))
	}
	srv, out := server.Addr().Unmap(), out4
	if srv.Is6() {
		out = out6
	}
	errs = append(errs, add(out, 100, wf.ActionPermit, "連線到 scrubd", eq(wf.FieldIPProtocol, wf.IPProtoTCP), eq(wf.FieldIPRemoteAddress, srv), eq(wf.FieldIPRemotePort, server.Port())),
		add(out4, 100, wf.ActionPermit, "DHCP", eq(wf.FieldIPProtocol, wf.IPProtoUDP), eq(wf.FieldIPRemotePort, uint16(67))),
		add(out6, 100, wf.ActionPermit, "DHCPv6", eq(wf.FieldIPProtocol, wf.IPProtoUDP), eq(wf.FieldIPRemotePort, uint16(547))),
		add(in6, 100, wf.ActionPermit, "鄰居探索", eq(wf.FieldIPProtocol, wf.IPProtoICMPV6)),
		add(out6, 100, wf.ActionPermit, "鄰居探索", eq(wf.FieldIPProtocol, wf.IPProtoICMPV6)))
	for _, p := range allow {
		layers := []wf.LayerID{in4, out4}
		if p.Addr().Is6() {
			layers = []wf.LayerID{in6, out6}
		}
		for _, l := range layers {
			errs = append(errs, add(l, 100, wf.ActionPermit, "管理網段", eq(wf.FieldIPRemoteAddress, p.Masked())))
		}
	}
	return errors.Join(errs...)
}

// countRules 計算目前的隔離規則數；讀取失敗時回傳 0，讓呼叫者重新建立。
func countRules(s *wf.Session) int {
	rs, err := s.Rules()
	if err != nil {
		return 0
	}
	return len(slices.DeleteFunc(rs, func(r *wf.Rule) bool { return r.Sublayer != wfSublayer }))
}

// clearWFP 移除本代理建立的所有規則。
func clearWFP(s *wf.Session) error {
	wfDone = ""
	rs, err := s.Rules()
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range rs {
		if r.Sublayer == wfSublayer {
			errs = append(errs, s.DeleteRule(r.ID))
		}
	}
	subs, err := s.Sublayers()
	errs = append(errs, err)
	if slices.ContainsFunc(subs, func(x *wf.Sublayer) bool { return x.ID == wfSublayer }) {
		errs = append(errs, s.DeleteSublayer(wfSublayer))
	}
	provs, err := s.Providers()
	errs = append(errs, err)
	if slices.ContainsFunc(provs, func(x *wf.Provider) bool { return x.ID == wfProvider }) {
		errs = append(errs, s.DeleteProvider(wfProvider))
	}
	return errors.Join(errs...)
}

// release 解除隔離。
func release() error {
	s, err := wf.New(&wf.Options{Name: "scrubd-agent"})
	if err != nil {
		return err
	}
	defer s.Close()
	return clearWFP(s)
}
