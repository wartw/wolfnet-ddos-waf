package hostctl

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"scrubd/internal/httpx"
)

// Identity 是主機名稱、時區與校時設定。
type Identity struct {
	Hostname string   `json:"hostname"`
	Zone     string   `json:"zone"` // 例如 Asia/Taipei
	NTP      []string `json:"ntp"`  // 空白代表使用作業系統預設的伺服器
}

// IdentityStatus 是目前的設定與可選的時區。
type IdentityStatus struct {
	Identity
	Zones   []string `json:"zones"`
	Synced  bool     `json:"synced"`  // 是否已完成校時
	Service string   `json:"service"` // 使用的校時服務；空白代表沒有安裝
}

const (
	zoneDir     = "/usr/share/zoneinfo/"
	timesyncd   = "/etc/systemd/timesyncd.conf.d/50-scrubd.conf"
	chronyOff   = "#scrubd# "        // 停用的原有伺服器
	chronyBegin = "# scrubd 校時伺服器開始" // 本系統加入的段落
	chronyEnd   = "# scrubd 校時伺服器結束"
)

var (
	hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	zoneRE = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$`)
)

// Validate 檢查內容。這些文字會寫進設定檔，因此只接受確定安全的字元。
func (x Identity) Validate() error {
	if h := strings.ToLower(x.Hostname); len(h) > 64 || !hostRE.MatchString(h) {
		return errors.New("主機名稱只能使用英文、數字、連字號與句點，最長 64 個字元")
	}
	if !zoneRE.MatchString(x.Zone) {
		return errors.New("時區不正確，例如 Asia/Taipei")
	}
	if len(x.NTP) > 8 {
		return errors.New("校時伺服器最多 8 個")
	}
	for _, s := range x.NTP {
		if _, err := netip.ParseAddr(s); (err != nil || strings.Contains(s, "%")) && (len(s) > 253 || !hostRE.MatchString(strings.ToLower(s))) {
			return fmt.Errorf("校時伺服器「%s」不正確，請輸入網域名稱或 IP", s)
		}
	}
	return nil
}

// currentZone 讀取目前的時區名稱。
func currentZone() string {
	p, _ := filepath.EvalSymlinks("/etc/localtime")
	if z, ok := strings.CutPrefix(p, zoneDir); ok {
		// 部分名稱只是別名，解析後會變成另一個名稱，因此優先使用連結本身的內容。
		if l, err := os.Readlink("/etc/localtime"); err == nil {
			if _, v, ok := strings.Cut(l, "/zoneinfo/"); ok {
				return v
			}
		}
		return z
	}
	return "UTC"
}

// chronyConf 回傳 chrony 的設定檔與服務；沒有使用時為空白。
func chronyConf() (path, unit string) {
	for _, u := range []string{"chronyd.service", "chrony.service"} {
		if active(u) {
			return firstExisting("/etc/chrony/chrony.conf", "/etc/chrony.conf"), u
		}
	}
	return "", ""
}

// chronyServers 改寫 chrony 的設定：停用原有的伺服器並加入指定的；list 為空白時恢復原狀。
func chronyServers(old string, list []string) string {
	var out []string
	mine := false
	for l := range strings.Lines(old) {
		l = strings.TrimRight(l, "\n")
		switch {
		case l == chronyBegin:
			mine = true
		case l == chronyEnd:
			mine = false
		case mine:
		default:
			l = strings.TrimPrefix(l, chronyOff)
			f := strings.Fields(l)
			if len(list) > 0 && len(f) > 1 && slices.Contains([]string{"server", "pool", "peer", "sourcedir"}, f[0]) {
				l = chronyOff + l
			}
			out = append(out, l)
		}
	}
	if len(list) > 0 {
		out = append(out, chronyBegin)
		for _, s := range list {
			out = append(out, "server "+s+" iburst")
		}
		out = append(out, chronyEnd)
	}
	return strings.Join(out, "\n") + "\n"
}

// currentNTP 讀取本系統指定的校時伺服器，以及使用的校時服務。
func currentNTP() (list []string, service string) {
	list = []string{}
	if p, u := chronyConf(); u != "" {
		b, _ := os.ReadFile(p)
		_, s, ok := strings.Cut(string(b), chronyBegin+"\n")
		s, _, _ = strings.Cut(s, chronyEnd)
		for l := range strings.Lines(s) {
			if f := strings.Fields(l); ok && len(f) > 1 {
				list = append(list, f[1])
			}
		}
		return list, "chrony"
	}
	if firstExisting(unitDir+"systemd-timesyncd.service", "/usr/lib/systemd/system/systemd-timesyncd.service", "/lib/systemd/system/systemd-timesyncd.service") == "" {
		return list, ""
	}
	b, _ := os.ReadFile(timesyncd)
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "NTP="); ok {
			list = append(list, strings.Fields(v)...)
		}
	}
	return list, "systemd-timesyncd"
}

// setNTP 指定校時伺服器並重新校時。
func setNTP(list []string) error {
	if p, u := chronyConf(); u != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if err := writeSystem(p, chronyServers(string(b), list), fi.Mode().Perm()); err != nil {
			return err
		}
		if err := output("systemctl", "restart", u); err != nil { // 新內容無法啟動時換回
			return errors.Join(err, writeSystem(p, string(b), fi.Mode().Perm()), output("systemctl", "restart", u))
		}
		return nil
	}
	if _, s := currentNTP(); s == "" {
		return errors.New("主機沒有安裝可以設定的校時服務（chrony 或 systemd-timesyncd）")
	}
	if len(list) == 0 {
		if err := os.Remove(timesyncd); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := writeSystem(timesyncd, "# "+ownerMark+"\n[Time]\nNTP="+strings.Join(list, " ")+"\n", 0o644); err != nil {
		return err
	}
	return errors.Join(output("timedatectl", "set-ntp", "true"), output("systemctl", "restart", "systemd-timesyncd.service"))
}

// output 執行指令，失敗時把指令的訊息放進錯誤。
func output(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s：%w %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// hostsName 更新 /etc/hosts 中代表本機的 127.0.1.1；沒有這一行時不新增。
func hostsName(old, name string) string {
	var out strings.Builder
	short, _, dotted := strings.Cut(name, ".")
	for l := range strings.Lines(old) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "127.0.1.1" {
			l = "127.0.1.1\t" + name
			if dotted {
				l += " " + short
			}
			l += "\n"
		}
		out.WriteString(l)
	}
	return out.String()
}

// restartLater 稍後重新啟動服務，讓這次的回應先送出。沒有執行中的服務不會被啟動。
func restartLater(units ...string) {
	time.AfterFunc(1500*time.Millisecond, func() {
		if err := output("systemctl", append([]string{"--no-block", "try-restart"}, units...)...); err != nil {
			record("alert", "host.restart.failed", "system", "無法重新啟動服務：%v", err)
		}
	})
}

// identity 讀取目前的設定。
func identity() IdentityStatus {
	x := IdentityStatus{Identity: Identity{Zone: currentZone()}, Zones: []string{}}
	x.Hostname, _ = os.Hostname()
	x.NTP, x.Service = currentNTP()
	if out, err := exec.Command("timedatectl", "list-timezones").Output(); err == nil {
		x.Zones = strings.Fields(string(out))
	}
	out, _ := exec.Command("timedatectl", "show", "-p", "NTPSynchronized", "--value").Output()
	x.Synced = strings.TrimSpace(string(out)) == "yes"
	return x
}

// setIdentity 套用有變動的項目。回傳主程式是否會重新啟動。
func (s *server) setIdentity(in Identity) (bool, error) {
	if err := in.Validate(); err != nil {
		return false, err
	}
	if fi, err := os.Stat(zoneDir + in.Zone); err != nil || !fi.Mode().IsRegular() {
		return false, errors.New("這台主機沒有時區 " + in.Zone)
	}
	cur := identity()
	if !slices.Equal(in.NTP, cur.NTP) {
		if err := setNTP(in.NTP); err != nil {
			return false, err
		}
	}
	var units []string
	if in.Hostname != cur.Hostname {
		if err := output("hostnamectl", "set-hostname", in.Hostname); err != nil {
			return false, err
		}
		if b, err := os.ReadFile("/etc/hosts"); err == nil {
			if t := hostsName(string(b), in.Hostname); t != string(b) {
				if err := writeSystem("/etc/hosts", t, 0o644); err != nil {
					return false, err
				}
			}
		}
		units = append(units, "scrubd.service") // 主程式在隔離的環境執行，重新啟動才會看到新名稱
	}
	if in.Zone != cur.Zone {
		if err := output("timedatectl", "set-timezone", in.Zone); err != nil {
			return false, err
		}
		// 換算成新時區後，今天的排定時間可能剛過；從下一次開始計算，不補做。
		s.mu.Lock()
		now := time.Now()
		s.st.LastUpdate, s.st.LastReboot = now, now
		err := s.save()
		s.mu.Unlock()
		if err != nil {
			return false, err
		}
		units = []string{"scrubd.service", "scrubd-console@*.service", "scrubd-host.service"}
	}
	if len(units) > 0 {
		restartLater(units...)
	}
	return len(units) > 0, nil
}

// configRoutes 登記主機名稱、時區、校時與網路的動作。
func (s *server) configRoutes(handle func(string, func(*http.Request) (any, error))) {
	done := map[string]bool{"ok": true}
	handle("GET /identity", func(*http.Request) (any, error) { return identity(), nil })
	handle("POST /identity", func(r *http.Request) (any, error) {
		var in Identity
		if err := httpx.Decode(r, &in); err != nil {
			return nil, err
		}
		restart, err := s.setIdentity(in)
		return map[string]bool{"restart": restart}, err
	})
	handle("GET /network", func(*http.Request) (any, error) { return s.netStatus() })
	handle("GET /network/state", func(*http.Request) (any, error) { return s.netPendingStatus() })
	handle("POST /network", func(r *http.Request) (any, error) {
		var in struct {
			NetConfig
			By string `json:"by"`
		}
		if err := httpx.Decode(r, &in); err != nil {
			return nil, err
		}
		return done, s.stageNet(in.NetConfig, in.By)
	})
	handle("POST /network/confirm", func(*http.Request) (any, error) { return done, s.answerNet(true) })
	handle("POST /network/revert", func(*http.Request) (any, error) { return done, s.answerNet(false) })
	handle("POST /network/dismiss", func(*http.Request) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.st.NetNotice = ""
		return done, s.save()
	})
}
