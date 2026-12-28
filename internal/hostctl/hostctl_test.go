package hostctl

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"scrubd/internal/authn"
	"scrubd/internal/config"
)

// TestCompareVersion 確認核心版本依數字大小排序。
func TestCompareVersion(t *testing.T) {
	order := []string{"5.14.0-503.9.1.el9_5.x86_64", "5.14.0-503.14.1.el9_5.x86_64", "6.8.0-9-generic", "6.8.0-51-generic", "6.8.0-100-generic", "6.11.0-1-generic"}
	for i := range order {
		for j := range order {
			got := compareVersion(order[i], order[j])
			if (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("%s 與 %s 的順序錯誤：%d", order[i], order[j], got)
			}
		}
	}
	names := []string{"/boot/vmlinuz-6.8.0-9-generic", "/boot/vmlinuz-6.8.0-51-generic", "/boot/vmlinuz-0-rescue-abc", "/boot/vmlinuz-9.0.old", "/boot/config-9"}
	if v := newestKernel(names); v != "6.8.0-51-generic" {
		t.Errorf("最新核心判斷為 %q", v)
	}
}

// TestPlan 確認排程的前一次與下一次。
func TestPlan(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC) // 星期一
	for _, c := range []struct {
		p          Plan
		last, next string
	}{
		{Plan{Mode: "daily", Time: "04:30"}, "2026-12-28 04:30", "2026-12-29 04:30"},
		{Plan{Mode: "daily", Time: "10:00"}, "2026-12-28 10:00", "2026-12-29 10:00"},
		{Plan{Mode: "weekly", Weekday: 0, Time: "04:30"}, "2026-12-27 04:30", "2027-01-03 04:30"},
		{Plan{Mode: "monthly", Day: 28, Time: "23:00"}, "2026-11-28 23:00", "2026-12-28 23:00"},
		{Plan{Mode: "off", Time: "04:30"}, "0001-01-01 00:00", "0001-01-01 00:00"},
	} {
		const f = "2006-01-02 15:04"
		if l, n := c.p.last(now).Format(f), c.p.next(now).Format(f); l != c.last || n != c.next {
			t.Errorf("%+v：%s、%s", c.p, l, n)
		}
	}
}

// TestDecide 確認核心更新一定要先確認，而且確認只對當時的核心有效。
func TestDecide(t *testing.T) {
	now := time.Date(2026, 12, 28, 4, 31, 0, 0, time.UTC)
	at := now.Add(-time.Minute)
	old := now.AddDate(0, 0, -7)
	plan := Settings{Reboot: Plan{Mode: "daily", Time: "04:30"}}
	for _, c := range []struct {
		name    string
		st      state
		now     time.Time
		boot    time.Time
		pending string
		want    decision
	}{
		{"沒有排程", state{Settings: Settings{Reboot: Plan{Mode: "off", Time: "04:30"}}, LastReboot: old}, now, old, "k2", wait},
		{"定時且沒有新核心", state{Settings: plan, LastReboot: old}, now, old, "", reboot},
		{"定時但有新核心", state{Settings: plan, LastReboot: old}, now, old, "k2", hold},
		{"已處理過", state{Settings: plan, LastReboot: at}, now, old, "", wait},
		{"剛開機", state{Settings: plan, LastReboot: old}, now, now.Add(-time.Minute), "", skip},
		{"錯過太久", state{Settings: plan, LastReboot: old}, now.Add(5 * time.Hour), old, "", skip},
		{"已確認", state{Settings: plan, LastReboot: old, Approval: &Approval{At: at, Kernel: "k2"}}, now, old, "k2", reboot},
		{"確認後又換核心", state{Approval: &Approval{At: at, Kernel: "k2"}}, now, old, "k3", mismatch},
		{"確認時沒有核心，之後才出現", state{Approval: &Approval{At: at}}, now, old, "k2", mismatch},
		{"確認的時間未到，定時不可搶先", state{Settings: plan, LastReboot: old, Approval: &Approval{At: now.Add(time.Hour), Kernel: "k2"}}, now, old, "k2", hold},
		{"確認後錯過", state{Settings: Settings{Reboot: Plan{Mode: "off", Time: "04:30"}}, Approval: &Approval{At: old, Kernel: "k2"}}, now, old, "k2", skip},
	} {
		if got := c.st.decide(c.now, c.boot, c.pending); got != c.want {
			t.Errorf("%s：得到 %d，應為 %d", c.name, got, c.want)
		}
	}
}

// TestRescueCode 確認救援碼可以用不同寫法輸入，錯誤的則拒絕。
func TestRescueCode(t *testing.T) {
	code, hash, err := newRescue()
	if err != nil || len(code) != 29 {
		t.Fatal(code, err)
	}
	l := &Lock{Rescue: hash}
	if !l.checkRescue(code) || !l.checkRescue(strings.ToLower(strings.ReplaceAll(code, "-", " "))) {
		t.Error("正確的救援碼被拒絕")
	}
	bad := "A"
	if code[0] == 'A' {
		bad = "C"
	}
	for _, s := range []string{"", bad + code[1:], code + "A", code[:28]} {
		if l.checkRescue(s) {
			t.Errorf("接受了錯誤的救援碼 %q", s)
		}
	}
	if (&Lock{}).checkRescue(code) {
		t.Error("沒有雜湊時不可通過")
	}
}

// TestAdminUser 確認重設帳號只換掉指定的欄位，其他帳號不變。
func TestAdminUser(t *testing.T) {
	h1, _ := authn.HashPassword("password-number-one")
	h2, _ := authn.HashPassword("password-number-two")
	src := "# 註解\nadmin:\n  enabled: true\n  listen: \"127.0.0.1:9443\"   # 只聽本機\n  users:\n    - name: bob\n      password_hash: \"" + h1 + "\"\n      totp_secret: " + authn.NewTOTPSecret() +
		"\n      role: viewer\n    - {name: admin, password_hash: '" + h1 + "', totp_secret: \"" + authn.NewTOTPSecret() + "\", role: admin}\n"
	old, err := config.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := adminUser(old, "admin", map[string]any{"password_hash": h2})
	if err != nil {
		t.Fatal(err)
	}
	ch["admin.listen"] = ":9443"
	out, err := config.Edit([]byte(src), ch)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse(out)
	if err != nil {
		t.Fatal(err, string(out))
	}
	u := c.Admin.Users
	if c.Admin.Listen != ":9443" || u[0] != old.Admin.Users[0] || u[1].PasswordHash != h2 || u[1].TOTPSecret != old.Admin.Users[1].TOTPSecret || u[1].Role != "admin" {
		t.Errorf("修改結果不正確：%+v", c.Admin)
	}
	if !strings.HasPrefix(string(out), "# 註解\n") {
		t.Error("註解遺失")
	}
	if _, err := adminUser(old, "nobody", nil); err == nil {
		t.Error("不存在的帳號應該失敗")
	}
}

// TestInterfaces 確認只取代指定介面的段落。
func TestInterfaces(t *testing.T) {
	old := "source /etc/network/interfaces.d/*\nauto lo eth0\niface lo inet loopback\n\nallow-hotplug eth0\niface eth0 inet dhcp\n    mtu 1400\niface eth1 inet static\n    address 10.0.0.1/24\n"
	n := NetConfig{Iface: "eth0", Mode: ModeStatic, Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}, Gateways: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
	want := "source /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\niface eth1 inet static\n    address 10.0.0.1/24\n\nauto eth0\niface eth0 inet static\n    address 192.0.2.10/24\n    gateway 192.0.2.1\n    dns-nameservers 192.0.2.53\n"
	if got := n.interfaces(old); got != want {
		t.Errorf("得到：\n%s", got)
	}
}

// TestRelease 確認發行資訊與雜湊的解析。
func TestRelease(t *testing.T) {
	r, err := parseRelease(strings.NewReader(`{"tag_name":"v0.21.0","assets":[{"name":"SHA256SUMS","browser_download_url":"https://x/s"},{"name":"bad","browser_download_url":"http://x/b"}]}`))
	if err != nil || r.version != "0.21.0" || r.files["SHA256SUMS"] == "" || r.files["bad"] != "" {
		t.Error(r, err)
	}
	if _, err := parseRelease(strings.NewReader(`{"tag_name":"v1.0.0; rm -rf"}`)); err == nil {
		t.Error("接受了不正確的版本名稱")
	}
	h := strings.Repeat("a", 64)
	if s, err := sumOf(strings.NewReader("bbb  y\n"+h+"  scrubd-1.tar.gz\n"), "scrubd-1.tar.gz"); err != nil || s != h {
		t.Error(s, err)
	}
	if _, err := sumOf(strings.NewReader(h+"  other\n"), "scrubd-1.tar.gz"); err == nil {
		t.Error("沒有列出的檔案應該失敗")
	}
}

// TestDiff 確認更新內容的整理。
func TestDiff(t *testing.T) {
	got := strings.Join(diffPackages(map[string]string{"a": "1", "b": "1", "c": "1"}, map[string]string{"a": "2", "b": "1", "d": "3"}), "|")
	if got != "a 1 → 2|新增 d 3|移除 c 1" {
		t.Error(got)
	}
	k := keptBack("The following packages have been kept back:\n  x y\n  z\nThe following packages will be upgraded:\n  w\n")
	if strings.Join(k, ",") != "x,y,z" {
		t.Error(k)
	}
}

// TestShowsChinese 確認主機螢幕一律用英文，包含救援模式的 /dev/console。
func TestShowsChinese(t *testing.T) {
	for _, c := range []struct {
		tty, active string
		want        bool
	}{
		{"/dev/tty1", "tty0", false}, {"/dev/ttyS0", "tty0 ttyS0", true}, {"/dev/pts/0", "tty0", true},
		{"/dev/console", "ttyS0 tty0\n", false}, {"/dev/console", "tty0 ttyS0\n", true}, {"/dev/console", "", false},
	} {
		if got := showsChinese(c.tty, c.active); got != c.want {
			t.Errorf("%s（%q）得到 %v", c.tty, c.active, got)
		}
	}
}
