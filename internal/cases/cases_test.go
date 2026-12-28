package cases

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/notify"
)

// outbox 收集送出的告警。
type outbox struct {
	list []notify.Message
	min  int
}

// MinEvents 回傳測試用的閥值。
func (o *outbox) MinEvents() int { return max(o.min, 1) }

// Send 收集告警。
func (o *outbox) Send(m notify.Message) { o.list = append(o.list, m) }

// hosts 模擬主機代理。
type hosts struct {
	on   map[string]bool
	fail bool
}

// Find 找出主機。
func (h *hosts) Find(n string) (string, bool, bool) { on, ok := h.on[n]; return n, on, ok }

// SetIsolated 變更隔離狀態。
func (h *hosts) SetIsolated(id string, on bool, _ string) error {
	if h.fail {
		return errors.New("失敗")
	}
	h.on[id] = on
	return nil
}

// setup 建立測試用的案件模組。
func setup(t *testing.T, dir string) (*Manager, *outbox, *hosts) {
	t.Helper()
	o, h := &outbox{}, &hosts{on: map[string]bool{"web1": false, "db1": false}}
	m, err := New(dir, o, h, func(string, string, string) {})
	if err != nil {
		t.Fatal(err)
	}
	return m, o, h
}

var attacker = netip.MustParsePrefix("203.0.113.9/32")

// inc 建立一件事件。
func inc(kind, host string, src netip.Prefix, sev int) core.Incident {
	return core.Incident{Time: time.Now(), Kind: kind, Host: host, Source: src, Severity: sev, Module: "edr", Rule: kind + "_r", RuleName: kind, Target: "t"}
}

// TestCorrelate 確認單一層面的外部攻擊不開案、跨層面才開案，且攻擊來源出現在主機上時升為嚴重。
func TestCorrelate(t *testing.T) {
	m, o, _ := setup(t, t.TempDir())
	for range 50 {
		m.handle(inc(core.KindWAF, "", attacker, 1))
	}
	m.handle(inc(core.KindBlock, "", attacker, 0))
	m.handle(inc(core.KindLoginOK, "web1", attacker, 1))
	if len(m.cases) != 0 {
		t.Fatal("單純的網站攻擊不應開案")
	}
	m.handle(inc(core.KindSSHLogin, "", attacker, 3))
	if len(m.active) != 1 || len(o.list) != 1 {
		t.Fatal("跨層面沒有開案", len(m.active), len(o.list))
	}
	c := m.active[0]
	if c.Severity != 3 || c.Events != 51 || len(c.Layers) != 2 {
		t.Fatalf("%+v", c)
	}
	m.handle(inc(core.KindHostProcess, "web1", attacker, 2))
	if len(m.active) != 1 || c.Severity != 1 || len(o.list) != 2 || c.Hosts[0] != "web1" {
		t.Fatalf("沒有升級：%+v", c)
	}
	if left := time.Until(c.Due); left > 15*time.Minute || left < 14*time.Minute {
		t.Fatal("期限沒有依新的嚴重度調整", left)
	}
	m.handle(inc(core.KindHostFile, "db1", netip.Prefix{}, 2)) // 無關的主機另開一案
	if len(m.active) != 2 {
		t.Fatal(len(m.active))
	}
	m.handle(inc(core.KindHostLogin, "db1", attacker, 2)) // 同時符合兩案時互相註明
	if len(c.Related) != 1 {
		t.Fatal("沒有註明關聯")
	}
}

// TestWorkflow 確認接手、結案、重新開啟、人工判定嚴重度與存檔。
func TestWorkflow(t *testing.T) {
	dir := t.TempDir()
	m, o, _ := setup(t, dir)
	m.handle(inc(core.KindHostProcess, "web1", netip.Prefix{}, 2))
	id := m.active[0].ID
	now := time.Now()
	m.tick(now.Add(59 * time.Minute))
	if len(o.list) != 1 {
		t.Fatal("期限內不應提醒")
	}
	for k := range 200 {
		m.tick(now.Add(time.Duration(k) * time.Hour))
	}
	if n := len(o.list) - 1; n != maxReminders || !o.list[1].Escalate {
		t.Fatal("升級次數不正確", n)
	}
	if m.Change(id, "amy", Update{Status: "x"}) == nil || m.Change(id, "amy", Update{Status: StatusClosed}) == nil || m.Change("../x", "amy", Update{}) == nil {
		t.Fatal("接受不正確的更新")
	}
	must := func(u Update) {
		t.Helper()
		if err := m.Change(id, "amy", u); err != nil {
			t.Fatal(err)
		}
	}
	must(Update{Status: StatusWorking, Severity: 4})
	if c := m.cases[id]; c.Assignee != "amy" || !c.Due.IsZero() || c.Acked.IsZero() {
		t.Fatalf("%+v", c)
	}
	m.handle(inc(core.KindHostProcess, "web1", netip.Prefix{}, 1))
	if m.cases[id].Severity != 4 {
		t.Fatal("改掉了人員判定的嚴重度")
	}
	must(Update{Status: StatusClosed, Resolution: ResolvedFalse, Note: "測試"})
	m.handle(inc(core.KindHostProcess, "web1", netip.Prefix{}, 2))
	if len(m.active) != 1 || m.active[0].ID == id {
		t.Fatal("結案後應另開新案")
	}
	if err := m.flush(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "cases", "Cbroken.json"), []byte("{"), 0o600) // 單一檔案損壞不影響啟動
	m2, _, _ := setup(t, dir)
	if len(m2.cases) != 2 || m2.cases[id].Resolution != ResolvedFalse || len(m2.active) != 1 {
		t.Fatal("重新載入後不同")
	}
	if err := m2.Change(id, "bob", Update{Status: StatusWorking}); err != nil || len(m2.active) != 2 {
		t.Fatal("無法重新開啟", err)
	}
	if _, st := m2.List(false, 1); st.Waiting != 1 {
		t.Fatalf("%+v", st)
	}
	m2.Change(id, "bob", Update{Status: StatusClosed, Resolution: ResolvedFixed})
	m2.pruneLocked(time.Now().Add(keepClosed + time.Hour))
	if _, err := os.Stat(m2.casePath(id)); len(m2.cases) != 1 || !os.IsNotExist(err) {
		t.Fatal("過期案件沒有刪除")
	}
}

// TestIsolate 確認自動隔離預設關閉、只針對嚴重跡象，且代理離線不會觸發。
func TestIsolate(t *testing.T) {
	m, _, h := setup(t, t.TempDir())
	m.handle(inc(core.KindHostProcess, "web1", netip.Prefix{}, 1))
	if h.on["web1"] {
		t.Fatal("預設不應自動隔離")
	}
	if err := m.SetFlow([5]int{0, 1, 2, 3, 4}, true); err != nil {
		t.Fatal(err)
	}
	m.handle(inc(core.KindHostProcess, "db1", netip.Prefix{}, 2))
	m.handle(inc(core.KindHostAgent, "db1", netip.Prefix{}, 1))
	spoof := inc(core.KindDeviceIDS, "db1", netip.Prefix{}, 1) // 外部設備的日誌可能偽造，不可觸發隔離
	spoof.Module = "syslog"
	m.handle(spoof)
	if h.on["db1"] {
		t.Fatal("不應隔離")
	}
	m.handle(inc(core.KindHostProcess, "web1", netip.Prefix{}, 1))
	if !h.on["web1"] {
		t.Fatal("沒有自動隔離")
	}
	if m.SetFlow([5]int{0, -1}, false) == nil {
		t.Fatal("接受負的期限")
	}
}

// TestMute 確認忽略規則，以及不允許影響範圍過大的規則。
func TestMute(t *testing.T) {
	m, _, _ := setup(t, t.TempDir())
	if m.AddMute(Mute{Rule: "host_process_r"}, "a") == nil || m.AddMute(Mute{Host: "web1"}, "a") == nil {
		t.Fatal("接受範圍過大的規則")
	}
	if err := m.AddMute(Mute{Rule: "host_process_r", Host: "web1"}, "a"); err != nil {
		t.Fatal(err)
	}
	m.handle(inc(core.KindHostProcess, "web1", netip.Prefix{}, 1))
	if len(m.cases) != 0 || m.Settings().Mutes[0].Hits != 1 {
		t.Fatal("沒有忽略")
	}
	m.handle(inc(core.KindHostProcess, "db1", netip.Prefix{}, 1))
	if len(m.cases) != 1 {
		t.Fatal("忽略了其他主機")
	}
	if err := m.DeleteMute(m.Settings().Mutes[0].ID); err != nil || len(m.Settings().Mutes) != 0 {
		t.Fatal(err)
	}
}

// TestFlood 確認大規模攻擊只開一案，資料量有上限，且嚴重事件不會被大量事件擠掉。
func TestFlood(t *testing.T) {
	m, o, _ := setup(t, t.TempDir())
	src := func(n int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(11 + n>>16), byte(n >> 8), byte(n), 1}), 32)
	}
	for n := range 3000 {
		m.handle(inc(core.KindBlock, "", src(n), 0))
	}
	if len(m.active) != 1 || !m.active[0].Mass || len(o.list) != 1 || m.active[0].Events != 3000 {
		t.Fatal("大規模攻擊沒有合併", len(m.active), len(o.list), m.active[0].Events)
	}
	if err := m.HasSource(m.active[0].ID, src(1)); err == nil {
		t.Fatal("來源檢查不正確")
	}
	for n := range maxTrails + 500 {
		m.handle(inc(core.KindWAF, "", src(n), 1))
	}
	if len(m.trails) > maxTrails {
		t.Fatal("沒有限制記憶體", len(m.trails))
	}
	for n := range 400 {
		x := inc(core.KindHostProcess, "web1", netip.Prefix{}, 2)
		x.Target = fmt.Sprint(n)
		m.handle(x)
	}
	for _, c := range m.active {
		if len(c.Timeline) > maxTimeline {
			t.Fatal("時間軸過長", len(c.Timeline))
		}
	}
	for range queueSize + 10 {
		m.OnIncident(inc(core.KindWAF, "", attacker, 1))
	}
	m.OnIncident(inc(core.KindHostProcess, "web1", netip.Prefix{}, 1))
	if m.dropped.Load() != 10 || len(m.urgent) != 1 {
		t.Fatal("嚴重事件被擠掉", m.dropped.Load(), len(m.urgent))
	}
}

// TestAD 確認 AD 的入侵跡象會開案，一般變更不會，且密碼噴灑不會被當成已入侵。
func TestAD(t *testing.T) {
	m, _, h := setup(t, t.TempDir())
	if err := m.SetFlow([5]int{}, true); err != nil {
		t.Fatal(err)
	}
	m.handle(inc(core.KindADChange, "dc1", attacker, 3))
	m.handle(inc(core.KindADLogin, "dc1", attacker, 0))
	if len(m.cases) != 0 {
		t.Fatal("一般變更與單純登入失敗不應開案")
	}
	m.handle(inc(core.KindWAF, "", attacker, 1))
	m.handle(inc(core.KindADAlert, "dc1", attacker, 2))
	if len(m.active) != 1 || m.active[0].Severity != 2 {
		t.Fatalf("%+v", m.active)
	}
	h.on["dc1"] = false
	x := inc(core.KindADAlert, "dc1", attacker, 1)
	x.Module = "syslog"
	m.handle(x)
	if m.active[0].Severity != 1 || h.on["dc1"] {
		t.Fatal("嚴重度不正確，或因外部日誌自動隔離了網域控制站")
	}
}

// TestThreshold 確認中、低等級的案件累積到閥值才通知一次，嚴重與高等級立即通知。
func TestThreshold(t *testing.T) {
	m, o, _ := setup(t, t.TempDir())
	o.min = 4
	web := inc(core.KindWAF, "", attacker, 3)
	login := inc(core.KindSSHLogin, "", attacker, 3)
	m.handle(web)
	m.handle(login)
	if len(m.active) != 1 || len(o.list) != 0 || !m.active[0].Held {
		t.Fatal("未達閥值就通知", len(m.active), o.list)
	}
	for range 5 {
		m.handle(web)
	}
	if len(o.list) != 1 || m.active[0].Held {
		t.Fatal("達到閥值後應通知一次", o.list)
	}
	m.handle(inc(core.KindHostProcess, "db1", netip.Prefix{}, 2))
	if len(o.list) != 2 {
		t.Fatal("高等級沒有立即通知")
	}
}
