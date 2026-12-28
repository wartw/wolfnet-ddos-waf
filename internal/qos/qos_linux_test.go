//go:build linux

package qos

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// needVM 略過一般環境；這些測試會更改網路設定，請在虛擬機以 root 執行，並需要 iperf3。
func needVM(t *testing.T) {
	t.Helper()
	if os.Getenv("SCRUBD_QOS_TEST") == "" {
		t.Skip("設定 SCRUBD_QOS_TEST=1 並在虛擬機執行")
	}
}

// sh 執行一段測試用的指令。
func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("sh", "-ec", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s\n%v\n%s", script, err, out)
	}
	return string(out)
}

// iperf 從 host 連到 dst，回傳接收端量到的 Mbps。down 為 true 時測下載。
func iperf(t *testing.T, host, dst string, port, streams int, down bool) float64 {
	t.Helper()
	args := []string{"netns", "exec", host, "iperf3", "-J", "-c", dst, "-p", fmt.Sprint(port), "-t", "8", "-O", "4", "-P", fmt.Sprint(streams)}
	if down {
		args = append(args, "-R")
	}
	out, err := exec.Command("ip", args...).Output()
	var r struct {
		Error string
		End   struct {
			Sum struct {
				BPS float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		}
	}
	if e := json.Unmarshal(out, &r); err != nil || e != nil || r.Error != "" {
		t.Errorf("iperf3 %s：%v %v %s", host, err, e, r.Error)
	}
	return r.End.Sum.BPS / 1e6
}

// userBytes 直接從核心讀取每位使用者的累計下載量。
func userBytes(m *Manager) map[string]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	stats, _ := usage(ifbDown)
	out := map[string]uint64{}
	for a, u := range m.flows[0].users {
		out[a.String()] = stats[minor(m.flows[0].id, u.slot)].bytes
	}
	return out
}

// fakeWAN 模擬多線路功能提供的資料。
type fakeWAN struct {
	mu   sync.Mutex
	line Line
	rtt  float64
}

// set 更改線路介面與延遲。
func (f *fakeWAN) set(iface string, rtt float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.line.Iface, f.rtt = iface, rtt
}

// source 轉成 QoS 使用的介面。
func (f *fakeWAN) source() Source {
	return Source{
		Lines: func() []Line { f.mu.Lock(); defer f.mu.Unlock(); return []Line{f.line} },
		Quality: func(int) (float64, float64, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.rtt, 0, f.rtt > 0
		},
	}
}

// network 是測試用的網路：h1、h2 在 lan1，h3 在 lan2；wan1 是乙太網路線路，
// tun9 是沒有乙太網路標頭的線路（與 PPP 相同）。對外流量都經過 NAT。
const network = `
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
for n in h1 h2 h3 out; do ip netns add $n; ip -n $n link set lo up; done
ip link add lan1 type bridge; ip link set lan1 up
for i in 1 2; do ip link add p$i type veth peer name eth0 netns h$i; ip link set p$i master lan1 up; done
ip link add lan2 type veth peer name eth0 netns h3; ip link set lan2 up
ip addr add 10.1.0.1/24 dev lan1; ip addr add 10.2.0.1/24 dev lan2; ip -6 addr add fd01::1/64 dev lan1 nodad
for i in 1 2; do ip -n h$i addr add 10.1.0.1$i/24 dev eth0; ip -n h$i -6 addr add fd01::1$i/64 dev eth0 nodad; done
ip -n h3 addr add 10.2.0.13/24 dev eth0
for i in 1 2 3; do ip -n h$i link set eth0 up; done
for i in 1 2; do ip -n h$i route add default via 10.1.0.1; ip -n h$i -6 route add default via fd01::1; done
ip -n h3 route add default via 10.2.0.1
ip link add wan1 type veth peer name eth0 netns out; ip link set wan1 up; ip -n out link set eth0 up
ip addr add 192.0.2.1/24 dev wan1; ip -n out addr add 192.0.2.2/24 dev eth0
ip -6 addr add fd02::1/64 dev wan1 nodad; ip -n out -6 addr add fd02::2/64 dev eth0 nodad; ip -n out -6 route add default via fd02::1
` + tunnel + `
ip -n out link add tun9 type ipip local 192.0.2.2 remote 192.0.2.1; ip -n out addr add 172.16.0.2/30 dev tun9; ip -n out link set tun9 up
nft 'table ip nat { chain post { type nat hook postrouting priority 100; oifname { "wan1", "tun9" } masquerade; }; }'
for p in 1 2 3; do ip netns exec out iperf3 -s -D -p 520$p; done
ip netns exec h2 iperf3 -s -D -p 5209
sleep 2`

const tunnel = "ip link add tun9 type ipip local 192.0.2.1 remote 192.0.2.2; ip addr add 172.16.0.1/30 dev tun9; ip link set tun9 up"

// TestTraffic 用真實流量測試整形、公平分配、多內網介面、線路重建、自動調降與清除。
func TestTraffic(t *testing.T) {
	needVM(t)
	sh(t, network)
	wan := &fakeWAN{line: Line{ID: 1, Name: "主線", Iface: "wan1", Down: 40, Up: 10}}
	m := New(filepath.Join(t.TempDir(), "qos.json"), wan.source(), func(l, s string) { t.Log(l, s) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	within := func(name string, v, lo, hi float64) {
		t.Helper()
		t.Logf("%s：%.1f Mbps", name, v)
		if v < lo || v > hi {
			t.Errorf("%s 為 %.1f Mbps，預期 %.1f 到 %.1f", name, v, lo, hi)
		}
	}
	within("沒有 QoS 的下載", iperf(t, "h1", "192.0.2.2", 5201, 1, true), 60, 1e6)
	s := Defaults()
	s.Enabled, s.LANs, s.Users = true, []string{"lan1", "lan2"}, 20
	if err := m.Set(ctx, s); err != nil {
		t.Fatal(err)
	}
	within("單人下載", iperf(t, "h1", "192.0.2.2", 5201, 1, true), 30, 39)
	within("單人上傳", iperf(t, "h1", "192.0.2.2", 5201, 1, false), 7.5, 9.8)
	within("IPv6 下載", iperf(t, "h1", "fd02::2", 5201, 1, true), 30, 39)
	within("內網之間", iperf(t, "h3", "10.1.0.12", 5209, 1, false), 60, 1e6)

	// h1 用 8 條連線、h2 與 h3 各 1 條：三人仍應平均，且兩個內網介面合計不超過整條線路。
	// 各測試的起訖時間不同，因此以核心的累計值計算三人同時傳輸的那一段。
	sh(t, `
ip netns exec h1 iperf3 -c 192.0.2.2 -p 5201 -t 40 -R -P 8 >/dev/null 2>&1 &
ip netns exec h2 iperf3 -c 192.0.2.2 -p 5202 -t 40 -R >/dev/null 2>&1 &
ip netns exec h3 iperf3 -c 192.0.2.2 -p 5203 -t 40 -R >/dev/null 2>&1 &
sleep 12`)
	first, start := userBytes(m), time.Now()
	t.Log("滿載時的延遲：", sh(t, "ip netns exec h2 ping -c 50 -i 0.2 -q 192.0.2.2 | tail -1"))
	time.Sleep(5 * time.Second)
	last, secs := userBytes(m), time.Since(start).Seconds()
	var got []float64
	sum := 0.0
	for _, a := range []string{"10.1.0.11", "10.1.0.12", "10.2.0.13"} {
		v := float64(last[a]-first[a]) * 8 / 1e6 / secs
		got, sum = append(got, v), sum+v
	}
	t.Logf("三人同時下載：%.1f", got)
	within("三人合計", sum, 30, 39)
	if slices.Min(got) < slices.Max(got)*0.8 {
		t.Errorf("分配不平均：%.1f", got)
	}
	time.Sleep(25 * time.Second)

	// 滿載且延遲升高時要自動調降。
	wan.set("wan1", 10)
	time.Sleep(3 * time.Second)
	wan.set("wan1", 90)
	iperf(t, "h1", "192.0.2.2", 5201, 1, true)
	if st := m.Status(false).Flows[0].Down; !st.Reduced || st.Total >= 38 {
		t.Errorf("延遲升高後沒有調降：%+v", st)
	}

	// 改用沒有乙太網路標頭的線路，再重建介面（等同 PPPoE 重撥），過濾器要自動掛回。
	wan.set("tun9", 0)
	time.Sleep(3 * time.Second)
	within("無乙太網路標頭的下載", iperf(t, "h1", "172.16.0.2", 5201, 1, true), 30, 39)
	within("無乙太網路標頭的上傳", iperf(t, "h1", "172.16.0.2", 5201, 1, false), 7.5, 9.8)
	sh(t, "ip link del tun9; "+tunnel)
	time.Sleep(3 * time.Second)
	within("線路重建後上傳", iperf(t, "h1", "172.16.0.2", 5201, 1, false), 7.5, 9.8)

	s.UserDown = 8
	if err := m.Set(ctx, s); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	within("每人上限 8 Mbps", iperf(t, "h2", "172.16.0.2", 5201, 2, true), 6, 8.3)

	// 設定有衝突時要拒絕並維持原狀。
	bad := s
	bad.LANs = []string{"lan1", "tun9"}
	if err := m.Set(ctx, bad); err == nil {
		t.Error("內網介面與線路相同時應拒絕")
	}
	if got := m.Status(false); got.Fault != "" || len(got.Flows) != 1 {
		t.Errorf("拒絕後沒有恢復原本的設定：%+v", got)
	}

	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	left := sh(t, "nft list tables; ip link; for d in lan1 lan2 wan1 tun9; do tc filter show dev $d egress; done")
	if strings.Contains(left, "scrubd") {
		t.Error("結束後有殘留：\n" + left)
	}
	within("停止後的下載", iperf(t, "h1", "192.0.2.2", 5201, 1, true), 60, 1e6)
}

// TestManyUsers 確認人數達到上限時的行為，並記錄每一輪的處理時間。
func TestManyUsers(t *testing.T) {
	needVM(t)
	sh(t, "for i in 0 1; do ip link add many$i type dummy; ip link set many$i up; done")
	wan := &fakeWAN{line: Line{ID: 16, Name: "x", Iface: "many0", Down: 10000, Up: 10000}}
	m := New(filepath.Join(t.TempDir(), "qos.json"), wan.source(), func(l, s string) { t.Log(l, s) })
	defer m.clean()
	s := Defaults()
	s.Enabled, s.LANs = true, []string{"many1"}
	ctx := context.Background()
	if err := m.Set(ctx, s); err != nil {
		t.Fatal(err)
	}
	var addrs []string
	for i := range 2500 {
		addrs = append(addrs, fmt.Sprintf("10.9.%d.%d timeout 10m", i/250, i%250+1))
	}
	if err := m.load(ctx, "add element inet scrubd_qos seen16_4 { "+strings.Join(addrs, ", ")+" }\n"); err != nil {
		t.Fatal(err)
	}
	seen, err := listAddrs(table, "seen16_4")
	if err != nil || len(seen) != 2500 {
		t.Fatalf("讀到 %d 個位址：%v", len(seen), err)
	}
	f, start := m.flows[0], time.Now()
	if err := m.admit(ctx, f, start); err != nil {
		t.Fatal(err)
	}
	t.Logf("加入 %d 人：%v", len(f.users), time.Since(start))
	if len(f.users) != maxSlots {
		t.Errorf("人數 %d，預期上限 %d", len(f.users), maxSlots)
	}
	for i, name := range []string{"重新分配", "平時一輪"} {
		start = time.Now()
		if err := m.adjust(ctx, start.Add(time.Duration(i+1)*2*time.Second)); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s：%v", name, time.Since(start))
	}
	if err := m.expire(ctx, f, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if u, err := usage(ifbDown); err != nil || len(u) != 2 {
		t.Errorf("收回後剩下 %d 個類別：%v", len(u), err)
	}
}
