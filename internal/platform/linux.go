//go:build linux

package platform

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"scrubd/internal/policy"
)

// nftBackend 以 nftables 在核心內完成偵測、限速與阻擋；使用者空間只讀取少量「超標來源」。
type nftBackend struct {
	bin  string
	opts Options
	mu   sync.Mutex
	prev map[string]map[netip.Addr]uint64 // 指標 → 來源 → 上次讀到的超標封包數
	last time.Time
	// limited 是上次讀到的限速計數，用來判斷這段期間有沒有來源超標。
	limited uint64
	ready   bool
	objs    ruleObjs   // 核心內現有的規則物件
	applyMu sync.Mutex // 一次只套用一套規則；取得順序在 mu 之前

	talkAt  time.Time
	talkers []Talker
	conns   int
}

// talkEvery 是讀取連線明細的最短間隔。
const talkEvery = 10 * time.Second

// newNFT 建立 nftables 後端。
func newNFT() (*nftBackend, error) {
	// 只從系統目錄尋找執行檔，不受 PATH 影響。
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
			return &nftBackend{bin: p, prev: map[string]map[netip.Addr]uint64{}}, nil
		}
	}
	return nil, errors.New("找不到 nft，請先安裝 nftables 套件")
}

// Name 回傳後端名稱。
func (n *nftBackend) Name() string { return "Linux nftables" }

// Caps 回傳平台能力。
func (n *nftBackend) Caps() Caps {
	return Caps{KernelLimit: true, PacketRate: true, Sampling: true, Gateway: true,
		Note: "偵測與丟棄都在核心內完成。"}
}

// run 執行 nft；規則內容一律由標準輸入傳入，不經過 shell。
func (n *nftBackend) run(ctx context.Context, script string, args ...string) ([]byte, error) {
	// 國家與 ASN 的內容可達數十 MB，較慢的設備需要更多時間。
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second+time.Duration(len(script)>>17)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.bin, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := stderr.String()
		return nil, fmt.Errorf("nft 執行失敗：%w：%s", err, msg[:min(len(msg), 500)])
	}
	return out, nil
}

// load 把一段規則當成單一交易套用；任何一行有錯就整批不生效。
func (n *nftBackend) load(ctx context.Context, script string) error {
	_, err := n.run(ctx, script, "-f", "-")
	return err
}

// Setup 建立專用的規則表。只動自己的表，不影響系統其他防火牆規則。
func (n *nftBackend) Setup(ctx context.Context, o Options) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.opts = o
	if err := n.load(ctx, nftSetup(o)); err != nil {
		return err
	}
	n.last, n.ready, n.limited, n.objs = time.Now(), true, 0, ruleObjs{}
	clear(n.prev)
	return nil
}

// Close 移除整張表，恢復到安裝前的狀態。
func (n *nftBackend) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.ready {
		return nil
	}
	n.ready = false
	return n.load(context.Background(), "delete table inet "+nftTable+"\n")
}

// UpdateBlocks 更新封鎖名單。
func (n *nftBackend) UpdateBlocks(ctx context.Context, add []Block, del []netip.Prefix) error {
	return n.load(ctx, nftBlocks(add, del, false))
}

// ResetBlocks 清空後重建封鎖名單。
func (n *nftBackend) ResetBlocks(ctx context.Context, all []Block) error {
	return n.load(ctx, nftBlocks(all, nil, true))
}

// SetFeed 取代動態 IP 名單。
func (n *nftBackend) SetFeed(ctx context.Context, ps []netip.Prefix) error {
	return n.load(ctx, nftFeed(ps))
}

// ApplyPolicy 套用防火牆與轉發規則。
func (n *nftBackend) ApplyPolicy(ctx context.Context, p policy.Policy) error {
	for _, r := range p.NAT {
		if !r.Enabled {
			continue
		}
		if !n.opts.Gateway {
			return errors.New("連接埠轉發需要把 scrub.mode 設為 gateway")
		}
		key := "/proc/sys/net/ipv4/ip_forward"
		if r.Target.Is6() {
			key = "/proc/sys/net/ipv6/conf/all/forwarding"
		}
		// 不擅自更改系統的路由設定，只明確告知需要什麼。
		if readUint(key) == 0 {
			return fmt.Errorf("系統尚未開啟封包轉送，請先將 %s 設為 1", key)
		}
	}
	for i, r := range p.Rules {
		if r.Enabled && r.Direction == policy.DirForward && !n.opts.Gateway {
			return fmt.Errorf("防火牆第 %d 條是轉送規則，需要把 scrub.mode 設為 gateway", i+1)
		}
	}
	switch {
	case (p.Apps.Enabled || p.Inspect.Enabled) && !n.opts.Gateway:
		return errors.New("應用程式控制與 SSL 解密檢查需要把 scrub.mode 設為 gateway")
	case p.Apps.Enabled && !n.opts.AppControl:
		return errors.New("請先在設定檔把 app_control.enabled 設為 true")
	case p.DNS.Enabled && !n.opts.Gateway:
		return errors.New("強制 DNS 需要把 scrub.mode 設為 gateway")
	case p.DNS.Enabled && n.opts.DNSPort == 0:
		return errors.New("強制 DNS 需要先在設定檔啟用 dns_filter")
	case p.Inspect.Enabled && n.opts.InspectPort == 0:
		return errors.New("請先在設定檔把 tls_inspect.enabled 設為 true")
	}
	// 在較慢的設備上套用大量規則需要一些時間，期間不能鎖住 mu，否則攻擊偵測會跟著停頓。
	n.applyMu.Lock()
	defer n.applyMu.Unlock()
	n.mu.Lock()
	old := n.objs
	n.mu.Unlock()
	script, objs := nftPolicy(p, n.opts, old)
	if objs.ranges > maxGeoRanges {
		return errGeoRanges(objs.ranges)
	}
	err := n.load(ctx, script)
	if err == nil {
		n.mu.Lock()
		n.objs = objs
		n.mu.Unlock()
	}
	if err != nil && p.Apps.Enabled && strings.Contains(err.Error(), "queue") {
		return fmt.Errorf("系統核心可能沒有 nft_queue 功能，無法使用應用程式控制：%w", err)
	}
	return err
}

// maxGeoRanges 是所有規則的國家與 ASN 展開後合計的段數上限，避免用盡核心記憶體。
const maxGeoRanges = 1_000_000

// errGeoRanges 說明展開後的內容過多。
func errGeoRanges(n int) error {
	return fmt.Errorf("規則中的國家與 ASN 展開後共 %d 段，超過 %d 段上限；請讓多條規則共用同一個位址群組", n, maxGeoRanges)
}

// RefreshGeo 以單一交易更新國家與 ASN 集合；失敗時核心維持原本的內容。
func (n *nftBackend) RefreshGeo(ctx context.Context) error {
	n.applyMu.Lock() // 與套用規則互斥，否則可能寫入已被刪除的集合
	defer n.applyMu.Unlock()
	n.mu.Lock()
	sets := n.objs.geo
	n.mu.Unlock()
	if len(sets) == 0 {
		return nil
	}
	script, total := nftGeo(sets, n.opts.Geo)
	if total > maxGeoRanges {
		return errGeoRanges(total)
	}
	return n.load(ctx, script)
}

// SetResolvers 以單一交易取代外部加密 DNS 伺服器名單。非閘道模式沒有轉送流量，不需要名單。
func (n *nftBackend) SetResolvers(ctx context.Context, ps []netip.Prefix) error {
	if !n.opts.Gateway || !n.opts.Firewall {
		return nil
	}
	return n.load(ctx, nftResolvers(ps))
}

// SetOpenings 以單一交易取代自動放行的連接埠。
func (n *nftBackend) SetOpenings(ctx context.Context, os []Opening) error {
	if !n.opts.Firewall {
		return nil
	}
	return n.load(ctx, nftOpenings(os))
}

// SetEdge 以單一交易取代對外介面的處理方式。
func (n *nftBackend) SetEdge(ctx context.Context, e Edge) error {
	if !n.opts.Firewall || !n.opts.Gateway {
		return nil
	}
	return n.load(ctx, nftEdge(e))
}

// maxAttempts 是回報嘗試繞過強制 DNS 的裝置數上限。
const maxAttempts = 50

// DNSAttempts 讀取核心記錄的裝置與被拒絕的封包數。
func (n *nftBackend) DNSAttempts(ctx context.Context) ([]DNSAttempt, error) {
	out := []DNSAttempt{}
	if !n.opts.Gateway || !n.opts.Firewall {
		return out, nil
	}
	for _, f := range families {
		doc, err := n.query(ctx, fmt.Sprintf("list set inet %s dnsby%s", nftTable, f.n))
		if err != nil {
			return nil, err
		}
		for _, it := range doc.Nftables {
			if it.Set == nil {
				continue
			}
			for _, e := range it.Set.Elem {
				out = append(out, DNSAttempt{e.Elem.Val, e.Elem.Counter.Packets})
			}
		}
	}
	slices.SortFunc(out, func(a, b DNSAttempt) int { return cmp.Or(cmp.Compare(b.Packets, a.Packets), a.Addr.Compare(b.Addr)) })
	return out[:min(len(out), maxAttempts)], nil
}

// nftJSON 是 nft -j 輸出中會用到的部分。
type nftJSON struct {
	Nftables []struct {
		Set *struct {
			Name string
			Elem []struct {
				Elem struct {
					Val     netip.Addr
					Counter struct{ Packets uint64 }
				}
			}
		}
	}
}

// query 執行一個查詢並解析 JSON。nft 1.0.x 在同一次執行中查詢多個集合時會失敗，因此逐一查詢。
func (n *nftBackend) query(ctx context.Context, q string) (nftJSON, error) {
	var doc nftJSON
	out, err := n.run(ctx, "", "-j", q)
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return doc, fmt.Errorf("無法解析 nft 輸出：%w", err)
	}
	return doc, nil
}

// Observe 讀取計數器與超標來源。
// 平時只需要一次查詢；只有限速計數增加、代表真的有來源超標時，才讀取來源明細。
func (n *nftBackend) Observe(ctx context.Context) (Snapshot, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	counters, err := readCounters(nftTable)
	if err != nil {
		return Snapshot{}, err
	}
	now := time.Now()
	secs := max(now.Sub(n.last).Seconds(), 0.001)
	n.last = now
	snap := Snapshot{Time: now, RuleHits: make([]RuleHit, n.objs.counters)}
	for name, c := range counters {
		if id, isRule := strings.CutPrefix(name, ruleCounterPrefix); isRule {
			if i, err := strconv.Atoi(id); err == nil && i >= 0 && i < n.objs.counters {
				snap.RuleHits[i] = RuleHit{c.packets, c.bytes}
			}
			continue
		}
		switch {
		case name == "c_in":
			snap.Traffic.InPackets, snap.Traffic.InBytes = c.packets, c.bytes
		case name == counterRedirect: // 導向本機的連線沒有被丟棄
			snap.DNS.Redirected = c.packets
		case n.opts.DryRun && name != "c_fw" && name != "c_app" && name != "c_dns": // 觀察模式只有命中、沒有真的丟棄
		default:
			snap.Traffic.DroppedPackets += c.packets
			snap.Traffic.DroppedBytes += c.bytes
		}
	}
	snap.DNS.Blocked = counters["c_dns"].packets
	if len(counters) == 0 { // 讀不到計數器代表偵測已失效，不能當成「沒有流量」
		return Snapshot{}, errors.New("核心沒有回傳任何計數器")
	}
	if limited := counters["c_limit"].packets; limited != n.limited {
		if snap.Over, err = n.overLimit(ctx, secs); err != nil {
			return Snapshot{}, err
		}
		n.limited = limited
	}

	// 連線明細只供畫面參考；連線數很多時讀取成本高，因此不必每個週期都讀。
	if now.Sub(n.talkAt) >= talkEvery {
		rows, err := readTCPTables()
		if err != nil {
			return Snapshot{}, err
		}
		counts, total := countInbound(rows)
		n.talkers, n.conns, n.talkAt = topTalkers(counts), total, now
	}
	snap.Talkers, snap.TotalConn = n.talkers, n.conns
	snap.Tracked = readUint("/proc/sys/net/netfilter/nf_conntrack_count")
	snap.TrackMax = readUint("/proc/sys/net/netfilter/nf_conntrack_max")
	return snap, nil
}

// overLimit 讀取各指標的超標來源，並與上次的計數相減得到這段期間的超出量。
func (n *nftBackend) overLimit(ctx context.Context, secs float64) ([]Over, error) {
	var out []Over
	for _, m := range nftMetrics(n.opts.Limits) {
		next := map[netip.Addr]uint64{}
		for _, f := range families {
			doc, err := n.query(ctx, fmt.Sprintf("list set inet %s h_%s%s", nftTable, m.name, f.n))
			if err != nil {
				return nil, err
			}
			for _, it := range doc.Nftables {
				if it.Set == nil {
					continue
				}
				for _, e := range it.Set.Elem {
					cur, before := e.Elem.Counter.Packets, n.prev[m.name][e.Elem.Val]
					if cur < before { // 元素逾時後重新建立，計數從零開始
						before = 0
					}
					next[e.Elem.Val] = cur
					if cur > before {
						out = append(out, Over{SourceOf(e.Elem.Val), m.name, float64(cur-before) / secs})
					}
				}
			}
		}
		n.prev[m.name] = next
	}
	return out, nil
}

// readUint 讀取 /proc 內的數字；讀不到時回傳 0。
func readUint(path string) uint64 {
	b, _ := os.ReadFile(path)
	v, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v
}

// readTCPTables 讀取 IPv4 與 IPv6 的 TCP 連線表。
func readTCPTables() ([]tcpRow, error) {
	var rows []tcpRow
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) { // 系統停用 IPv6 時沒有 tcp6
			continue
		}
		if err != nil {
			return nil, err
		}
		rows = append(rows, parseProcTCP(b)...)
	}
	return rows, nil
}

// parseProcTCP 解析 /proc/net/tcp 格式；無法辨識的行會略過。
func parseProcTCP(b []byte) []tcpRow {
	var rows []tcpRow
	for line := range bytes.Lines(b) {
		f := bytes.Fields(line)
		if len(f) < 4 {
			continue
		}
		l, ok1 := parseHexAddrPort(string(f[1]))
		r, ok2 := parseHexAddrPort(string(f[2]))
		if !ok1 || !ok2 {
			continue
		}
		st := string(f[3])
		rows = append(rows, tcpRow{local: l, remote: r, listening: st == "0A", timeWait: st == "06"})
	}
	return rows
}

// parseHexAddrPort 解析「位址:埠」的十六進位表示；位址以每 4 位元組的小端序儲存。
func parseHexAddrPort(s string) (netip.AddrPort, bool) {
	host, port, ok := strings.Cut(s, ":")
	raw, err := hex.DecodeString(host)
	p, perr := strconv.ParseUint(port, 16, 16)
	if !ok || cmp.Or(err, perr) != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	a, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), true
}

// SecureDir 建立只有本服務帳號能存取的目錄。
func SecureDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}
