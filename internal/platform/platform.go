// Package platform 隔離封包處理的實作。其他模組只使用 Backend 介面，
// 不直接接觸 nftables 或 XDP；兩者的切換見 ModeSwitcher。
package platform

import (
	"context"
	"net/netip"
	"runtime"
	"time"

	"scrubd/internal/policy"
)

// Caps 說明目前平台實際做得到的事，管理介面會據此提示使用者。
type Caps struct {
	KernelLimit bool   `json:"kernel_limit"` // 核心內直接限速
	PacketRate  bool   `json:"packet_rate"`  // 可依封包率、流量偵測單一來源
	Sampling    bool   `json:"sampling"`     // 可保留封包樣本
	Gateway     bool   `json:"gateway"`      // 可清洗轉送流量
	Note        string `json:"note"`
}

// Limits 是單一來源的上限；0 代表不檢查。
type Limits struct {
	PPS, SYN, Mbps uint64
	Conns          int
}

// Options 是初始化後端時的選項。
type Options struct {
	Gateway  bool
	DryRun   bool // 只統計，不丟棄
	Scrub    bool
	Firewall bool
	Sampling bool
	Limits   Limits
	Allow    []netip.Prefix
	StateDir string

	AppControl  bool // 啟用應用程式控制的封包佇列
	AppFailOpen bool // 程式來不及判定時放行；否則捨棄，由用戶端重送
	InspectPort int  // SSL 解密代理的本機連接埠；0 為未啟用
	DNSPort     int  // 本機 DNS 過濾的連接埠，強制 DNS 會把查詢導向這裡；0 為未啟用

	Geo GeoSource // 國家與 ASN 資料；nil 為未啟用

	MaxBlocks, MaxFeed int                      // 封鎖與動態名單的筆數上限，決定 XDP 名單的容量
	Notify             func(level, text string) // 回報引擎狀態變化；可以是 nil，不可呼叫回後端
}

// GeoSource 把國家與 ASN 展開成位址範圍。
type GeoSource interface {
	// Ranges 回傳指定 IP 版本的範圍，並併入 extra；結果必須排序且互不重疊。
	Ranges(g policy.Geo, v6 bool, extra []netip.Prefix) []policy.Range
}

// queueWorkers 是每種協定的佇列數。TCP 與 UDP 分開，UDP 洪水不會拖累 TCP 的判定。
func (o Options) queueWorkers() int { return min(max(runtime.NumCPU()/2, 1), 8) }

// Opening 是一個自動放行的本機連接埠；Ifaces、Src 空白代表不限制，同時填寫時兩者都要符合。
type Opening struct {
	Proto  string // tcp 或 udp
	Port   uint16
	Dst    netip.Addr // 只監聽單一位址時填寫
	Ifaces []string
	Src    []netip.Prefix
}

// Edge 描述閘道的對外介面，以及如何處理從外部主動連入的流量。
type Edge struct {
	WANs  []string       // 對外介面
	Drop  bool           // 丟棄從對外介面新連入、又沒有被允許的流量
	Near  []netip.Prefix // 不受 Drop 限制的來源；只有一張網卡時，用來保留內部網段
	Share []string       // 內部網路從這些介面上網時，改用該介面的位址
}

// Over 是一個超過上限的來源。
type Over struct {
	Source netip.Prefix // IPv4 為 /32，IPv6 為 /64
	Metric string       // pps、syn、mbps、conns
	Excess float64      // 每秒超出的封包數；conns 為每秒被拒絕的新連線封包數
}

// Traffic 是自後端啟動以來的累計流量。
type Traffic struct {
	InPackets, InBytes           uint64
	DroppedPackets, DroppedBytes uint64
}

// Talker 是一個來源與它目前的 TCP 連線數。
type Talker struct {
	Addr  netip.Addr `json:"addr"`
	Conns int        `json:"conns"`
}

// Snapshot 是一次觀測的結果。
type Snapshot struct {
	Time      time.Time
	Traffic   Traffic
	Over      []Over
	Talkers   []Talker // 連線數最多的來源，由多到少
	Tracked   uint64   // 連線追蹤表使用量
	TrackMax  uint64
	TotalConn int
	RuleHits  []RuleHit // 依規則順序；從上次套用規則起算
	DNS       DNSCount
}

// RuleHit 是一條規則的命中量。同一條連線被放行後的後續封包不再比對規則，因此不計入。
type RuleHit struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// DNSCount 是強制 DNS 自後端啟動以來的累計量。
type DNSCount struct {
	Redirected uint64 `json:"redirected"` // 導向本機的查詢連線數
	Blocked    uint64 `json:"blocked"`    // 因改用其他 DNS 而拒絕的封包數
}

// DNSAttempt 是一台嘗試繞過強制 DNS 的裝置。
type DNSAttempt struct {
	Addr    netip.Addr `json:"addr"`
	Packets uint64     `json:"packets"`
}

// Block 是一筆封鎖；TTL 是核心端的保險期限，程式異常結束時仍會自動解除。
type Block struct {
	Prefix netip.Prefix
	TTL    time.Duration
}

// Packet 是一個被留樣的封包（從 IP 標頭開始，可能已截短）。
type Packet struct {
	Time    time.Time
	Label   string
	Data    []byte
	OrigLen int
}

// QueuedPacket 是等待判定的封包，從 IP 標頭開始。Data 只在處理期間有效。
type QueuedPacket struct{ Data []byte }

// Verdict 是對一條連線的判定。
type Verdict int

const (
	VerdictMore  Verdict = iota // 先放行這個封包，繼續觀察
	VerdictAllow                // 整條連線放行，後續封包不再檢查
	VerdictBlock                // 拒絕整條連線
)

// Backend 是封包處理後端必須具備的能力。
type Backend interface {
	policy.Applier
	// Name 回傳後端名稱。
	Name() string
	// Caps 回傳平台能力。
	Caps() Caps
	// Setup 建立本系統專用的規則，並清掉上次異常結束的殘留。
	Setup(ctx context.Context, o Options) error
	// Observe 取得流量統計與超標來源。
	Observe(ctx context.Context) (Snapshot, error)
	// UpdateBlocks 在一次操作中移除 del 並加入 add。
	UpdateBlocks(ctx context.Context, add []Block, del []netip.Prefix) error
	// ResetBlocks 以 all 取代全部封鎖，用於狀態不一致時重建。
	ResetBlocks(ctx context.Context, all []Block) error
	// SetFeed 取代整份動態 IP 名單。
	SetFeed(ctx context.Context, ps []netip.Prefix) error
	// RefreshGeo 以最新的國家與 ASN 資料更新既有規則，不影響規則本身與命中次數。
	RefreshGeo(ctx context.Context) error
	// SetResolvers 取代「外部加密 DNS 伺服器」名單，供強制 DNS 封鎖。
	SetResolvers(ctx context.Context, ps []netip.Prefix) error
	// DNSAttempts 列出最近一小時嘗試繞過強制 DNS 的裝置，由多到少。
	DNSAttempts(ctx context.Context) ([]DNSAttempt, error)
	// SetOpenings 取代自動放行的本機連接埠。排在使用者的規則之後、預設動作之前；沒有啟用防火牆時不做任何事。
	SetOpenings(ctx context.Context, os []Opening) error
	// SetEdge 取代對外介面的處理方式。排在使用者的規則與自動放行之後；不是閘道或沒有啟用防火牆時不做任何事。
	SetEdge(ctx context.Context, e Edge) error
	// Capture 持續接收留樣封包直到 ctx 結束。
	Capture(ctx context.Context, fn func(Packet)) error
	// Queue 把尚未判定的連線開頭交給程式處理，直到 ctx 結束。
	// worker 會為每個工作者呼叫一次，回傳的函式不會被同時呼叫。
	Queue(ctx context.Context, worker func() func(QueuedPacket) Verdict) error
	// Close 移除本系統建立的所有規則。
	Close() error
}

// SourceOf 把位址歸到一個來源：IPv4 為單一位址，IPv6 為 /64，
// 因為一般用戶就能任意更換 /64 內的位址。
func SourceOf(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits) // 位元數固定且合法，不會失敗
	return p
}

// maxTalkers 是回報給介面的來源數上限。
const maxTalkers = 50

// tcpRow 是一筆 TCP 連線。
type tcpRow struct {
	local, remote netip.AddrPort
	listening     bool
	timeWait      bool
}

// countInbound 統計每個外部來源連進本機的連線數。
// 只計算連到「本機正在監聽的連接埠」的連線，避免把自己主動連出去的對象當成攻擊者。
func countInbound(rows []tcpRow) (map[netip.Addr]int, int) {
	listen := map[uint16]bool{}
	for _, r := range rows {
		if r.listening {
			listen[r.local.Port()] = true
		}
	}
	counts, total := map[netip.Addr]int{}, 0
	for _, r := range rows {
		a := r.remote.Addr().Unmap()
		if r.listening || r.timeWait || !listen[r.local.Port()] || a.IsLoopback() || !a.IsValid() {
			continue
		}
		counts[a]++
		total++
	}
	return counts, total
}
