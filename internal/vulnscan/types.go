// Package vulnscan 掃描自家網路的設備，找出已知漏洞與危險設定。
//
// 原則：
//   - 只掃描設定檔登記的網段。管理介面只能在這個範圍內選擇，因此介面帳號外洩也不能拿來掃描別人。
//   - 只讀取對方主動提供的資訊，不猜密碼、不送出攻擊程式碼、不修改任何設定。
//   - 漏洞比對在本機進行，不會把設備的軟體版本送到外部。
//   - 對方回傳的內容一律視為不可信任：限制長度、移除控制字元。
package vulnscan

import (
	"net/netip"
	"time"
)

// 風險等級，與日誌分析相同。
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
)

// rank 是等級的排序，數字越小越嚴重。
var rank = map[string]int{Critical: 0, High: 1, Medium: 2, Low: 3}

// Ref 是一筆符合的漏洞。
type Ref struct {
	CVE     string  `json:"cve"`
	Score   float64 `json:"score"`
	KEV     bool    `json:"kev"`  // 已知遭到利用
	Cond    bool    `json:"cond"` // 需要特定平台或設定才受影響
	Summary string  `json:"summary"`
}

// Finding 是一項需要處理的弱點。
type Finding struct {
	ID        string    `json:"id"` // 同一種弱點固定不變
	Level     string    `json:"level"`
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	Advice    string    `json:"advice"`
	Port      int       `json:"port"`
	Proto     string    `json:"proto"`
	Confirmed bool      `json:"confirmed"` // true：實際連線確認；false：依版本推定
	CVEs      []Ref     `json:"cves"`      // 由重要到次要，最多 maxRefs 筆
	Total     int       `json:"total"`     // 符合的漏洞總數
	First     time.Time `json:"first"`     // 第一次發現的時間
}

// Service 是一個開放的服務。
type Service struct {
	Port     int       `json:"port"`
	Proto    string    `json:"proto"` // tcp 或 udp
	Name     string    `json:"name"`
	Products []Product `json:"products"`
	Banner   string    `json:"banner"`
	TLS      bool      `json:"tls"`
	Unsure   bool      `json:"-"` // 對方暫時拒絕檢查，先前確認的弱點不可當成已修復
	Issues   []Finding `json:"-"` // 探測時發現的危險設定，稍後併入 Host.Findings
}

// Product 是辨識出的軟體與版本。
type Product struct {
	ID      string `json:"id"` // products 的代號；不在其中時為空白
	Name    string `json:"name"`
	Version string `json:"version"`
	Distro  bool   `json:"distro"` // 由 Linux 發行版提供，漏洞可能已修補但版本號不變
}

// Host 是一台設備。
type Host struct {
	Addr     netip.Addr `json:"addr"`
	Name     string     `json:"name"`   // 設備自稱的名稱（SNMP）
	Device   string     `json:"device"` // 設備型號或系統說明
	Services []Service  `json:"services"`
	Findings []Finding  `json:"findings"`
	First    time.Time  `json:"first"`
	Scanned  time.Time  `json:"scanned"` // 最後一次掃描到的時間
	Offline  bool       `json:"offline"` // 最近一次掃描沒有回應；內容是上次的結果
}
