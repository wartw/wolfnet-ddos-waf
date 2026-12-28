// Package edrproto 定義主機代理與 scrubd 之間的通訊格式。
//
// 代理只接受這裡列出的幾種動作（隔離、結束程序、更新監看路徑），
// 刻意不提供執行任意指令的能力：即使 scrubd 遭到入侵，也無法藉此控制所有主機。
package edrproto

import (
	"net/netip"
	"time"
)

const (
	// ServerName 是 scrubd 憑證上的固定名稱。代理以註冊時取得的根憑證驗證，不依賴 DNS 或公開憑證機構。
	ServerName = "scrubd-edr"
	// MaxFindings 是一次回報最多的發現數。
	MaxFindings = 100
	// MaxRemotes 是一次回報最多的連線對象數。
	MaxRemotes = 1000
	// MaxBody 是回報內容的大小上限。
	MaxBody = 1 << 20
	// MaxWatch 是額外監看路徑的數量上限。
	MaxWatch = 50
)

// 發現的種類；與 core.Incident 的 Kind 相同。
const (
	KindLogin   = "host_login"   // 登入失敗或異常登入
	KindProcess = "host_process" // 可疑程序
	KindFile    = "host_file"    // 重要檔案變更
	KindPersist = "host_persist" // 開機或排程自動執行的項目變更
	KindAccount = "host_account" // 帳號與權限變更
	KindNetwork = "host_network" // 可疑連線或新的監聽埠
	KindMalware = "host_malware" // 防毒軟體的偵測結果
	KindAgent   = "host_agent"   // 代理本身的狀態，例如離線
)

// 登入相關的規則編號；伺服器依此決定是否計入來源的可疑分數。
const (
	RuleLoginFail      = "login_fail"
	RuleLoginAfterFail = "login_after_fail"
	RuleLoginNew       = "login_new_source"
)

// Finding 是代理在主機上的一項發現。
type Finding struct {
	Time     time.Time  `json:"time"`
	Kind     string     `json:"kind"`
	Rule     string     `json:"rule"`      // 規則編號，例如 reverse_shell
	Name     string     `json:"name"`      // 規則名稱
	Severity int        `json:"severity"`  // 1 嚴重、2 高、3 中、4 低
	Target   string     `json:"target"`    // 檔案、程序或帳號
	Text     string     `json:"text"`      // 說明；命令列中的密碼已遮蔽
	Source   netip.Addr `json:"source"`    // 相關的遠端位址，沒有時為零值
	User     string     `json:"user"`      // 相關的帳號
	Count    int        `json:"count"`     // 合併的次數
	PID      int        `json:"pid"`       // 相關的程序，0 為沒有
	Start    uint64     `json:"pid_start"` // 程序的啟動時間，避免 PID 重複使用時結束錯的程序
}

// Report 是代理的定期回報，同時當作存活訊號。
type Report struct {
	Version      string            `json:"version"`
	OS           string            `json:"os"`
	Arch         string            `json:"arch"`
	System       string            `json:"system"` // 作業系統名稱與版本
	Hostname     string            `json:"hostname"`
	Isolated     bool              `json:"isolated"`      // 目前實際是否隔離
	IsolateError string            `json:"isolate_error"` // 隔離失敗的原因
	Sensors      map[string]string `json:"sensors"`       // 各偵測項目的狀態，空字串代表正常
	Findings     []Finding         `json:"findings"`
	Remotes      []netip.Addr      `json:"remotes"` // 新出現的連線對象，由伺服器比對惡意名單
	Results      []KillResult      `json:"results"`
	Dropped      int               `json:"dropped"`  // 離線或過多而捨棄的發現數
	Stopping     bool              `json:"stopping"` // 代理正常停止，不必當成異常離線
}

// Kill 要求結束一個程序。
type Kill struct {
	ID    string `json:"id"`
	PID   int    `json:"pid"`
	Start uint64 `json:"pid_start"`
}

// KillResult 是結束程序的結果；Error 空白代表成功。
type KillResult struct {
	ID    string `json:"id"`
	Error string `json:"error"`
}

// Reply 是伺服器對回報的回應，描述代理「應該處於的狀態」。
// 隔離採狀態而不是一次性指令，網路中斷或重新開機都不會遺失。
type Reply struct {
	Isolate bool           `json:"isolate"`
	Allow   []netip.Prefix `json:"allow"` // 隔離期間仍可連線的管理網段
	Watch   []string       `json:"watch"` // 額外監看的檔案或目錄
	Kill    []Kill         `json:"kill"`
	Renew   bool           `json:"renew"` // 憑證即將到期，請換發
}

// EnrollRequest 以一次性的註冊碼申請代理憑證。
type EnrollRequest struct {
	Secret   string `json:"secret"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	CSR      []byte `json:"csr"` // DER 格式的憑證申請
}

// EnrollReply 是核發的憑證（DER）與代理編號。
type EnrollReply struct {
	ID   string `json:"id"`
	Cert []byte `json:"cert"`
}
