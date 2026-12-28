package core

import (
	"net/netip"
	"time"
)

// Incident.Kind 的內容。新增種類時，請一併更新 internal/analysis 的分類與 app.js 的名稱。
const (
	KindWAF        = "waf"         // 網站攻擊
	KindHTTPRate   = "http_rate"   // 請求過於頻繁
	KindAccess     = "access"      // 存取受限制的路徑
	KindBot        = "bot"         // 自動化程式存取網站
	KindSSHLogin   = "ssh_login"   // 堡壘機登入失敗（SSH 與 RDP 入口）
	KindAdminLogin = "admin_login" // 管理介面登入失敗
	KindIDS        = "ids"         // Suricata 告警
	KindBlock      = "block"       // 本系統封鎖了來源
	KindLoginOK    = "login_ok"    // 登入成功；不是攻擊，用來比對先前的失敗
	KindHostLogin  = "host_login"  // 其他主機或設備回報登入失敗
	KindDeviceIDS  = "device_ids"  // 其他設備的入侵偵測告警
	KindDeviceDeny = "device_deny" // 其他設備的防火牆拒絕連線
	KindADLogin    = "ad_login"    // Windows 或 AD 登入失敗
	KindADAlert    = "ad_alert"    // AD 的入侵跡象或高風險操作
	KindADLockout  = "ad_lockout"  // AD 帳號被鎖定
	KindVuln       = "vuln"        // 弱點掃描發現新的高風險弱點；不是攻擊
	KindADChange   = "ad_change"   // AD 帳號與群組的一般變更；不是攻擊，供稽核

	// 以下由主機代理回報，名稱必須與 internal/edrproto 相同。
	KindHostProcess = "host_process" // 可疑程序
	KindHostFile    = "host_file"    // 重要檔案變更
	KindHostPersist = "host_persist" // 開機或排程自動執行的項目變更
	KindHostAccount = "host_account" // 帳號與權限變更
	KindHostNetwork = "host_network" // 可疑連線或新的監聽埠
	KindHostMalware = "host_malware" // 防毒軟體的偵測結果
	KindHostAgent   = "host_agent"   // 代理離線或故障
)

// ADAlertPrefix 是日誌分析針對 AD 警示送出的文字開頭；通知模組據此略過，因為同一件事已由案件通知。
const ADAlertPrefix = "AD 主機 "

// Incident 是一件結構化的資安事件，供日誌分析、報表與通知使用。
// Event 是給人看的一句話，而且攻擊期間會限量；Incident 是給程式統計的，每一件都會送出。
type Incident struct {
	Time     time.Time    `json:"time"`
	Source   netip.Prefix `json:"source"` // IPv6 以 /64 計；沒有來源位址時為零值
	Host     string       `json:"host"`   // 發生事件的主機或設備；本機為空
	Kind     string       `json:"kind"`
	Module   string       `json:"module"`
	Rule     string       `json:"rule"` // 規則編號或名稱
	RuleName string       `json:"rule_name"`
	Target   string       `json:"target"`   // 受攻擊的網站、帳號等
	Severity int          `json:"severity"` // 1 最高；0 代表沒有分級
	Blocked  bool         `json:"blocked"`  // 當下是否已擋下
	Text     string       `json:"text"`
}

// Observer 接收所有事件。兩個函式都在送出者的 goroutine 執行，可能同時被呼叫，
// 而且送出者可能正持有自己的鎖，因此必須立即返回，也不可呼叫其他模組。
type Observer interface {
	// OnEvent 接收給人看的事件。
	OnEvent(Event)
	// OnIncident 接收結構化事件。
	OnIncident(Incident)
}

// Observe 登記接收者。必須在模組開始執行之前呼叫。
func (e *Events) Observe(o Observer) { e.observers = append(e.observers, o) }

// Incident 送出一件結構化事件；沒有填寫時間時使用現在時間。
func (e *Events) Incident(i Incident) {
	if i.Time.IsZero() {
		i.Time = time.Now()
	}
	for _, o := range e.observers {
		o.OnIncident(i)
	}
}
