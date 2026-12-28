package platform

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// 清洗引擎的模式。
const (
	ModeNFT = "nftables" // 全部由核心的 nftables 處理，任何網卡都能用
	ModeXDP = "xdp"      // 網卡驅動先丟棄攻擊封包，其餘照常交給 nftables
)

// Mode 是使用者選擇的清洗引擎模式。
type Mode struct {
	Mode       string   `json:"mode"`
	Interfaces []string `json:"interfaces"` // XDP 掛載的網路介面，通常是對外的那一個
}

// maxModeInterfaces 是可掛載的介面數上限。
const maxModeInterfaces = 32

// modeIface 是允許的介面名稱格式，與防火牆規則相同。
var modeIface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)

// Validate 檢查模式是否合法。
func (m Mode) Validate() error {
	switch m.Mode {
	case ModeNFT:
		return nil
	case ModeXDP:
	default:
		return errors.New("模式只能是 nftables 或 xdp")
	}
	if len(m.Interfaces) == 0 || len(m.Interfaces) > maxModeInterfaces {
		return fmt.Errorf("請選擇 1 到 %d 個網路介面", maxModeInterfaces)
	}
	for i, n := range m.Interfaces {
		if !modeIface.MatchString(n) || n == "lo" {
			return fmt.Errorf("網路介面 %q 不合法", n)
		}
		if slices.Contains(m.Interfaces[:i], n) {
			return fmt.Errorf("網路介面 %s 重複", n)
		}
	}
	return nil
}

// XDP 在一個介面上的狀態。
const (
	AttachNative  = "native"  // 由網卡驅動執行，效能最好
	AttachGeneric = "generic" // 相容模式，封包已進入核心才處理
	AttachMissing = "missing" // 目前沒有掛載，流量由 nftables 處理
)

// AttachStatus 是一個介面目前的掛載狀態。
type AttachStatus struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Error string `json:"error,omitempty"` // 沒有掛載的原因
	Note  string `json:"note,omitempty"`  // 使用相容模式的原因
}

// DropStat 是 XDP 因某個原因丟棄的累計量。
type DropStat struct {
	Reason  string `json:"reason"` // block、feed、syn
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ModeStatus 是清洗引擎實際的執行狀態。
type ModeStatus struct {
	Mode   string         `json:"mode"` // 實際執行的模式；XDP 失效退回時會與使用者選擇的不同
	Attach []AttachStatus `json:"attach"`
	Drops  []DropStat     `json:"drops"`
	Fault  string         `json:"fault,omitempty"` // 退回 nftables 的原因
}

// ModeSwitcher 是能在執行中切換清洗引擎的後端。
type ModeSwitcher interface {
	// SetMode 切換模式；失敗時維持原本的模式。切換期間 nftables 持續防護，不會有空窗。
	SetMode(ctx context.Context, m Mode) error
	// RestoreMode 在啟動時套用已確認的模式。介面暫時無法掛載時仍會啟動，之後自動重試。
	RestoreMode(ctx context.Context, m Mode)
	// ModeStatus 回傳實際的執行狀態。
	ModeStatus() ModeStatus
}
