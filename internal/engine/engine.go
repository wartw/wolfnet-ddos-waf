// Package engine 管理清洗引擎的模式選擇：試用、限時確認、逾時復原與保存。
//
// 掛載 XDP 時，部分網卡會短暫重設連線，也可能因驅動問題而斷線。因此切換後必須在期限內確認，
// 否則自動復原，避免管理者把自己鎖在外面。
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// Store 保存使用者選擇的模式。只有確認過的模式才會寫入磁碟。
type Store struct {
	path     string
	backend  platform.ModeSwitcher
	onExpire func(error) // 逾時復原後呼叫
	window   time.Duration

	mu        sync.Mutex
	confirmed platform.Mode
	pending   *platform.Mode
	deadline  time.Time
	timer     *time.Timer
}

// Open 載入並套用已確認的模式；沒有檔案時使用 nftables。
// 檔案損壞時同樣使用 nftables 並回傳說明：nftables 具備完整防護，不該因此讓服務無法啟動。
func Open(ctx context.Context, path string, b platform.ModeSwitcher, onExpire func(error)) (*Store, error) {
	s := &Store{path: path, backend: b, onExpire: onExpire, window: policy.ConfirmWindow, confirmed: platform.Mode{Mode: platform.ModeNFT}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	var m platform.Mode
	if err == nil {
		err = json.Unmarshal(raw, &m)
	}
	if err == nil {
		err = m.Validate()
	}
	if err != nil {
		return s, fmt.Errorf("%s 無法使用，改用 nftables 模式：%w", path, err)
	}
	s.confirmed = m
	b.RestoreMode(ctx, m)
	return s, nil
}

// State 是提供給管理介面的目前狀態。
type State struct {
	Selected platform.Mode       `json:"selected"` // 使用者選擇的模式，可能仍在等待確認
	Pending  bool                `json:"pending"`
	Deadline time.Time           `json:"deadline,omitzero"`
	Status   platform.ModeStatus `json:"status"` // 實際執行狀態
}

// Get 回傳目前選擇的模式與實際執行狀態。
func (s *Store) Get() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Selected: s.confirmed, Status: s.backend.ModeStatus()}
	if s.pending != nil {
		st.Selected, st.Pending, st.Deadline = *s.pending, true, s.deadline
	}
	return st
}

// Try 立即切換並開始倒數；期限內沒有呼叫 Confirm 就自動復原。
func (s *Store) Try(ctx context.Context, m platform.Mode) error {
	if m.Mode == platform.ModeNFT { // 這個模式沒有其他選項，不保存用不到的內容
		m = platform.Mode{Mode: platform.ModeNFT}
	}
	if err := m.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		return errors.New("上一次切換尚未確認，請先確認或復原")
	}
	if err := s.backend.SetMode(ctx, m); err != nil {
		return err
	}
	s.pending, s.deadline = &m, time.Now().Add(s.window)
	mine := s.pending
	s.timer = time.AfterFunc(s.window, func() { s.expire(mine) })
	return nil
}

// expire 在倒數結束時復原；只處理自己那一次切換，避免誤復原之後的新切換。
func (s *Store) expire(which *platform.Mode) {
	s.mu.Lock()
	if s.pending != which {
		s.mu.Unlock()
		return
	}
	err := s.revertLocked()
	s.mu.Unlock()
	s.onExpire(err)
}

// revertLocked 恢復已確認的模式。無法恢復 XDP 時改用 nftables，不會停在沒有確認的狀態。呼叫者必須持有鎖。
func (s *Store) revertLocked() error {
	s.timer.Stop()
	s.pending = nil
	ctx := context.Background()
	if err := s.backend.SetMode(ctx, s.confirmed); err != nil {
		return errors.Join(err, s.backend.SetMode(ctx, platform.Mode{Mode: platform.ModeNFT}))
	}
	return nil
}

// Revert 立即放棄尚未確認的切換。
func (s *Store) Revert() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return errors.New("沒有待確認的切換")
	}
	return s.revertLocked()
}

// Confirm 保留目前的模式並寫入磁碟。
func (s *Store) Confirm() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		return errors.New("沒有待確認的切換，可能已逾時復原")
	}
	b, err := json.MarshalIndent(s.pending, "", "  ")
	if err != nil {
		return err
	}
	if err := policy.WriteFileAtomic(s.path, b); err != nil {
		return err
	}
	s.timer.Stop()
	s.confirmed, s.pending = *s.pending, nil
	return nil
}

// Close 停止倒數。後端會自行卸下所有規則，不需要復原。
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		s.timer.Stop()
		s.pending = nil
	}
}

// Interface 是可供選擇的網路介面。
type Interface struct {
	Name    string `json:"name"`
	Driver  string `json:"driver"`  // 網卡驅動；虛擬介面可能沒有
	Default bool   `json:"default"` // 預設路由所在的介面，通常就是對外介面
	Up      bool   `json:"up"`
}

// Interfaces 列出可掛載的網路介面。
func Interfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	def := map[string]bool{}
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		defaultRoutes(string(b), 0, 1, 7, def)
	}
	if b, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		defaultRoutes(string(b), 9, 0, 1, def)
	}
	out := []Interface{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		driver := ""
		if to, err := os.Readlink(filepath.Join("/sys/class/net", i.Name, "device/driver")); err == nil {
			driver = filepath.Base(to)
		}
		out = append(out, Interface{i.Name, driver, def[i.Name], i.Flags&net.FlagUp != 0})
	}
	return out, nil
}

// defaultRoutes 從核心的路由表文字找出預設路由的介面，加入 out。
// name、dst、mask 是介面、目的與遮罩欄位的位置；目的與遮罩都是零才是預設路由。
func defaultRoutes(table string, name, dst, mask int, out map[string]bool) {
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) > max(name, dst, mask) && f[name] != "lo" && strings.Trim(f[dst], "0") == "" && strings.Trim(f[mask], "0") == "" {
			out[f[name]] = true
		}
	}
}
