// Package core 定義所有模組共用的骨架：模組介面、監督器與事件匯流。
//
// 要新增功能時，實作 Module 並在 cmd/scrubd 註冊即可，不需要改動其他模組。
package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

// Module 是一個可獨立啟停的功能單元。
type Module interface {
	// Name 回傳模組名稱，用於日誌與錯誤訊息。
	Name() string
	// Run 執行模組直到 ctx 結束；提早回傳會被視為故障。
	Run(ctx context.Context) error
}

// RunAll 同時執行所有模組。任一模組故障就全部收掉並回傳錯誤，交由系統服務重新啟動，
// 避免「服務看起來活著、實際上少了一塊防護」。
func RunAll(ctx context.Context, mods ...Module) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, len(mods))
	for _, m := range mods {
		go func() {
			err := runSafe(ctx, m)
			if err == nil && ctx.Err() == nil {
				err = errors.New("模組意外結束")
			}
			if err != nil {
				err = fmt.Errorf("%s：%w", m.Name(), err)
			}
			errc <- err
			cancel()
		}()
	}
	var errs []error
	for range mods {
		if err := <-errc; err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// runSafe 執行單一模組，並把 panic 轉成錯誤，讓其他模組有機會正常收尾。
func runSafe(ctx context.Context, m Module) (err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("模組發生未預期錯誤", "module", m.Name(), "panic", r, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return m.Run(ctx)
}

// Event 是一則給操作人員看的事件。
type Event struct {
	Time   time.Time `json:"time"`
	Level  string    `json:"level"` // info、warn、alert
	Module string    `json:"module"`
	Text   string    `json:"text"`
}

// Events 保留最近的事件供管理介面顯示，同時寫入系統日誌。
type Events struct {
	mu   sync.Mutex
	ring []Event
	next int
	full bool

	observers []Observer // 啟動前登記完成，之後不再變動

	second int64          // 目前計數所屬的秒
	counts map[string]int // 各模組在這一秒的事件數
}

// maxPerSecond 是每個模組每秒最多記錄的事件數。攻擊期間若不設限，
// 日誌本身就會吃光磁碟與處理器，還會把真正重要的事件沖掉。
const maxPerSecond = 20

// NewEvents 建立可保留 size 則事件的緩衝區。
func NewEvents(size int) *Events { return &Events{ring: make([]Event, size)} }

// Add 新增一則事件。
func (e *Events) Add(level, module, format string, args ...any) {
	if !e.admit(module) {
		return
	}
	ev := Event{Time: time.Now(), Level: level, Module: module, Text: fmt.Sprintf(format, args...)}
	lv := slog.LevelInfo
	if level != "info" {
		lv = slog.LevelWarn
	}
	slog.Log(context.Background(), lv, ev.Text, "module", module, "level_tag", level)
	e.mu.Lock()
	e.ring[e.next] = ev
	e.next = (e.next + 1) % len(e.ring)
	e.full = e.full || e.next == 0
	e.mu.Unlock()
	for _, o := range e.observers { // 不可持有鎖，接收者可能會再送出事件
		o.OnEvent(ev)
	}
}

// admit 判斷某模組這一秒是否還能記錄事件；剛達上限時會留下一則說明。
func (e *Events) admit(module string) bool {
	e.mu.Lock()
	now := time.Now().Unix()
	if now != e.second {
		e.second, e.counts = now, map[string]int{}
	}
	e.counts[module]++
	n := e.counts[module]
	e.mu.Unlock()
	if n == maxPerSecond {
		slog.Warn("事件過多，這一秒後續的事件不再記錄", "module", module)
	}
	return n < maxPerSecond
}

// Recent 由新到舊回傳目前保留的事件。
func (e *Events) Recent() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := e.next
	if e.full {
		n = len(e.ring)
	}
	out := make([]Event, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, e.ring[(e.next-i+len(e.ring))%len(e.ring)])
	}
	return out
}
