package core

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Ref 保存可在執行中更換的模組，供其他地方隨時讀取。零值與 nil 都代表沒有啟用。
type Ref[T any] struct{ p atomic.Pointer[T] }

// Get 回傳目前的模組；沒有啟用時為 nil。
func (r *Ref[T]) Get() *T {
	if r == nil {
		return nil
	}
	return r.p.Load()
}

// Set 更換模組；nil 代表停用。
func (r *Ref[T]) Set(v *T) { r.p.Store(v) }

// settle 是更換模組後觀察多久；連接埠被占用之類的問題會在這段時間內出現。
const settle = 400 * time.Millisecond

// Slot 讓一個模組可以在執行中啟用、停用或更換，不必重新啟動整個服務。
type Slot struct {
	name string

	swap sync.Mutex // 一次只處理一個更換

	mu    sync.Mutex
	ctx   context.Context // 開始執行後才有值
	next  Module          // 開始執行之前指定的模組
	cur   *slotRun
	fault chan error
}

// slotRun 是執行中的一個模組。
type slotRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // done 關閉後才可讀取
}

// NewSlot 建立位置；m 為 nil 代表一開始沒有啟用。
func NewSlot(name string, m Module) *Slot {
	return &Slot{name: name, next: m, fault: make(chan error, 1)}
}

// Name 回傳模組名稱。
func (s *Slot) Name() string { return s.name }

// Run 執行目前的模組直到 ctx 結束。模組自行故障時回傳錯誤，行為與固定的模組相同。
func (s *Slot) Run(ctx context.Context) error {
	s.mu.Lock()
	s.ctx = ctx
	if s.next != nil {
		s.startLocked(s.next)
		s.next = nil
	}
	s.mu.Unlock()
	var err error
	select {
	case <-ctx.Done():
	case err = <-s.fault:
	}
	s.mu.Lock()
	s.ctx = nil
	cur := s.cur
	s.cur = nil
	s.mu.Unlock()
	if cur != nil {
		cur.cancel()
		<-cur.done
		if err == nil {
			err = cur.err
		}
	}
	return err
}

// startLocked 開始執行模組。
func (s *Slot) startLocked(m Module) *slotRun {
	ctx, cancel := context.WithCancel(s.ctx)
	r := &slotRun{cancel: cancel, done: make(chan struct{})}
	s.cur = r
	go func() {
		err := runSafe(ctx, m)
		if err == nil && ctx.Err() == nil {
			err = errors.New("模組意外結束")
		}
		r.err = err
		close(r.done)
		s.mu.Lock()
		broken := s.cur == r && ctx.Err() == nil
		s.mu.Unlock()
		if broken {
			// 剛更換就失敗時由 Swap 回報並取消；其餘情況代表執行中故障。
			select {
			case <-ctx.Done():
			case <-time.After(2 * settle):
				select {
				case s.fault <- fmt.Errorf("%s：%w", m.Name(), err):
				default:
				}
			}
		}
	}()
	return r
}

// Swap 停止目前的模組，完全結束後以 build 建立新的模組並開始執行；build 可以回傳 nil 代表停用。
// 失敗時這個位置會是空的，由呼叫端決定是否換回原本的設定。
func (s *Slot) Swap(build func() (Module, error)) error {
	s.swap.Lock()
	defer s.swap.Unlock()
	s.mu.Lock()
	cur := s.cur
	s.cur, s.next = nil, nil
	s.mu.Unlock()
	if cur != nil {
		cur.cancel()
		<-cur.done
	}
	m, err := build()
	if err != nil || m == nil {
		return err
	}
	s.mu.Lock()
	if s.ctx == nil { // 還沒開始執行，或正在結束
		s.next = m
		s.mu.Unlock()
		return nil
	}
	r := s.startLocked(m)
	s.mu.Unlock()
	select {
	case <-r.done:
		s.mu.Lock()
		if s.cur == r {
			s.cur = nil
		}
		s.mu.Unlock()
		r.cancel()
		return r.err
	case <-time.After(settle):
		return nil
	}
}
