package core

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeModule 執行到結束，或立即回傳 fail。
type fakeModule struct {
	fail    error
	after   time.Duration
	running chan bool
}

// Name 回傳模組名稱。
func (fakeModule) Name() string { return "測試" }

// Run 執行到 ctx 結束；有指定錯誤時等待 after 後失敗。
func (f fakeModule) Run(ctx context.Context) error {
	if f.fail != nil {
		time.Sleep(f.after)
		return f.fail
	}
	f.running <- true
	<-ctx.Done()
	f.running <- false
	return nil
}

// TestSlot 確認更換前舊模組已完全結束、失敗會回報且不影響服務，執行中故障則會讓服務重新啟動。
func TestSlot(t *testing.T) {
	a, b := fakeModule{running: make(chan bool, 4)}, fakeModule{running: make(chan bool, 4)}
	s := NewSlot("x", a)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	end := make(chan error, 1)
	go func() { end <- s.Run(ctx) }()
	if !<-a.running {
		t.Fatal("沒有執行")
	}
	use := func(m Module) func() (Module, error) { return func() (Module, error) { return m, nil } }
	if err := s.Swap(func() (Module, error) {
		select {
		case on := <-a.running:
			if on {
				t.Error("舊模組仍在執行")
			}
		default:
			t.Error("建立新模組之前，舊模組必須已結束")
		}
		return b, nil
	}); err != nil {
		t.Fatal(err)
	}
	if !<-b.running {
		t.Fatal("新模組沒有執行")
	}
	bad := errors.New("連接埠已被使用")
	if err := s.Swap(use(fakeModule{fail: bad})); !errors.Is(err, bad) {
		t.Fatal(err)
	}
	if err := s.Swap(use(nil)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-end:
		t.Fatal("更換失敗不可影響服務", err)
	case <-time.After(3 * settle):
	}
	if err := s.Swap(use(fakeModule{fail: bad, after: 2 * settle})); err != nil {
		t.Fatal(err)
	}
	if err := <-end; !errors.Is(err, bad) {
		t.Fatal("執行中故障必須回報", err)
	}
}
