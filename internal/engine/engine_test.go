package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"scrubd/internal/platform"
)

// fakeSwitch 記住目前的模式，並可模擬 XDP 無法啟用。
type fakeSwitch struct {
	mu   sync.Mutex
	mode platform.Mode
	fail bool
}

// SetMode 切換，或依設定模擬失敗。
func (f *fakeSwitch) SetMode(_ context.Context, m platform.Mode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail && m.Mode == platform.ModeXDP {
		return errors.New("模擬失敗")
	}
	f.mode = m
	return nil
}

// RestoreMode 記錄啟動時的模式。
func (f *fakeSwitch) RestoreMode(ctx context.Context, m platform.Mode) { f.SetMode(ctx, m) }

// ModeStatus 回傳目前的模式。
func (f *fakeSwitch) ModeStatus() platform.ModeStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return platform.ModeStatus{Mode: f.mode.Mode}
}

// TestTryConfirm 確認限時確認、逾時復原、重新載入與復原失敗時退回 nftables。
func TestTryConfirm(t *testing.T) {
	ctx, path := context.Background(), filepath.Join(t.TempDir(), "engine.json")
	f, expired := &fakeSwitch{}, make(chan error, 1)
	s, err := Open(ctx, path, f, func(err error) { expired <- err })
	if err != nil {
		t.Fatal(err)
	}
	xdp := platform.Mode{Mode: platform.ModeXDP, Interfaces: []string{"eth0"}}
	s.window = 50 * time.Millisecond
	if err := s.Try(ctx, xdp); err != nil || !s.Get().Pending || s.Get().Status.Mode != platform.ModeXDP {
		t.Fatal(err, s.Get())
	}
	if err := <-expired; err != nil || s.Get().Pending || s.Get().Status.Mode != platform.ModeNFT || s.Confirm() == nil {
		t.Fatal("逾時後應自動復原", err)
	}
	s.window = time.Hour
	if err := errors.Join(s.Try(ctx, xdp), s.Confirm()); err != nil {
		t.Fatal(err)
	}
	g := &fakeSwitch{}
	if s, err := Open(ctx, path, g, nil); err != nil || g.mode.Mode != platform.ModeXDP || s.Get().Selected.Interfaces[0] != "eth0" {
		t.Fatal("確認過的模式應在重啟後保留", err)
	}
	if err := s.Try(ctx, platform.Mode{Mode: platform.ModeNFT, Interfaces: []string{"eth0"}}); err != nil || s.Get().Selected.Interfaces != nil {
		t.Fatal(err)
	}
	if s.Try(ctx, xdp) == nil {
		t.Fatal("尚未確認時不可再切換")
	}
	f.fail = true
	if s.Revert() == nil || s.Get().Pending || s.Get().Status.Mode != platform.ModeNFT {
		t.Fatal("無法恢復 XDP 時應停在 nftables 並回報")
	}
	if s.Try(ctx, xdp) == nil || s.Get().Pending {
		t.Fatal("切換失敗時不應進入等待確認")
	}
	if err := os.WriteFile(path, []byte(`{"mode":"dpdk"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(ctx, path, g, nil); err == nil || s.Get().Selected.Mode != platform.ModeNFT {
		t.Fatal("內容不合法時應使用 nftables 並回報")
	}
}

// TestDefaultRoutes 確認能找出對外介面。
func TestDefaultRoutes(t *testing.T) {
	out := map[string]bool{}
	defaultRoutes("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\neth1\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n", 0, 1, 7, out)
	zero := "00000000000000000000000000000000"
	defaultRoutes(zero+" 00 "+zero+" 00 fe800000000000000000000000000001 00000400 1 0 3 eth2\n"+zero+" 00 "+zero+" 00 "+zero+" ffffffff 1 0 200200 lo\nfe80"+zero[4:]+" 40 "+zero+" 00 "+zero+" 100 1 0 1 eth1\n", 9, 0, 1, out)
	if len(out) != 2 || !out["eth0"] || !out["eth2"] {
		t.Fatal(out)
	}
}
