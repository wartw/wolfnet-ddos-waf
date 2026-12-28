package main

import (
	"context"
	"reflect"
	"slices"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
)

// edgeModule 讓閘道自動辨識對外介面，拒絕外部主動連入，並讓內部網路共用對外位址上網。
// 線路切換、撥號或改變網路設定後，會在數秒內跟著更新。
type edgeModule struct {
	needs   *portNeeds
	backend platform.Backend
	events  *core.Events
	last    *platform.Edge
	failed  string
}

// Name 回傳模組名稱。
func (e *edgeModule) Name() string { return "對外介面" }

// Run 定期核對對外介面。
func (e *edgeModule) Run(ctx context.Context) error {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			e.sync(ctx)
		}
	}
}

// sync 在內容改變時更新核心規則。
func (e *edgeModule) sync(ctx context.Context) {
	f := e.needs.config().Firewall
	want := edgeOf(f.WANProtect, f.WANShare, e.needs.wanIfaces(), e.needs.lineIfaces(), interfaces())
	if e.last != nil && reflect.DeepEqual(*e.last, want) {
		return
	}
	if err := e.backend.SetEdge(ctx, want); err != nil {
		if msg := err.Error(); msg != e.failed && ctx.Err() == nil {
			e.failed = msg
			e.events.Add("alert", "policy", "對外介面的保護沒有更新：%v", err)
		}
		return
	}
	e.failed = ""
	if (f.WANProtect || f.WANShare) && len(want.WANs) == 0 && (e.last == nil || len(e.last.WANs) > 0) {
		e.events.Add("warn", "policy", "找不到對外介面，暫時無法拒絕外部連入，也無法共用上網；請檢查線路，或到「系統設定」指定對外介面")
	}
	e.last = &want
}

// edgeOf 計算對外介面的處理方式。lines 是多線路設定的介面，它們的 NAT 由多線路功能負責。
func edgeOf(protect, share bool, wans, lines []string, ifs []iface) platform.Edge {
	wans = slices.DeleteFunc(slices.Clone(wans), func(n string) bool { return n == "" })
	slices.Sort(wans)
	wans = slices.Compact(wans)
	out := platform.Edge{WANs: wans, Drop: protect}
	if share {
		out.Share = slices.DeleteFunc(slices.Clone(wans), func(n string) bool { return slices.Contains(lines, n) })
	}
	// 沒有內部介面時（例如只有一張網卡），直接相連的內部網段就是內部網路，不可擋在外面。
	inside := slices.ContainsFunc(ifs, func(i iface) bool {
		return !slices.Contains(wans, i.name) && !containerNet(i.name) && slices.ContainsFunc(i.nets, notLinkLocal)
	})
	if !inside {
		for _, i := range ifs {
			if slices.Contains(wans, i.name) {
				out.Near = append(out.Near, private(i.nets)...)
			}
		}
		out.Near = policy.MergePrefixes(out.Near)
	}
	return out
}
