package platform

import (
	"cmp"
	"net/netip"
	"slices"
)

// topTalkers 把統計結果由多到少排序，並只保留前幾名。
func topTalkers(counts map[netip.Addr]int) []Talker {
	out := make([]Talker, 0, len(counts))
	for a, n := range counts {
		out = append(out, Talker{a, n})
	}
	slices.SortFunc(out, func(a, b Talker) int {
		return cmp.Or(b.Conns-a.Conns, a.Addr.Compare(b.Addr))
	})
	return out[:min(len(out), maxTalkers)]
}
