package webfilter

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"time"
)

const (
	shards      = 64
	maxPerShard = 4096
)

// limiter 是依來源計算的權杖桶。分成多個區段各自上鎖，多核心下不會互相等待。
type limiter struct {
	rate, burst float64
	seed        maphash.Seed
	shard       [shards]struct {
		sync.Mutex
		m map[netip.Prefix]bucket
	}
}

// bucket 是單一來源的權杖餘額。
type bucket struct {
	tokens float64
	last   time.Time
}

// newLimiter 建立限速器：每秒補充 rate 個權杖，最多累積 burst 個。
func newLimiter(rate, burst float64) *limiter {
	l := &limiter{rate: rate, burst: burst, seed: maphash.MakeSeed()}
	for i := range l.shard {
		l.shard[i].m = map[netip.Prefix]bucket{}
	}
	return l
}

// allow 消耗一個權杖，餘額不足時回傳 false。
func (l *limiter) allow(src netip.Prefix, now time.Time) bool {
	s := &l.shard[maphash.Comparable(l.seed, src)%shards]
	s.Lock()
	defer s.Unlock()
	b, ok := s.m[src]
	if !ok {
		if len(s.m) >= maxPerShard {
			l.evict(s.m, now)
		}
		b = bucket{l.burst, now}
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	ok = b.tokens >= 1
	if ok {
		b.tokens--
	}
	s.m[src] = b
	return ok
}

// evict 移除已補滿的來源；若仍過滿則任意淘汰到剩八分之七。
// 一次騰出一批空間，掃描成本才會攤平；若每次只騰一格，攻擊者用大量來源就能讓每個請求都觸發整區掃描。
func (l *limiter) evict(m map[netip.Prefix]bucket, now time.Time) {
	for k, b := range m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(m, k)
		}
	}
	for k := range m {
		if len(m) <= maxPerShard*7/8 {
			return
		}
		delete(m, k)
	}
}
