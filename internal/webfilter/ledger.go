package webfilter

import (
	"hash/maphash"
	"sync"
	"time"
)

// ledger 是有期限的計數表，分區上鎖並限制筆數，攻擊者無法用大量來源耗盡記憶體。
type ledger struct {
	ttl   time.Duration
	seed  maphash.Seed
	shard [shards]struct {
		sync.Mutex
		m map[string]tally
	}
}

// tally 是單一項目的次數與到期時間。
type tally struct {
	n   int
	end time.Time
}

// newLedger 建立計數表；每個項目從第一次出現起算，經過 ttl 後歸零。
func newLedger(ttl time.Duration) *ledger {
	l := &ledger{ttl: ttl, seed: maphash.MakeSeed()}
	for i := range l.shard {
		l.shard[i].m = map[string]tally{}
	}
	return l
}

// add 把次數加上 n 並回傳結果；n 為 0 時只查詢，不新增項目。
func (l *ledger) add(key string, n int, now time.Time) int {
	s := &l.shard[maphash.String(l.seed, key)%shards]
	s.Lock()
	defer s.Unlock()
	t, ok := s.m[key]
	if !ok || !now.Before(t.end) {
		if n == 0 {
			return 0
		}
		if !ok && len(s.m) >= maxPerShard {
			evictTallies(s.m, now)
		}
		t = tally{end: now.Add(l.ttl)}
	}
	t.n += n
	s.m[key] = t
	return t.n
}

// reset 清除一個項目。
func (l *ledger) reset(key string) {
	s := &l.shard[maphash.String(l.seed, key)%shards]
	s.Lock()
	delete(s.m, key)
	s.Unlock()
}

// evictTallies 先移除過期的項目，仍過滿時任意淘汰到剩八分之七，理由與 limiter.evict 相同。
func evictTallies(m map[string]tally, now time.Time) {
	for k, t := range m {
		if !now.Before(t.end) {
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
