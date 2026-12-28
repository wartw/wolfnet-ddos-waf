package sdwan

import (
	"math"
	"slices"
	"time"
)

// windowSize 是計算品質時採用的最近檢查次數，minSamples 是結果可信所需的最少次數。
const (
	windowSize = 30
	minSamples = 10
)

// Quality 是一條線路最近的品質。
type Quality struct {
	Latency float64 `json:"latency_ms"`
	Jitter  float64 `json:"jitter_ms"` // 相鄰兩次延遲差距的平均
	Loss    float64 `json:"loss_pct"`
	Samples int     `json:"samples"`
}

// Cost 把三項指標合成單一數值，越低越好，單位約當毫秒。
// 抖動與丟包對語音、視訊和 TCP 的影響都大於單純的延遲，因此加重計算。
func (q Quality) Cost() float64 { return q.Latency + 2*q.Jitter + 10*q.Loss }

// ready 回報樣本是否足以比較品質。
func (q Quality) ready() bool { return q.Samples >= minSamples && q.Loss < 100 }

// within 判斷品質是否符合門檻。樣本不足時視為符合。
func (q Quality) within(s Strategy) bool {
	if q.Samples < minSamples {
		return true
	}
	over := func(v float64, limit int) bool { return limit > 0 && v > float64(limit) }
	return !over(q.Latency, s.MaxLatencyMS) && !over(q.Jitter, s.MaxJitterMS) && !over(q.Loss, s.MaxLossPct)
}

// window 保存單一目標最近的檢查結果；負值代表沒有回應。
type window struct{ ms []float64 }

// add 加入一次結果。
func (w *window) add(rtt time.Duration, ok bool) {
	v := -1.0
	if ok {
		v = float64(rtt) / float64(time.Millisecond)
	}
	if len(w.ms) >= windowSize {
		w.ms = append(w.ms[:0], w.ms[1:]...)
	}
	w.ms = append(w.ms, v)
}

// quality 計算目前的品質。
func (w *window) quality() Quality {
	q := Quality{Samples: len(w.ms)}
	if q.Samples == 0 {
		return q
	}
	sum, diff, n, prev := 0.0, 0.0, 0, -1.0
	for _, v := range w.ms {
		if v < 0 {
			continue
		}
		if prev >= 0 {
			diff += math.Abs(v - prev)
		}
		prev, sum, n = v, sum+v, n+1
	}
	q.Loss = 100 * float64(q.Samples-n) / float64(q.Samples)
	if n > 0 {
		q.Latency = sum / float64(n)
	}
	if n > 1 {
		q.Jitter = diff / float64(n-1)
	}
	return q
}

// best 從各目標的結果中取品質最好的一個：目標本身故障或繁忙時，不應該算在線路上。
func best(ws []window) Quality {
	var out Quality
	for i := range ws {
		q := ws[i].quality()
		if q.Samples > 0 && (out.Samples == 0 || q.Loss < 100 && (out.Loss >= 100 || q.Cost() < out.Cost())) {
			out = q
		}
	}
	return out
}

// minGain 是改用另一條線路至少要減少的成本；延遲都很低時，比例上的差距沒有實質意義。
const minGain = 5.0

// chooser 為品質優先的選擇保留目前線路，並避免來回切換。
type chooser struct {
	cur   int // 目前使用的線路；0 為尚未選擇
	cand  int // 持續較好、正在觀察的線路
	since time.Time
}

// pick 從 usable（依優先順序）中選出要使用的線路。
// 目前的線路不能用時立刻更換；只是品質較差時，另一條必須持續較好一段時間才會更換。
func (c *chooser) pick(usable []int, q func(int) Quality, check Check, now time.Time) int {
	if len(usable) == 0 {
		return 0
	}
	top := usable[0]
	for _, id := range usable[1:] {
		if q(id).ready() && (!q(top).ready() || q(id).Cost() < q(top).Cost()) {
			top = id
		}
	}
	if !slices.Contains(usable, c.cur) {
		*c = chooser{cur: top}
		return c.cur
	}
	cur, next := q(c.cur), q(top)
	better := top != c.cur && next.ready() && cur.Samples >= minSamples &&
		cur.Cost()-next.Cost() >= max(minGain, cur.Cost()*float64(check.MarginPct)/100)
	switch {
	case !better:
		c.cand = 0
	case c.cand != top:
		c.cand, c.since = top, now
	case now.Sub(c.since) >= time.Duration(check.HoldSec)*time.Second:
		*c = chooser{cur: top}
	}
	return c.cur
}

// gateDelay 是品質超過門檻多久才停用線路。
const gateDelay = 5 * time.Second

// gate 記錄一條線路是否因品質超過門檻而停用；進出都要持續一段時間。
type gate struct {
	closed bool
	since  time.Time // 狀態與判定不一致的起點；零值代表一致
}

// update 依最新的判定更新，回傳是否停用。
func (g *gate) update(good bool, hold time.Duration, now time.Time) bool {
	if good != g.closed { // 判定與目前狀態一致
		g.since = time.Time{}
		return g.closed
	}
	if g.since.IsZero() {
		g.since = now
	}
	wait := gateDelay
	if g.closed {
		wait = hold
	}
	if now.Sub(g.since) >= wait {
		g.closed, g.since = !g.closed, time.Time{}
	}
	return g.closed
}
