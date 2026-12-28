package scrub

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/platform"
)

// Detector 是可替換的偵測邏輯；要新增偵測方式時實作它並加入 Engine 即可。
type Detector interface {
	// Name 回傳偵測器名稱。
	Name() string
	// Inspect 檢查一次觀測結果。每個觀測週期呼叫一次，不會同時呼叫。
	Inspect(s platform.Snapshot) []Finding
}

// StrikeDetector 要求來源連續多個週期都超標才判定為攻擊，避免瞬間尖峰造成誤判。
type StrikeDetector struct {
	need   int
	counts map[netip.Prefix]int
}

// NewStrikeDetector 建立偵測器，need 為需要連續超標的次數。
func NewStrikeDetector(need int) *StrikeDetector {
	return &StrikeDetector{need: need, counts: map[netip.Prefix]int{}}
}

// Name 回傳偵測器名稱。
func (d *StrikeDetector) Name() string { return "連續超標" }

// metricText 是各指標的說明。
var metricText = map[string]string{
	"pps":   "封包率超標，每秒超出約 %.0f 個封包",
	"syn":   "SYN 封包超標，每秒超出約 %.0f 個",
	"mbps":  "頻寬超標，每秒超出約 %.0f 個封包",
	"conns": "同時連線數已達上限，每秒約有 %.0f 個新連線被拒",
}

// Inspect 累計連續超標次數；本週期沒有超標的來源重新計算。
func (d *StrikeDetector) Inspect(s platform.Snapshot) []Finding {
	next := make(map[netip.Prefix]int, len(s.Over))
	var out []Finding
	for _, o := range s.Over {
		if _, seen := next[o.Source]; seen { // 同一來源多項超標只算一次
			continue
		}
		n := d.counts[o.Source] + 1
		next[o.Source] = n
		if n >= d.need {
			out = append(out, Finding{o.Source, fmt.Sprintf(metricText[o.Metric], o.Excess)})
		}
	}
	d.counts = next
	return out
}

// Point 是流量趨勢圖上的一點，單位皆為每秒。
type Point struct {
	Time    int64   `json:"t"`
	InPPS   float64 `json:"in_pps"`
	InBPS   float64 `json:"in_bps"`
	DropPPS float64 `json:"drop_pps"`
	DropBPS float64 `json:"drop_bps"`
}

// historySize 以每 10 秒一點保留 6 小時。
const (
	historyStep = 10 * time.Second
	historySize = 6 * 360
)

// Engine 是清洗模組：定期觀測、偵測並下達封鎖。
type Engine struct {
	backend   platform.Backend
	guard     *Guard
	events    *core.Events
	interval  time.Duration
	totalPPS  float64
	detectors []Detector

	onRate func(r Point, secs float64) // 每個觀測週期的速率，供報表統計；可為 nil

	mu      sync.RWMutex
	latest  platform.Snapshot
	rate    Point
	history []Point
}

// NewEngine 建立清洗引擎。
func NewEngine(b platform.Backend, g *Guard, ev *core.Events, interval time.Duration, totalPPS uint64, ds ...Detector) *Engine {
	return &Engine{backend: b, guard: g, events: ev, interval: interval, totalPPS: float64(totalPPS), detectors: ds}
}

// OnRate 登記接收每個觀測週期速率的函式，secs 是週期長度。必須在 Run 之前呼叫。
func (e *Engine) OnRate(fn func(r Point, secs float64)) { e.onRate = fn }

// Name 回傳模組名稱。
func (e *Engine) Name() string { return "清洗引擎" }

// Run 依固定週期觀測，直到 ctx 結束。連續多次讀不到資料時回報故障。
func (e *Engine) Run(ctx context.Context) error {
	t := time.NewTicker(e.interval)
	defer t.Stop()
	prev, err := e.backend.Observe(ctx)
	if err != nil {
		return err
	}
	var (
		failures int
		sum      Point
		samples  int
		slot     = prev.Time
		alerted  time.Time
	)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		s, err := e.backend.Observe(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if failures++; failures >= 5 {
				return fmt.Errorf("連續 %d 次無法取得流量資料：%w", failures, err)
			}
			slog.Warn("讀取流量資料失敗", "err", err)
			continue
		}
		failures = 0
		r := rates(prev, s)
		if e.onRate != nil {
			e.onRate(r, s.Time.Sub(prev.Time).Seconds())
		}
		prev = s
		sum.InPPS += r.InPPS
		sum.InBPS += r.InBPS
		sum.DropPPS += r.DropPPS
		sum.DropBPS += r.DropBPS
		samples++
		e.mu.Lock()
		e.latest, e.rate = s, r
		if s.Time.Sub(slot) >= historyStep {
			n := float64(samples)
			e.history = append(e.history, Point{s.Time.Unix(), sum.InPPS / n, sum.InBPS / n, sum.DropPPS / n, sum.DropBPS / n})
			if len(e.history) > historySize {
				e.history = e.history[1:]
			}
			sum, samples, slot = Point{}, 0, s.Time
		}
		e.mu.Unlock()
		if e.totalPPS > 0 && r.InPPS > e.totalPPS && time.Since(alerted) > time.Minute {
			alerted = time.Now()
			e.events.Add("alert", "scrub", "整體流量達每秒 %.0f 個封包，超過告警門檻；若來源分散，請通知上游協助清洗", r.InPPS)
		}
		e.act(ctx, s)
		if err := e.guard.Expire(ctx); err != nil && ctx.Err() == nil {
			slog.Error("解除到期封鎖失敗", "err", err)
		}
	}
}

// act 執行所有偵測器，並把結果一次封鎖。
func (e *Engine) act(ctx context.Context, s platform.Snapshot) {
	var found []Finding
	for _, d := range e.detectors {
		found = append(found, d.Inspect(s)...)
	}
	if len(found) == 0 {
		return
	}
	err := e.guard.BlockAll(ctx, found, 0, "scrub")
	switch {
	case err == nil || ctx.Err() != nil:
	case errors.Is(err, ErrFull):
		e.events.Add("alert", "scrub", "封鎖名單已滿，核心限速仍持續運作")
	case errors.Is(err, ErrAllowlisted): // 允許名單內的來源超標屬預期，不需告警
	default:
		e.events.Add("alert", "scrub", "封鎖失敗：%v", err)
	}
}

// rates 由兩次累計值算出每秒速率；計數器歸零時以 0 計。
func rates(a, b platform.Snapshot) Point {
	secs := max(b.Time.Sub(a.Time).Seconds(), 0.001)
	per := func(x, y uint64) float64 {
		if y < x {
			return 0
		}
		return float64(y-x) / secs
	}
	return Point{
		Time:    b.Time.Unix(),
		InPPS:   per(a.Traffic.InPackets, b.Traffic.InPackets),
		InBPS:   per(a.Traffic.InBytes, b.Traffic.InBytes) * 8,
		DropPPS: per(a.Traffic.DroppedPackets, b.Traffic.DroppedPackets),
		DropBPS: per(a.Traffic.DroppedBytes, b.Traffic.DroppedBytes) * 8,
	}
}

// Status 回傳最近一次觀測、目前速率與歷史趨勢。
func (e *Engine) Status() (platform.Snapshot, Point, []Point) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.latest, e.rate, append([]Point{}, e.history...)
}
