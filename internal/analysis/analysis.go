package analysis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/geo"
)

const (
	saveEvery    = time.Minute
	analyzeEvery = 10 * time.Minute
	// settle 是期間結束後等待的時間，讓最後的統計先寫入。
	settle  = 5 * time.Minute
	maxSpan = 366 // 自訂報表最多涵蓋的天數
)

// ErrBusy 代表已有報表正在產生。
var ErrBusy = errors.New("正在產生另一份報表，請稍後再試")

// Options 是分析模組的設定。
type Options struct {
	Node, Version string
	DryRun        bool
	Geo           *geo.DB // 可為 nil
	Retention     time.Duration
	Reports       []string // 要自動產生的報表種類
	Events        *core.Events
	// Extra 提供其他模組目前的狀況，例如尚未處理的弱點；只併入期間包含現在或剛結束的報表。可為 nil。
	Extra func() []Finding
}

// Analyzer 是日誌分析模組：定期分析最近 24 小時，並自動產生報表。
type Analyzer struct {
	opt     Options
	col     *Collector
	reports string
	busy    chan struct{} // 同時只產生一份，避免占滿處理器

	mu    sync.Mutex
	live  *Report
	index map[string]Meta
}

// New 建立分析模組；回傳後就能開始接收事件，不必等到 Run。
func New(dir string, opt Options) (*Analyzer, error) {
	a := &Analyzer{opt: opt, reports: filepath.Join(dir, "reports"), busy: make(chan struct{}, 1), index: map[string]Meta{}}
	if err := os.MkdirAll(a.reports, 0o700); err != nil {
		return nil, err
	}
	var err error
	a.col, err = newCollector(filepath.Join(dir, "stats"), func(f string, args ...any) { opt.Events.Add("alert", module, f, args...) })
	if err != nil {
		return nil, err
	}
	return a, a.loadIndex()
}

// Collector 回傳事件彙整器，供 start.go 登記。
func (a *Analyzer) Collector() *Collector { return a.col }

// Name 回傳模組名稱。
func (a *Analyzer) Name() string { return "日誌分析" }

// Run 定期存檔、分析並產生報表，直到 ctx 結束。磁碟或單次分析的錯誤只提出警告，不影響防護。
func (a *Analyzer) Run(ctx context.Context) error {
	tick := time.NewTicker(saveEvery)
	defer tick.Stop()
	var analyzed, expired, warned time.Time
	for {
		select {
		case <-ctx.Done():
			return a.col.save()
		case <-tick.C:
		}
		now := time.Now()
		err := a.col.save()
		if now.Sub(expired) > time.Hour {
			expired = now
			err = errors.Join(err, a.col.expire(now.Add(-a.opt.Retention)))
		}
		if now.Sub(analyzed) >= analyzeEvery {
			analyzed = now
			if aerr := a.Analyze(); !errors.Is(aerr, ErrBusy) {
				err = errors.Join(err, aerr)
			}
		}
		err = errors.Join(err, a.schedule(now))
		if err != nil && now.Sub(warned) > time.Hour {
			warned = now
			a.opt.Events.Add("warn", module, "日誌分析發生錯誤：%v", err)
		}
	}
}

// exclusive 確保同時只有一項分析。
func (a *Analyzer) exclusive(fn func() error) error {
	select {
	case a.busy <- struct{}{}:
	default:
		return ErrBusy
	}
	defer func() { <-a.busy }()
	return fn()
}

// Analyze 分析最近 24 小時，並對新出現的高風險狀況送出警示。
func (a *Analyzer) Analyze() error {
	return a.exclusive(func() error {
		now := a.col.now()
		// 對齊整點，才不會把 25 個小時的統計算成 24 小時。
		to := now.Truncate(time.Hour).Add(time.Hour)
		r, err := a.build(Live, to.Add(-24*time.Hour), to)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.live = r
		a.mu.Unlock()
		for _, f := range r.Findings {
			// 可疑登入在發生當下就已警示。
			if rank[f.Level] <= rank[High] && f.ID != "login-broken" && a.col.tell(f.ID) {
				a.opt.Events.Add("alert", module, "%s。%s", f.Title, f.Detail)
			}
		}
		return nil
	})
}

// schedule 產生到期而尚未產生的報表；停機錯過的最近一期，啟動後會補上。
func (a *Analyzer) schedule(now time.Time) error {
	var errs []error
	for _, kind := range a.opt.Reports {
		id, from, to := lastPeriod(kind, now)
		a.mu.Lock()
		_, done := a.index[id]
		a.mu.Unlock()
		// 開始蒐集之前就結束的期間沒有內容，不必產生。
		if done || now.Sub(to) < settle || !a.col.since().Before(to) {
			continue
		}
		err := a.exclusive(func() error { return a.create(kind, id, from, to) })
		if err != nil && !errors.Is(err, ErrBusy) {
			errs = append(errs, fmt.Errorf("%s：%w", kindTitle[kind], err))
		}
	}
	return errors.Join(errs...)
}

// create 產生並儲存一份報表。
func (a *Analyzer) create(kind, id string, from, to time.Time) error {
	r, err := a.build(kind, from, to)
	if err != nil {
		return err
	}
	r.ID = id
	if err := a.store(r); err != nil {
		return err
	}
	a.opt.Events.Add("info", module, "已產生%s（%s），%d 項需要處理", r.Title, r.period(), r.Count)
	slog.Info("報表已產生", "id", id, "level", r.Level)
	return nil
}

// Create 產生自訂期間的報表，from 與 to 是當地日期，兩端都包含。
func (a *Analyzer) Create(from, to string) (Meta, error) {
	f, err1 := time.ParseInLocation(time.DateOnly, from, time.Local)
	t, err2 := time.ParseInLocation(time.DateOnly, to, time.Local)
	if err1 != nil || err2 != nil {
		return Meta{}, errors.New("請輸入正確的日期")
	}
	now := a.col.now()
	switch {
	case t.Before(f):
		return Meta{}, errors.New("結束日期不可早於開始日期")
	case t.After(now):
		return Meta{}, errors.New("結束日期不可晚於今天")
	case !t.Before(f.AddDate(0, 0, maxSpan)):
		return Meta{}, fmt.Errorf("期間最多 %d 天", maxSpan)
	}
	id := Custom + "-" + now.Local().Format("20060102-150405")
	err := a.exclusive(func() error { return a.create(Custom, id, f, t.AddDate(0, 0, 1)) })
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.index[id], err
}

// Latest 回傳最近一次的即時分析；還沒有結果時立即分析。
func (a *Analyzer) Latest() (*Report, error) {
	a.mu.Lock()
	r := a.live
	a.mu.Unlock()
	if r != nil {
		return r, nil
	}
	if err := a.Analyze(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.live, nil
}
