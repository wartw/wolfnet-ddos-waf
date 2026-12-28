package vulnscan

import (
	"cmp"
	"context"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"scrubd/internal/policy"
)

const (
	hostWorkers = 48 // 同時掃描的設備數
	portWorkers = 6  // 同一台設備同時測試的連接埠數；太多會讓低階設備當機
	portWait    = 1200 * time.Millisecond
	// MaxAddresses 是一次掃描的位址上限。
	MaxAddresses = 65536
	// maxFull 是掃描所有連接埠時的位址上限，避免一次掃描花上好幾天。
	maxFull = 256
	// maxOpen 是單一設備可信的開放連接埠數。超過時多半是防火牆代為回應所有連線。
	maxOpen = 200
)

// quickPorts 是快速掃描的連接埠：常見服務，加上網路設備、攝影機、印表機與常見的危險服務。
var quickPorts = []int{21, 22, 23, 25, 53, 80, 81, 82, 88, 110, 111, 135, 139, 143, 179, 389, 443, 445, 465, 502, 515, 548, 554, 587, 593, 631, 636, 853, 873, 902, 990, 993, 995,
	1080, 1099, 1194, 1433, 1521, 1723, 1880, 1883, 1900, 2000, 2049, 2082, 2083, 2086, 2087, 2181, 2222, 2323, 2375, 2376, 2379, 3000, 3128, 3260, 3306, 3389, 3690,
	4443, 4444, 4786, 4848, 5000, 5001, 5060, 5432, 5555, 5601, 5672, 5900, 5901, 5984, 5985, 5986, 6379, 6443, 7001, 7547, 7777, 8000, 8006, 8008, 8009, 8080, 8081, 8082, 8086, 8088, 8089, 8090,
	8123, 8161, 8181, 8200, 8291, 8443, 8444, 8500, 8728, 8729, 8834, 8880, 8883, 8888, 9000, 9001, 9042, 9080, 9090, 9091, 9092, 9100, 9200, 9300, 9418, 9443, 9999,
	10000, 10250, 10443, 11211, 15672, 27017, 32400, 34567, 37777, 49152, 50000, 50070, 55443, 61616}

// size 是網段的位址數，過大時回傳上限加一。
func size(p netip.Prefix) int {
	n := new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))
	if !n.IsInt64() || n.Int64() > MaxAddresses {
		return MaxAddresses + 1
	}
	return int(n.Int64())
}

// addresses 展開要掃描的位址，去除重複、排除的網段，以及 IPv4 的網路與廣播位址。
func addresses(targets, exclude []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, p := range policy.MergePrefixes(targets) {
		edge := p.Addr().Is4() && p.Bits() < 31
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			last := !p.Contains(a.Next())
			if edge && (a == p.Addr() || last) || slices.ContainsFunc(exclude, func(x netip.Prefix) bool { return x.Contains(a) }) {
				continue
			}
			out = append(out, a)
		}
	}
	return out
}

// limiter 平均分配每秒的連線數，避免塞滿線路或觸發設備的保護機制。
type limiter struct {
	mu   sync.Mutex
	at   time.Time
	step time.Duration
}

// wait 等到可以建立下一個連線。
func (l *limiter) wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	if l.at.Before(now) {
		l.at = now
	}
	d := l.at.Sub(now)
	l.at = l.at.Add(l.step)
	l.mu.Unlock()
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// engine 執行一次掃描。
type engine struct {
	rate      *limiter
	ports     []int
	full      bool
	community []string
	defaults  int
	now       time.Time
	done      atomic.Int64 // 已完成的設備數
	found     atomic.Int64 // 有回應的設備數
}

// dial 建立連線；所有對外連線都從這裡出去，因此速率限制一定有效。
func (e *engine) dial(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
	if err := e.rate.wait(ctx); err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: portWait, KeepAlive: -1}
	return d.DialContext(ctx, network, ap.String())
}

// run 掃描所有位址，每完成一台就呼叫 each（可能同時被呼叫）。沒有回應的設備以 nil 回報。
func (e *engine) run(ctx context.Context, addrs []netip.Addr, each func(netip.Addr, *Host)) {
	parallel(ctx, hostWorkers, addrs, func(a netip.Addr) {
		h := e.host(ctx, a)
		if ctx.Err() != nil {
			return // 被取消時結果不完整，不可當成設備離線
		}
		e.done.Add(1)
		if h != nil {
			e.found.Add(1)
		}
		each(a, h)
	})
}

// parallel 以固定數量的 goroutine 處理清單，ctx 結束時不再開始新的項目。
func parallel[T any](ctx context.Context, n int, items []T, fn func(T)) {
	var wg sync.WaitGroup
	ch := make(chan T)
	for range min(n, len(items)) {
		wg.Go(func() {
			for x := range ch {
				fn(x)
			}
		})
	}
feed:
	for _, x := range items {
		select {
		case ch <- x:
		case <-ctx.Done():
			break feed
		}
	}
	close(ch)
	wg.Wait()
}

// host 掃描一台設備；完全沒有回應時回傳 nil。
func (e *engine) host(ctx context.Context, a netip.Addr) *Host {
	p := &prober{addr: a, dial: e.dial, community: e.community, defaults: e.defaults, now: e.now}
	h := &Host{Addr: a, First: e.now, Scanned: e.now, Services: []Service{}, Findings: []Finding{}}
	open, alive := e.scan(ctx, a, quickPorts)
	// UDP 沒有回應時無法區分「沒有開放」與「被丟棄」，因此只用真正的查詢確認。
	if s, ok := p.snmp(ctx, h); ok {
		h.Services = append(h.Services, s)
	}
	if s, ok := p.dns(ctx); ok {
		h.Services = append(h.Services, s)
	}
	if !alive && len(h.Services) == 0 {
		return nil
	}
	if e.full {
		var rest []int
		for i := 1; i < 65536; i++ {
			if !slices.Contains(quickPorts, i) {
				rest = append(rest, i)
			}
		}
		more, _ := e.scan(ctx, a, rest)
		open = append(open, more...)
	}
	slices.Sort(open)
	if len(open) > maxOpen {
		h.Device = cmp.Or(h.Device, "幾乎所有連接埠都有回應，可能由防火牆代為回應，只檢查前 200 個")
		open = open[:maxOpen]
	}
	var mu sync.Mutex
	parallel(ctx, portWorkers, open, func(port int) {
		s := p.service(ctx, port)
		mu.Lock()
		defer mu.Unlock()
		h.Services = append(h.Services, s)
	})
	slices.SortFunc(h.Services, func(a, b Service) int { return cmp.Or(a.Port-b.Port, cmp.Compare(a.Proto, b.Proto)) })
	for i := range h.Services {
		if h.Services[i].Products == nil {
			h.Services[i].Products = []Product{} // 介面需要空清單，不可為 null
		}
	}
	return h
}

// scan 測試連接埠是否開放。alive 代表設備有任何回應，包含明確拒絕連線。
func (e *engine) scan(ctx context.Context, a netip.Addr, ports []int) (open []int, alive bool) {
	var mu sync.Mutex
	parallel(ctx, portWorkers, ports, func(port int) {
		c, err := e.dial(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)))
		if err == nil {
			c.Close()
		} else if !errors.Is(err, syscall.ECONNREFUSED) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		alive = true
		if err == nil {
			open = append(open, port)
		}
	})
	return open, alive
}
