package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrubd/internal/core"
)

// play 以模擬時間執行通道的限速，回傳每則送出的訊息與時間。feed 在每一秒開始時放入告警。
func play(c Channel, b *box, start time.Time, d time.Duration, feed func(sec int)) (out []job, at []int) {
	for sec := range int(d / time.Second) {
		feed(sec)
		for {
			j, _ := b.next(c, start.Add(time.Duration(sec)*time.Second))
			if j == nil {
				break
			}
			out, at = append(out, *j), append(at, sec)
		}
	}
	return out, at
}

// TestFlood 模擬兩小時的攻擊：則數不超過上限、一件都沒有遺失，而且嚴重告警立即送出。
func TestFlood(t *testing.T) {
	c := Channel{Severity: 4, Gap: 60, PerHour: 20}
	b, fed := newBox(), 0
	out, at := play(c, b, time.Now(), 2*time.Hour, func(sec int) {
		for i := range 5 {
			b.put(item{Message{Severity: 2 + i%3, Title: fmt.Sprint("n", sec, i)}, &Record{}}, false)
			fed++
		}
		if sec == 5000 { // 上限已滿時才出現嚴重告警
			b.put(item{Message{Severity: 1, Title: "入侵"}, &Record{}}, true)
			fed++
		}
	})
	total, seen := b.waiting(), false
	for i, j := range out {
		total += j.from.size()
		if j.urgent {
			seen = true
			if at[i] != 5000 || j.m.Severity != 1 || !strings.Contains(j.m.Text, "入侵") {
				t.Fatal("嚴重告警延後或被埋沒", at[i], j.m)
			}
		}
		n := 0
		for _, x := range at {
			if x <= at[i] && at[i]-x < 3600 {
				n++
			}
		}
		if n > 21 { // 20 則加上一則不受上限的嚴重告警
			t.Fatal("一小時內送出", n)
		}
	}
	if total != fed || !seen {
		t.Fatalf("遺失告警：放入 %d，處理 %d，嚴重 %v", fed, total, seen)
	}
	t.Logf("%d 件告警合併成 %d 則", fed, len(out))
}

// TestUrgentFlood 確認大量嚴重告警也會合併，不會洗版，且等待中的一般告警會一併送出。
func TestUrgentFlood(t *testing.T) {
	c := Channel{Severity: 4, Gap: 60, PerHour: 5}
	b := newBox()
	out, _ := play(c, b, time.Now(), 10*time.Minute, func(sec int) {
		b.put(item{Message{Severity: 1, Title: "x"}, &Record{}}, true)
		b.put(item{Message{Severity: 3, Title: "y"}, &Record{}}, false)
	})
	if len(out) > 20 || b.normal.size() > 120 {
		t.Fatal(len(out), b.normal.size())
	}
}

// TestNoLimit 確認沒有設定限速的通道逐則送出。
func TestNoLimit(t *testing.T) {
	b := newBox()
	out, at := play(Channel{}, b, time.Now(), time.Second, func(int) {
		for range 30 {
			b.put(item{Message{Severity: 2}, &Record{}}, false)
		}
	})
	if len(out) != 30 || at[29] != 0 {
		t.Fatal(len(out))
	}
}

// TestGroup 確認同類告警先送第一則、期滿送摘要；較嚴重或不同對象的告警立即送出。
func TestGroup(t *testing.T) {
	n, _ := New(t.TempDir(), "n", core.NewEvents(10))
	w := &worker{ch: Channel{Severity: 4, System: true}, box: newBox(), cancel: func() {}}
	n.workers["a"] = w
	now := time.Now()
	ev := func(mod, text string) {
		n.OnEvent(core.Event{Time: now, Level: "alert", Module: mod, Text: text})
	}
	for i := range 100 {
		ev("scrub", fmt.Sprintf("整體流量達每秒 %d 個封包", 90000+i))
	}
	if w.box.waiting() != 1 || n.History()[0].Count != 100 {
		t.Fatal(w.box.waiting(), n.History())
	}
	ev("sdwan", "線路 A（wan1）中斷：逾時 3 秒")
	ev("sdwan", "線路 A（wan2）中斷：逾時 4 秒")
	if w.box.waiting() != 3 {
		t.Fatal("第二條線路中斷被當成重複")
	}
	n.Send(Message{Time: now, Severity: 3, Case: "C1", Title: "t"})
	n.Send(Message{Time: now, Severity: 3, Case: "C1", Title: "t"})
	n.Send(Message{Time: now, Severity: 1, Case: "C1", Title: "t"})
	if w.box.waiting() != 5 {
		t.Fatal("較嚴重的告警被合併", w.box.waiting())
	}
	n.sweep(now.Add(29 * time.Minute))
	if w.box.waiting() != 5 {
		t.Fatal("提早送出摘要")
	}
	n.sweep(now.Add(31 * time.Minute))
	var got []string
	for _, it := range w.box.normal.items {
		got = append(got, it.m.Title)
	}
	if s := strings.Join(got, "|"); !strings.Contains(s, "又發生 99 次") || w.box.waiting() != 6 {
		t.Fatal(s)
	}
	n.sweep(now.Add(62 * time.Minute))
	if len(n.groups) != 0 {
		t.Fatal("合併沒有結束", len(n.groups))
	}
}

// TestUpgrade 確認舊版設定會補上預設限速，已設定為不限的不會被改掉，錯誤的閥值會被拒絕。
func TestUpgrade(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "notify.json"), []byte(`[{"id":"a","kind":"telegram"},{"id":"b","kind":"syslog"},{"id":"c","kind":"email","gap":0,"per_hour":0}]`), 0o600)
	n, err := New(dir, "n", core.NewEvents(10))
	if err != nil || n.list[0].Gap != 60 || n.list[0].PerHour != 20 || n.list[1].PerHour != 0 || n.list[2].Gap != 0 {
		t.Fatal(err, n.list)
	}
	for _, l := range []Limits{{-1, 1, 1}, {1441, 1, 1}, {1, 0, 1}, {1, 1, 3}, {1, 1, 0}} {
		if n.SetLimits(l) == nil {
			t.Error("接受了", l)
		}
	}
	if err := n.SetLimits(Limits{5, 7, 2}); err != nil {
		t.Fatal(err)
	}
	if m, err := New(dir, "n", core.NewEvents(10)); err != nil || m.Limits() != (Limits{5, 7, 2}) {
		t.Fatal(err)
	}
}

// TestRestart 確認等待中的告警在修改通道與重新啟動後都會送出，刪除通道後則註明未送出。
func TestRestart(t *testing.T) {
	got, down := make(chan string, 20), make(chan struct{})
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-down:
		default:
			w.WriteHeader(500)
			return
		}
		var m Message
		json.NewDecoder(r.Body).Decode(&m)
		got <- m.Title
	}))
	defer s.Close()
	dir := t.TempDir()
	// start 啟動通知模組並回傳停止函式。
	start := func() (*Notifier, func()) {
		n, err := New(dir, "n", core.NewEvents(10))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error)
		go func() { done <- n.Run(ctx) }()
		for func() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.ctx == nil }() {
			time.Sleep(time.Millisecond)
		}
		return n, func() { cancel(); <-done }
	}
	n, stop := start()
	if err := n.Save(Channel{Name: "w", Kind: Webhook, Enabled: true, Severity: 4, Target: s.URL, CA: caOf(s), Gap: 3600}); err != nil {
		t.Fatal(err)
	}
	n.Send(Message{Severity: 1, Case: "C1", Title: "第一則"}) // 伺服器故障，正在重試
	time.Sleep(50 * time.Millisecond)
	n.Send(Message{Severity: 1, Case: "C2", Title: "第二則"})
	c := n.List()[0].Channel
	c.Name = "改名"
	if err := n.Save(c); err != nil {
		t.Fatal(err)
	}
	stop()
	close(down)
	n, stop = start()
	for _, want := range []string{"第一則", "第二則"} {
		select {
		case x := <-got:
			if x != want {
				t.Fatal(x, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("重新啟動後沒有送出", want, n.History())
		}
	}
	n.Send(Message{Severity: 3, Case: "C3", Title: "a"})
	<-got
	n.Send(Message{Severity: 3, Case: "C4", Title: "b"})
	if w := n.List()[0].Waiting; w != 1 {
		t.Fatal("間隔內沒有等待", w)
	}
	if err := n.Delete(c.ID); err != nil {
		t.Fatal(err)
	}
	if h := n.History()[0]; h.Channels[c.ID] != stateGone {
		t.Fatal(h)
	}
	stop()
}
