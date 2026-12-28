package suricata

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/scrub"
)

// sink 收集訊號。
type sink chan scrub.Signal

// Report 收下訊號。
func (s sink) Report(_ context.Context, x scrub.Signal) { s <- x }

// line 產生一行告警。
func line(ip, proto string, sev int) string {
	return fmt.Sprintf(`{"event_type":"alert","src_ip":"%s","proto":"%s","alert":{"signature_id":1,"signature":"ET EXPLOIT","severity":%d,"metadata":{"cve":["CVE_2021_44228"]}}}`+"\n", ip, proto, sev)
}

// TestTail 確認歷史內容會略過、可偽造的協定不計分、檔案輪替後能接續。
func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	add := func(s string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	add(line("203.0.113.1", "TCP", 1))
	got := make(sink, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { New(path, got, core.NewEvents(10)).Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(200 * time.Millisecond)
	add(line("203.0.113.2", "UDP", 1) + line("10.0.0.1", "TCP", 1) + "壞掉的內容\n" + line("203.0.113.3", "TCP", 1))
	expect := func(ip string) {
		t.Helper()
		select {
		case s := <-got:
			if s.Source.String() != ip {
				t.Fatalf("得到 %v，預期 %s", s.Source, ip)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("逾時")
		}
	}
	expect("203.0.113.3")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Skip("平台不允許搬移使用中的檔案")
	}
	add(line("203.0.113.4", "TCP", 2))
	expect("203.0.113.4")
}
