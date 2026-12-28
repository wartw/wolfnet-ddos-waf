// Package suricata 讀取 Suricata 的 eve.json 告警並轉成關聯訊號。
//
// 封包層的 CVE 偵測交給 Suricata 與免費的 ET Open 規則，本系統負責後續的自動封鎖。
package suricata

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"scrubd/internal/core"
	"scrubd/internal/platform"
	"scrubd/internal/scrub"
)

const (
	pollEvery = 500 * time.Millisecond
	maxLine   = 1 << 20
)

// Reporter 接收關聯訊號。
type Reporter interface {
	Report(ctx context.Context, s scrub.Signal)
}

// Tailer 持續讀取 eve.json，檔案輪替後會自動接續新檔。
type Tailer struct {
	path   string
	guard  Reporter
	events *core.Events
	noted  time.Time
}

// New 建立讀取器。
func New(path string, g Reporter, ev *core.Events) *Tailer {
	return &Tailer{path: path, guard: g, events: ev}
}

// Name 回傳模組名稱。
func (t *Tailer) Name() string { return "Suricata 告警" }

// Run 從檔案尾端開始讀取，直到 ctx 結束。檔案不存在時持續等待，不影響其他防護。
func (t *Tailer) Run(ctx context.Context) error {
	fromEnd := true // 啟動時略過歷史告警，避免封鎖早已結束的攻擊
	for ctx.Err() == nil {
		err := t.follow(ctx, fromEnd)
		if err != nil && ctx.Err() == nil && time.Since(t.noted) > time.Hour {
			t.noted = time.Now()
			t.events.Add("alert", "suricata", "無法讀取 Suricata 告警：%v", err)
		}
		fromEnd = errors.Is(err, fs.ErrNotExist) && fromEnd
		sleep(ctx, 2*time.Second)
	}
	return nil
}

// sleep 等待一段時間，ctx 結束時提早返回。
func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// follow 讀取目前的檔案，直到檔案被輪替、截短或 ctx 結束。
func (t *Tailer) follow(ctx context.Context, fromEnd bool) error {
	f, err := os.Open(t.path)
	if err != nil {
		return err
	}
	defer f.Close()
	var pos int64
	if fromEnd {
		if pos, err = f.Seek(0, io.SeekEnd); err != nil {
			return err
		}
	}
	rd := bufio.NewReaderSize(f, maxLine)
	var partial []byte
	skip := false // 目前這一行過長，略過到換行為止
	for ctx.Err() == nil {
		chunk, err := rd.ReadSlice('\n')
		pos += int64(len(chunk))
		if err == nil {
			if !skip && len(partial)+len(chunk) <= maxLine {
				t.handle(ctx, append(partial, chunk...))
			}
			partial, skip = partial[:0], false
			continue
		}
		if !skip && len(partial)+len(chunk) <= maxLine {
			partial = append(partial, chunk...)
		} else {
			partial, skip = partial[:0], true
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != io.EOF {
			return err
		}
		old, err1 := f.Stat()
		now, err2 := os.Stat(t.path)
		if err1 != nil || err2 != nil || !os.SameFile(old, now) || now.Size() < pos {
			return nil // 已輪替，由 Run 重新開檔
		}
		sleep(ctx, pollEvery)
	}
	return nil
}

// eve 是 eve.json 中會用到的欄位。
type eve struct {
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	Proto     string `json:"proto"`
	Alert     struct {
		SignatureID int                 `json:"signature_id"`
		Signature   string              `json:"signature"`
		Severity    int                 `json:"severity"`
		Metadata    map[string][]string `json:"metadata"`
	} `json:"alert"`
}

// clip 把文字截短到 n 個位元組以內，不切斷字元。
func clip(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// handle 處理一行紀錄。
func (t *Tailer) handle(ctx context.Context, line []byte) {
	var e eve
	if json.Unmarshal(line, &e) != nil || e.EventType != "alert" {
		return
	}
	src, err := netip.ParseAddr(e.SrcIP)
	// 內網來源代表告警方向是回應封包，或是內部主機有狀況；兩者都不該自動封鎖。
	if err != nil || src.Unmap().IsPrivate() || src.IsLoopback() {
		return
	}
	cve := ""
	if v := e.Alert.Metadata["cve"]; len(v) > 0 {
		cve = "（" + strings.ReplaceAll(strings.Join(v, "、"), "_", "-") + "）"
	}
	detail := fmt.Sprintf("規則 %d %s%s", e.Alert.SignatureID, e.Alert.Signature, cve)
	detail = clip(detail, 300)
	t.events.Incident(core.Incident{Source: platform.SourceOf(src), Kind: core.KindIDS, Module: "suricata", Severity: e.Alert.Severity,
		Rule: strconv.Itoa(e.Alert.SignatureID), RuleName: clip(e.Alert.Signature+cve, 200), Text: detail})
	// UDP 與 ICMP 的來源可以偽造；若據此封鎖，攻擊者就能借刀殺人封掉正常使用者。
	if e.Proto != "TCP" {
		return
	}
	weight := map[int]float64{1: 60, 2: 25, 3: 5}[e.Alert.Severity]
	if weight == 0 {
		return
	}
	if e.Alert.Severity == 1 {
		t.events.Add("warn", "suricata", "%s 觸發 %s", src, detail)
	}
	t.guard.Report(ctx, scrub.Signal{Source: src, Origin: "suricata", Kind: "ids", Weight: weight, Detail: detail})
}
