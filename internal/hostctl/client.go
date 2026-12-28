package hostctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"scrubd/internal/audit"
	"scrubd/internal/core"
	"scrubd/internal/policy"
)

// Client 供主程式與 scrubd-host 溝通，並把它的紀錄轉成事件與稽核。
type Client struct {
	hc     *http.Client
	seen   string // 已讀到哪一筆紀錄的存檔位置
	events *core.Events
	log    *audit.Log
}

// ErrOffline 代表 scrubd-host 沒有執行。
var ErrOffline = errors.New("主機維護服務（scrubd-host）沒有執行")

// NewClient 建立連線；seen 是記錄讀取進度的檔案。
func NewClient(seen string, events *core.Events, log *audit.Log) *Client {
	d := net.Dialer{Timeout: 3 * time.Second}
	return &Client{seen: seen, events: events, log: log, hc: &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", Socket) }}}}
}

// Call 執行一個動作。in 為 nil 時使用 GET；out 可為 nil。
func (c *Client) Call(ctx context.Context, path string, in, out any) error {
	method, body := http.MethodGet, io.Reader(nil)
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		method, body = http.MethodPost, bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, "http://host/"+path, body)
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := c.hc.Do(r)
	if err != nil {
		if op := new(net.OpError); errors.As(err, &op) && op.Op == "dial" {
			return ErrOffline
		}
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var e struct{ Error string }
		if json.NewDecoder(res.Body).Decode(&e) != nil || e.Error == "" {
			e.Error = res.Status
		}
		return errors.New(e.Error)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// Name 回傳模組名稱。
func (c *Client) Name() string { return "主機維護" }

// Run 定期讀取紀錄直到 ctx 結束。
func (c *Client) Run(ctx context.Context) error {
	var last int64
	b, err := os.ReadFile(c.seen)
	if err == nil {
		last, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	down := 0
	for t := time.NewTicker(10 * time.Second); ; {
		next, err := c.relay(ctx, last)
		if err == nil {
			last, down = next, 0
		} else if down++; down == 6 && ctx.Err() == nil {
			c.events.Add("alert", "host", "主機維護服務沒有回應，自動更新與重新開機排程可能停止：%v", err)
		}
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// relay 讀取 after 之後的紀錄，寫入事件與稽核，並回傳最後的編號。
func (c *Client) relay(ctx context.Context, after int64) (int64, error) {
	var list []Entry
	if err := c.Call(ctx, fmt.Sprintf("journal?after=%d", after), nil, &list); err != nil {
		return after, err
	}
	for _, e := range list {
		// 稽核寫不進去時停在這一筆，下次再試。
		if err := c.log.Write(audit.Record{Actor: e.Actor, Action: e.Action, Detail: e.Time.Format(time.RFC3339) + " " + e.Text}); err != nil {
			return after, err
		}
		c.events.Add(e.Level, "host", "%s", e.Text)
		after = e.ID
		if err := policy.WriteFileAtomic(c.seen, []byte(strconv.FormatInt(after, 10))); err != nil {
			slog.Error("主機維護的讀取進度無法存檔", "err", err)
		}
	}
	return after, nil
}
