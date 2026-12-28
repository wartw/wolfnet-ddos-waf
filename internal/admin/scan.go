package admin

import (
	"context"
	"errors"
	"fmt"

	"scrubd/internal/accel"
	"scrubd/internal/httpx"
	"scrubd/internal/sample"
)

// getScan 回傳樣本掃描與 GPU 的狀態。
func (s *Server) getScan(call) (any, error) {
	if s.d.Scans == nil {
		return nil, errOff
	}
	return map[string]any{"scan": s.d.Scans.Status(), "accel": s.d.Accel.Status()}, nil
}

// startScan 開始掃描封包樣本。掃描在背景執行，關閉網頁也會繼續。
func (s *Server) startScan(c call) (any, error) {
	if s.d.Scans == nil {
		return nil, errOff
	}
	var in struct {
		Builtin bool           `json:"builtin"`
		Queries []sample.Query `json:"queries"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	err := s.audited(c, "sample.scan", "", fmt.Sprintf("內建特徵：%t，自訂字串：%d 個", in.Builtin, len(in.Queries)), func() error {
		if err := s.d.Scans.Start(context.Background(), in.Builtin, in.Queries); err != nil {
			return httpx.Bad(err)
		}
		return nil
	})
	return ok, err
}

// stopScan 取消進行中的掃描。
func (s *Server) stopScan(call) (any, error) {
	if s.d.Scans == nil {
		return nil, errOff
	}
	s.d.Scans.Stop()
	return ok, nil
}

// testAccel 立即比較 GPU 與 CPU 的速度。
func (s *Server) testAccel(c call) (any, error) {
	if s.d.Accel == nil {
		return nil, errOff
	}
	err := s.audited(c, "accel.test", "", "", func() error {
		err := s.d.Accel.Test(c.r.Context())
		if errors.Is(err, accel.ErrBusy) {
			return httpx.Bad(err)
		}
		return err
	})
	return ok, err
}
