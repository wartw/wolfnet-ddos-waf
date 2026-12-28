package admin

import (
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"strconv"
	"time"

	"scrubd/internal/analysis"
	"scrubd/internal/httpx"
	"scrubd/internal/syslogd"
)

// busy 把「正在忙碌」轉成對應的回應，其餘錯誤原樣傳回。
func busy(err error) error {
	if errors.Is(err, analysis.ErrBusy) || errors.Is(err, syslogd.ErrBusy) {
		return httpx.APIError{Code: http.StatusTooManyRequests, Msg: err.Error()}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return httpx.APIError{Code: http.StatusNotFound, Msg: "找不到報表"}
	}
	return err
}

// getAnalysis 回傳最近 24 小時的分析結果。
func (s *Server) getAnalysis(call) (any, error) {
	if s.d.Analysis == nil {
		return nil, errOff
	}
	r, err := s.d.Analysis.Latest()
	if err != nil {
		return nil, busy(err)
	}
	return r, nil
}

// runAnalysis 立即重新分析。
func (s *Server) runAnalysis(call) (any, error) {
	if s.d.Analysis == nil {
		return nil, errOff
	}
	return ok, busy(s.d.Analysis.Analyze())
}

// listReports 列出已產生的報表。
func (s *Server) listReports(call) (any, error) {
	if s.d.Analysis == nil {
		return nil, errOff
	}
	// 日期以伺服器為準，瀏覽器可能位於其他時區。
	return map[string]any{"reports": s.d.Analysis.List(), "today": time.Now().Format(time.DateOnly)}, nil
}

// getReport 回傳一份報表的內容。
func (s *Server) getReport(c call) (any, error) {
	if s.d.Analysis == nil {
		return nil, errOff
	}
	r, err := s.d.Analysis.Get(c.r.PathValue("id"))
	if err != nil {
		return nil, busy(err)
	}
	return r, nil
}

// createReport 產生自訂期間的報表。
func (s *Server) createReport(c call) (any, error) {
	if s.d.Analysis == nil {
		return nil, errOff
	}
	var in struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := httpx.Decode(c.r, &in); err != nil {
		return nil, err
	}
	var m analysis.Meta
	err := s.audited(c, "report.create", in.From+" 至 "+in.To, "", func() (err error) {
		m, err = s.d.Analysis.Create(in.From, in.To)
		return err
	})
	if errors.Is(err, analysis.ErrBusy) {
		return nil, busy(analysis.ErrBusy)
	}
	if err != nil {
		return nil, httpx.Bad(err)
	}
	return m, nil
}

// downloadReport 以附件形式下載報表；下載行為會留下稽核。
func (s *Server) downloadReport(c call) (any, error) {
	if s.d.Analysis == nil {
		return nil, errOff
	}
	id, format := c.r.PathValue("id"), c.r.PathValue("format")
	r, err := s.d.Analysis.Get(id)
	if err != nil {
		return nil, busy(err)
	}
	var b []byte
	var kind string
	switch format {
	case "pdf":
		kind = "application/pdf"
		b, err = r.PDF()
	case "html":
		kind = "text/html; charset=utf-8"
		b, err = r.HTML()
	case "csv":
		kind = "text/csv; charset=utf-8"
		b, err = r.CSV()
	case "json":
		kind = "application/json"
		b, err = r.JSON()
	default:
		return nil, httpx.APIError{Code: http.StatusNotFound, Msg: "不支援的格式"}
	}
	if err != nil {
		return nil, err
	}
	if err := s.audited(c, "report.download", id+"."+format, "", func() error { return nil }); err != nil {
		return nil, err
	}
	h := c.w.Header()
	h.Set("Content-Type", kind)
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "scrubd-" + id + "." + format}))
	c.w.Write(b)
	return nil, nil
}

// getSyslog 回傳接收狀態與送出日誌的設備。
func (s *Server) getSyslog(call) (any, error) {
	if s.d.Syslog.Get() == nil {
		return nil, errOff
	}
	return s.d.Syslog.Get().Status(), nil
}

// downloadSyslogCert 下載接收端的憑證，讓設備可以驗證連線對象；不含私鑰。
func (s *Server) downloadSyslogCert(c call) (any, error) {
	y := s.d.Syslog.Get()
	if y == nil || len(y.CertPEM()) == 0 {
		return nil, errOff
	}
	h := c.w.Header()
	h.Set("Content-Type", "application/x-x509-ca-cert")
	h.Set("Content-Disposition", `attachment; filename="scrubd-syslog.crt"`)
	c.w.Write(y.CertPEM())
	return nil, nil
}

// searchSyslog 搜尋其他設備送來的日誌。
func (s *Server) searchSyslog(c call) (any, error) {
	if s.d.Syslog.Get() == nil {
		return nil, errOff
	}
	v := c.r.URL.Query()
	q := syslogd.Query{Text: v.Get("q"), Sender: v.Get("sender"), Severity: 7}
	if n, err := strconv.Atoi(v.Get("severity")); err == nil {
		q.Severity = n
	}
	r, err := s.d.Syslog.Get().Search(c.r.Context(), q)
	if err != nil {
		return nil, busy(err)
	}
	return r, nil
}
