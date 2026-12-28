package edr

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/netutil"

	"scrubd/internal/authn"
	"scrubd/internal/edrproto"
	"scrubd/internal/httpx"
	"scrubd/internal/scrub"
)

// packageRE 是可下載的代理檔名。
var packageRE = regexp.MustCompile(`^scrubd-agent-(linux|windows)-(amd64|arm64|armv7|386)(\.exe)?$`)

// serve 啟動代理使用的 HTTPS 服務直到 ctx 結束。
func (s *Server) serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.routes(), TLSConfig: s.ca.tlsConfig(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute,
		IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	stop := context.AfterFunc(ctx, func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			srv.Close()
		}
	})
	defer stop()
	s.events.Add("info", "edr", "主機代理服務已在 %s 啟動", s.cfg.Listen)
	if err := srv.ServeTLS(netutil.LimitListener(ln, 2*s.cfg.MaxAgents+100), "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// routes 建立代理使用的 API。這個連接埠會對內部網路開放，因此只提供必要的四項功能。
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	fails := authn.NewFailures(10, 15*time.Minute)
	mux.HandleFunc("POST /v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		src := httpx.Source(r)
		if fails.Locked(src.String()) {
			httpx.WriteError(w, httpx.APIError{Code: http.StatusTooManyRequests, Msg: "失敗次數過多，請稍後再試"})
			return
		}
		var in edrproto.EnrollRequest
		if err := httpx.Decode(r, &in); err != nil {
			httpx.WriteError(w, err)
			return
		}
		csr, err := x509.ParseCertificateRequest(in.CSR)
		if err == nil {
			err = csr.CheckSignature()
		}
		if err != nil {
			httpx.WriteError(w, httpx.Bad(errors.New("憑證申請格式不正確")))
			return
		}
		out, err := s.enroll(in, csr.PublicKey, src)
		if errors.Is(err, errToken) {
			fails.Add(src.String())
			s.guard.Report(r.Context(), scrub.Signal{Source: src, Origin: "edr", Kind: "edr_enroll", Weight: 21, Detail: "以錯誤的註冊碼註冊主機"})
			s.events.Add("warn", "edr", "%s 以錯誤的註冊碼嘗試註冊主機", src)
			httpx.WriteError(w, httpx.APIError{Code: http.StatusForbidden, Msg: err.Error()})
			return
		}
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		s.events.Add("info", "edr", "主機 %s 已從 %s 註冊", clean(in.Hostname, 60), src)
		httpx.WriteJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /v1/report", s.authed(func(w http.ResponseWriter, r *http.Request, id string) {
		var in edrproto.Report
		if err := httpx.Decode(r, &in); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, s.accept(context.WithoutCancel(r.Context()), id, httpx.Source(r), in))
	}))
	mux.HandleFunc("POST /v1/renew", s.authed(func(w http.ResponseWriter, r *http.Request, id string) {
		der, err := s.renew(id, r.TLS.PeerCertificates[0])
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, edrproto.EnrollReply{ID: id, Cert: der})
	}))
	// 代理程式本身不是機密；下載者以管理介面顯示的 SHA-256 核對內容。
	mux.HandleFunc("GET /download/{name}", func(w http.ResponseWriter, r *http.Request) {
		if name := r.PathValue("name"); packageRE.MatchString(name) {
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeFile(w, r, filepath.Join(s.cfg.Packages, name))
			return
		}
		http.NotFound(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, edrproto.MaxBody)
		mux.ServeHTTP(w, r)
	})
}

// authed 確認請求來自已登記的代理。憑證由本機構核發還不夠，公鑰也必須與登記的相同且未被移除。
func (s *Server) authed(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
			c := r.TLS.PeerCertificates[0]
			s.mu.Lock()
			a := s.agents[c.Subject.CommonName]
			known := a != nil && a.Key == keyHash(c.PublicKey)
			s.mu.Unlock()
			if known {
				next(w, r, c.Subject.CommonName)
				return
			}
		}
		httpx.WriteError(w, httpx.APIError{Code: http.StatusUnauthorized, Msg: "這台主機沒有註冊，或已被移除"})
	}
}

// renew 以同一把公鑰換發憑證。
func (s *Server) renew(id string, old *x509.Certificate) ([]byte, error) {
	der, err := s.ca.signAgent(id, old.PublicKey)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		return nil, errNoAgent
	}
	a.Expires = time.Now().Add(agentCertLife)
	return der, s.saveLocked()
}

// Package 是一個可下載的代理程式。
type Package struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// packageCache 避免每次開啟頁面都重新計算雜湊。
var packageCache struct {
	sync.Mutex
	m map[string]cachedPackage
}

// cachedPackage 以大小與時間判斷檔案是否更換過。
type cachedPackage struct {
	size int64
	mod  time.Time
	sum  string
}

// Packages 列出可下載的代理程式與雜湊值。
func (s *Server) Packages() []Package {
	out := []Package{}
	ds, err := os.ReadDir(s.cfg.Packages)
	if err != nil {
		return out
	}
	packageCache.Lock()
	defer packageCache.Unlock()
	if packageCache.m == nil {
		packageCache.m = map[string]cachedPackage{}
	}
	for _, d := range ds {
		if !packageRE.MatchString(d.Name()) {
			continue
		}
		p := filepath.Join(s.cfg.Packages, d.Name())
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		c, ok := packageCache.m[p]
		if !ok || c.size != fi.Size() || !c.mod.Equal(fi.ModTime()) {
			sum, err := hashFile(p)
			if err != nil {
				continue
			}
			c = cachedPackage{fi.Size(), fi.ModTime(), sum}
			packageCache.m[p] = c
		}
		out = append(out, Package{d.Name(), c.sum})
	}
	slices.SortFunc(out, func(a, b Package) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	})
	return out
}

// hashFile 計算檔案的 SHA-256。
func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
