package webfilter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"scrubd/internal/certstore"
)

// Certs 是自動憑證模組提供的功能；沒有啟用時為 nil。
type Certs interface {
	// SetHosts 設定某個用途需要憑證的網域，以及各自使用的 ACME 設定。
	SetHosts(user string, hosts map[string]string)
	// Certificate 依 SNI 找出憑證；沒有時回傳 nil。
	Certificate(*tls.ClientHelloInfo) *tls.Certificate
	// Challenge 回傳 TLS-ALPN-01 驗證用的憑證；不是驗證連線時回傳 nil。
	Challenge(*tls.ClientHelloInfo) *tls.Certificate
	// HasProfile 判斷 ACME 設定是否存在。
	HasProfile(id string) bool
	// DeleteProfile 刪除 ACME 設定。
	DeleteProfile(id string) error
}

// checkCerts 確認每個網址選擇的憑證存在，而且涵蓋該網址。呼叫者必須持有鎖。
func (f *Filter) checkCerts(sites []Site) error {
	for _, s := range sites {
		for h, ref := range s.Certs {
			if ref.Source == SourceACME {
				if f.certs == nil {
					return errors.New("請先在設定檔啟用 acme，才能自動申請憑證")
				}
				if !f.certs.HasProfile(ref.ID) {
					return fmt.Errorf("%s 選擇的 ACME 設定不存在，請重新選擇", h)
				}
				continue
			}
			c := f.files.Get(ref.ID)
			if c == nil {
				return fmt.Errorf("%s 選擇的憑證不存在，請重新選擇", h)
			}
			if c.Leaf.VerifyHostname(h) != nil {
				return fmt.Errorf("選擇的憑證不包含 %s，瀏覽器會拒絕連線", h)
			}
		}
	}
	return nil
}

// usersOf 列出使用某個憑證來源的網址，包含停用的網站。呼叫者必須持有鎖。
func (f *Filter) usersOf(ref CertRef) []string {
	var out []string
	for _, s := range f.saved.Sites {
		for h, c := range s.Certs {
			if c == ref {
				out = append(out, h)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Files 列出手動上傳的憑證。
func (f *Filter) Files() []certstore.Info { return f.files.List() }

// PutFile 上傳憑證；id 不是空白時取代原本的憑證，立即對所有使用它的網址生效。
func (f *Filter) PutFile(id, name, cert, key string) (certstore.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var hosts []string
	if id != "" {
		hosts = f.usersOf(CertRef{SourceFile, id})
	}
	return f.files.Put(id, name, cert, key, hosts)
}

// DeleteFile 刪除上傳的憑證；仍有網址使用時拒絕。
func (f *Filter) DeleteFile(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if hosts := f.usersOf(CertRef{SourceFile, id}); len(hosts) > 0 {
		return fmt.Errorf("這張憑證正由 %s 使用，請先改用其他憑證", strings.Join(hosts, "、"))
	}
	return f.files.Delete(id)
}

// DeleteProfile 刪除 ACME 設定；仍有網址使用時拒絕。
func (f *Filter) DeleteProfile(id string) error {
	if f.certs == nil {
		return errors.New("沒有啟用自動憑證")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if hosts := f.usersOf(CertRef{SourceACME, id}); len(hosts) > 0 {
		return fmt.Errorf("這份設定正由 %s 使用，請先改用其他設定", strings.Join(hosts, "、"))
	}
	return f.certs.DeleteProfile(id)
}

// certificate 依 SNI 選擇該網址指定的憑證；沒有指定或還沒申請到時，使用設定檔的憑證。
// 都沒有時拒絕連線，不向掃描者透露其他網站的名稱。
func (f *Filter) certificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if f.certs != nil {
		if c := f.certs.Challenge(h); c != nil {
			return c, nil
		}
	}
	name := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
	if x := f.table.Load().byHost[name]; x != nil {
		switch ref := x.Certs[name]; ref.Source {
		case SourceFile:
			if c := f.files.Get(ref.ID); c != nil {
				return c, nil
			}
		case SourceACME:
			if f.certs != nil {
				if c := f.certs.Certificate(h); c != nil {
					return c, nil
				}
			}
		}
	}
	if f.static != nil {
		return f.static, nil
	}
	return nil, fmt.Errorf("%q 還沒有可用的憑證", h.ServerName)
}

// remind 定期檢查使用中的上傳憑證是否快要到期，直到 ctx 結束。
func (f *Filter) remind(ctx context.Context) {
	for {
		used := map[string]bool{}
		for _, s := range f.table.Load().sites {
			for _, c := range s.Certs {
				if c.Source == SourceFile {
					used[c.ID] = true
				}
			}
		}
		f.files.Remind(used, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}
