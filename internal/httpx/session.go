package httpx

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"sync"
	"time"
)

const (
	idleLimit   = 15 * time.Minute
	totalLimit  = 8 * time.Hour
	maxSessions = 200
)

// Session 是一個登入中的瀏覽器；User 由各網站決定型別。
type Session[T any] struct {
	User    T
	Source  string
	created time.Time
	seen    time.Time
}

// expired 判斷是否閒置過久或超過總時限。
func (x *Session[T]) expired(now time.Time) bool {
	return now.Sub(x.seen) > idleLimit || now.Sub(x.created) > totalLimit
}

// Sessions 保存登入狀態。只存權杖的雜湊，記憶體內容外洩也無法直接冒用。
type Sessions[T any] struct {
	cookie string
	mu     sync.Mutex
	m      map[[32]byte]*Session[T]
}

// NewSessions 建立登入狀態表。瀏覽器的 cookie 不分連接埠，所以每個網站必須使用不同的 name。
func NewSessions[T any](name string) *Sessions[T] {
	// __Host- 字首讓瀏覽器強制要求 Secure、Path=/ 且不可跨子網域。
	return &Sessions[T]{cookie: "__Host-" + name, m: map[[32]byte]*Session[T]{}}
}

// Create 建立登入狀態並寫入 cookie。數量已滿時淘汰最久沒有動作的一筆。
func (s *Sessions[T]) Create(w http.ResponseWriter, u T, source string) {
	b := make([]byte, 32)
	rand.Read(b)
	token := base64.RawURLEncoding.EncodeToString(b)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var oldest [32]byte
	var at time.Time
	for k, x := range s.m {
		if x.expired(now) {
			delete(s.m, k)
		} else if at.IsZero() || x.seen.Before(at) {
			oldest, at = k, x.seen
		}
	}
	if len(s.m) >= maxSessions {
		delete(s.m, oldest)
	}
	s.m[sha256.Sum256([]byte(token))] = &Session[T]{User: u, Source: source, created: now, seen: now}
	s.setCookie(w, token)
}

// Get 依請求的 cookie 取得有效的登入狀態。active 為 false 時不延長閒置時間，
// 讓畫面的自動更新不會使無人操作的頁面永遠保持登入。
func (s *Sessions[T]) Get(r *http.Request, active bool) (Session[T], bool) {
	c, err := r.Cookie(s.cookie)
	if err != nil {
		return Session[T]{}, false
	}
	k := sha256.Sum256([]byte(c.Value))
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[k]
	if x == nil {
		return Session[T]{}, false
	}
	if x.expired(now) {
		delete(s.m, k)
		return Session[T]{}, false
	}
	if active {
		x.seen = now
	}
	return *x, true
}

// Drop 讓目前的登入狀態失效並清除 cookie。
func (s *Sessions[T]) Drop(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(s.cookie); err == nil {
		s.mu.Lock()
		delete(s.m, sha256.Sum256([]byte(c.Value)))
		s.mu.Unlock()
	}
	s.setCookie(w, "")
}

// setCookie 寫入登入 cookie；token 空白時代表清除。
func (s *Sessions[T]) setCookie(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: s.cookie, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if token == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}
