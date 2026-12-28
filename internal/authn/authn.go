// Package authn 提供密碼雜湊、TOTP 動態碼與登入失敗計數，供堡壘機和管理介面共用。
package authn

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // TOTP 標準（RFC 6238）與常見驗證器 App 使用 HMAC-SHA1
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 2
	argonKeyLen  = 32
	hashPrefix   = "$argon2id$v=19$m=65536,t=3,p=2$"
	totpStep     = 30
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// argonSlots 限制同時計算的密碼雜湊數，避免有人用大量登入耗光記憶體。
var argonSlots = make(chan struct{}, 2)

// deriveKey 以固定參數計算 argon2id。
func deriveKey(password string, salt []byte) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

// HashPassword 產生可放進設定檔的 argon2id 密碼雜湊。
func HashPassword(password string) (string, error) {
	if len(password) < 12 {
		return "", errors.New("密碼至少需要 12 個字元")
	}
	if len(password) > 256 {
		return "", errors.New("密碼過長")
	}
	salt := make([]byte, 16)
	rand.Read(salt) // Go 的 crypto/rand.Read 不會回傳錯誤，失敗時直接中止程式
	enc := base64.RawStdEncoding
	return hashPrefix + enc.EncodeToString(salt) + "$" + enc.EncodeToString(deriveKey(password, salt)), nil
}

// splitHash 拆出雜湊字串中的鹽與金鑰。
func splitHash(encoded string) (salt, key []byte, err error) {
	rest, ok := strings.CutPrefix(encoded, hashPrefix)
	s, k, ok2 := strings.Cut(rest, "$")
	if !ok || !ok2 {
		return nil, nil, errors.New("格式不正確，請用 scrubd hash-password 產生")
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(s)
	key, err2 := base64.RawStdEncoding.DecodeString(k)
	if err1 != nil || err2 != nil || len(salt) != 16 || len(key) != argonKeyLen {
		return nil, nil, errors.New("內容不正確，請用 scrubd hash-password 重新產生")
	}
	return salt, key, nil
}

// CheckHashFormat 只檢查雜湊格式，不驗證密碼。
func CheckHashFormat(encoded string) error {
	_, _, err := splitHash(encoded)
	return err
}

// VerifyPassword 驗證密碼。encoded 為空字串時仍會花費相同時間，避免從回應時間猜出帳號是否存在。
func VerifyPassword(encoded, password string) bool {
	if len(password) > 256 {
		return false
	}
	salt, key, err := splitHash(encoded)
	if err != nil {
		salt, key = make([]byte, 16), make([]byte, argonKeyLen)
	}
	match := subtle.ConstantTimeCompare(deriveKey(password, salt), key) == 1
	return match && err == nil
}

// NewTOTPSecret 產生 160 位元的 TOTP 密鑰（base32）。
func NewTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// DecodeTOTPSecret 解析並檢查 TOTP 密鑰。
func DecodeTOTPSecret(s string) ([]byte, error) {
	b, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(s, " ", "")))
	if err != nil || len(b) < 16 {
		return nil, errors.New("必須是至少 128 位元的 base32 密鑰，請用 scrubd totp 產生")
	}
	return b, nil
}

// TOTPURI 組出驗證器 App 可匯入的網址。
func TOTPURI(issuer, user, secret string) string {
	return "otpauth://totp/" + url.PathEscape(issuer+":"+user) + "?secret=" + secret + "&issuer=" + url.QueryEscape(issuer)
}

// TOTPCode 計算指定時間步的六位數動態碼。
func TOTPCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:])&0x7fffffff)%1_000_000)
}

// TOTPVerifier 驗證動態碼，並記住每個帳號最後用過的時間步，防止同一組碼被重複使用。
type TOTPVerifier struct {
	mu   sync.Mutex
	last map[string]int64
	Now  func() time.Time
}

// NewTOTPVerifier 建立驗證器。
func NewTOTPVerifier() *TOTPVerifier {
	return &TOTPVerifier{last: map[string]int64{}, Now: time.Now}
}

// Verify 驗證某帳號的動態碼，允許前後各一個時間步的時鐘誤差。
func (v *TOTPVerifier) Verify(user, secret, code string) bool {
	key, err := DecodeTOTPSecret(secret)
	if err != nil {
		return false
	}
	code = strings.TrimSpace(code)
	now := v.Now().Unix() / totpStep
	v.mu.Lock()
	defer v.mu.Unlock()
	for step := now - 1; step <= now+1; step++ {
		if subtle.ConstantTimeCompare([]byte(TOTPCode(key, step)), []byte(code)) == 1 && step > v.last[user] {
			v.last[user] = step
			return true
		}
	}
	return false
}

// Failures 統計時間窗內的失敗次數。鍵的數量有上限，避免被大量偽造來源撐爆記憶體。
type Failures struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	items  map[string]failure
	now    func() time.Time
}

// failure 是單一鍵的失敗紀錄。
type failure struct {
	count int
	until time.Time
}

const maxFailureKeys = 50000

// NewFailures 建立計數器：window 時間內失敗達 max 次即視為鎖定。
func NewFailures(max int, window time.Duration) *Failures {
	return &Failures{max: max, window: window, items: map[string]failure{}, now: time.Now}
}

// Add 記錄一次失敗，並回傳是否剛好在這次達到上限。
func (f *Failures) Add(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	it, ok := f.items[key]
	if !ok && len(f.items) >= maxFailureKeys {
		f.prune(now)
	}
	if now.After(it.until) {
		it = failure{until: now.Add(f.window)}
	}
	it.count++
	f.items[key] = it
	return it.count == f.max
}

// prune 清掉過期紀錄；若仍然過多則隨機淘汰一成。呼叫者必須持有鎖。
func (f *Failures) prune(now time.Time) {
	for k, it := range f.items {
		if now.After(it.until) {
			delete(f.items, k)
		}
	}
	for k := range f.items {
		if len(f.items) < maxFailureKeys*9/10 {
			return
		}
		delete(f.items, k)
	}
}

// Locked 回報某個鍵目前是否已達上限。
func (f *Failures) Locked(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.items[key]
	return ok && it.count >= f.max && !f.now().After(it.until)
}

// Reset 在成功登入後清除失敗紀錄。
func (f *Failures) Reset(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.items, key)
}
