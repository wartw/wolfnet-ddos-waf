package authn

import (
	"testing"
	"time"
)

// TestTOTPVectors 使用 RFC 6238 附錄 B 的測試值（取後六碼）。
func TestTOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for sec, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := TOTPCode(key, sec/30); got != want {
			t.Errorf("%d：得到 %s，預期 %s", sec, got, want)
		}
	}
}

// TestTOTPReplay 確認同一組碼不能重複使用，較舊的碼也不能在新碼之後使用。
func TestTOTPReplay(t *testing.T) {
	v, secret := NewTOTPVerifier(), NewTOTPSecret()
	now := time.Unix(1_700_000_000, 0)
	v.Now = func() time.Time { return now }
	key, _ := DecodeTOTPSecret(secret)
	step := now.Unix() / 30
	if !v.Verify("a", secret, TOTPCode(key, step)) || v.Verify("a", secret, TOTPCode(key, step)) || v.Verify("a", secret, TOTPCode(key, step-1)) {
		t.Fatal("重放防護失效")
	}
	if !v.Verify("b", secret, TOTPCode(key, step)) {
		t.Fatal("不同帳號應各自計算")
	}
}

// TestPassword 確認密碼驗證與格式檢查。
func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil || !VerifyPassword(h, "correct horse battery") || VerifyPassword(h, "wrong") {
		t.Fatal(err)
	}
	if VerifyPassword("", "") || VerifyPassword("$argon2id$", "x") {
		t.Fatal("空白或損壞的雜湊不可通過")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("應拒絕過短的密碼")
	}
}

// TestFailures 確認鎖定、過期與記憶體上限。
func TestFailures(t *testing.T) {
	f := NewFailures(3, time.Minute)
	now := time.Now()
	f.now = func() time.Time { return now }
	if f.Add("x") || f.Add("x") || !f.Add("x") || !f.Locked("x") {
		t.Fatal("第三次應觸發鎖定")
	}
	now = now.Add(2 * time.Minute)
	if f.Locked("x") || f.Add("x") {
		t.Fatal("過期後應重新計算")
	}
	for i := range maxFailureKeys + 100 {
		f.Add(string(rune(i)) + "k")
	}
	if len(f.items) > maxFailureKeys {
		t.Fatal("超過上限")
	}
}
