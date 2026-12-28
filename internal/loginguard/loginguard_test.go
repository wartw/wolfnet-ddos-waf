package loginguard

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	addr = netip.MustParseAddr
	self = addr("192.0.2.1") // 本機收到連線的位址
)

// entries 把文字轉成名單。
func entries(ps ...string) []Entry {
	var out []Entry
	for _, p := range ps {
		out = append(out, Entry{Prefix: netip.MustParsePrefix(p)})
	}
	return out
}

// open 建立測試用的 Store。
func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestAllow 確認允許名單、本機例外、防止擋住自己，以及重新啟動後仍然有效。
func TestAllow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	s := open(t, path)
	if !s.Admit(addr("203.0.113.9"), self) || s.Restricted() {
		t.Fatal("沒有設定時不應限制")
	}
	set := defaults()
	set.Allow = entries("203.0.113.77/24", "2001:db8:1::/48", "::ffff:198.51.100.7/128")
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(set, addr("198.51.100.1"), self); err != ErrSelf {
		t.Fatal("應該拒絕會擋住自己的設定", err)
	}
	if !s.Admit(addr("198.51.100.1"), self) {
		t.Fatal("被拒絕的設定不可生效")
	}
	if err := s.Set(set, addr("203.0.113.9"), self); err != nil {
		t.Fatal(err)
	}
	for _, x := range []*Store{s, open(t, path)} {
		for a, want := range map[string]bool{"203.0.113.9": true, "::ffff:203.0.113.9": true, "203.0.114.1": false, "2001:db8:1:2::3": true,
			"2001:db8:2::1": false, "198.51.100.7": true, "198.51.100.8": false, "127.0.0.1": true, "::1": true, "192.0.2.1": true, "::ffff:192.0.2.1": true} {
			if x.Admit(addr(a), self) != want {
				t.Errorf("%s 應為 %v", a, want)
			}
		}
		if x.Admit(netip.Addr{}, netip.Addr{}) {
			t.Error("無法辨識的來源不可放行")
		}
		if n := len(x.Status().Denied); n != 3 {
			t.Errorf("被拒來源 %d", n)
		}
	}
}

// TestBan 確認達到上限才封鎖、到期解除、再犯加倍、重新啟動後仍有效，以及解除封鎖。
func TestBan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	s := open(t, path)
	now := time.Now()
	s.now = func() time.Time { return now }
	src := addr("203.0.113.9")
	fail := func(a netip.Addr) *Ban {
		t.Helper()
		var b *Ban
		for i := range 5 {
			r, err := s.Fail(a, self)
			if err != nil {
				t.Fatal(err)
			}
			if r.Ban != nil && i != 4 {
				t.Fatal("太早封鎖")
			}
			b = r.Ban
		}
		return b
	}
	for want := time.Hour; want <= 4*time.Hour; want *= 2 {
		b := fail(src)
		if b == nil || b.Until.Sub(now) != want {
			t.Fatal(b, want)
		}
		if s.Admit(src, self) || !s.Admit(addr("203.0.113.10"), self) {
			t.Fatal("只應封鎖這個來源")
		}
		if open(t, path).Admit(src, self) {
			t.Fatal("重新啟動後封鎖應仍有效")
		}
		now = b.Until.Add(time.Second)
		if !s.Admit(src, self) {
			t.Fatal("到期後應放行")
		}
	}
	for range 10 {
		now = fail(src).Until.Add(time.Second)
	}
	if b := fail(src); b.Until.Sub(now) != 7*24*time.Hour {
		t.Fatal("超過上限", b.Until.Sub(now))
	}
	p := netip.MustParsePrefix("203.0.113.9/32")
	if err := s.Unban(p); err != nil || !s.Admit(src, self) || !open(t, path).Admit(src, self) {
		t.Fatal("解除失敗", err)
	}
	if s.Unban(p) != ErrNotBanned {
		t.Fatal("重複解除應回報")
	}
	if b := fail(src); b.Count != 1 {
		t.Fatal("解除後應重新計算累犯")
	}
	// IPv6 在同一個 /64 內更換位址不可繞過。
	for i := range 5 {
		s.Fail(addr("2001:db8::"+string(rune('1'+i))), self)
	}
	if s.Admit(addr("2001:db8::ffff"), self) || !s.Admit(addr("2001:db8:0:1::1"), self) {
		t.Fatal("IPv6 應以 /64 封鎖")
	}
}

// TestExempt 確認本機與信任的來源只會暫停登入，不會被封鎖。
func TestExempt(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a.json"))
	set := defaults()
	set.Trusted = entries("203.0.113.0/24")
	if err := s.Set(set, addr("198.51.100.1"), self); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"127.0.0.1", "192.0.2.1", "203.0.113.9"} {
		for range 6 {
			if r, _ := s.Fail(addr(a), self); r.Ban != nil || !r.Exempt {
				t.Fatal(a, r)
			}
		}
		if !s.Admit(addr(a), self) || !s.Paused(addr(a)) {
			t.Fatal(a, "應可連線但暫停登入")
		}
		s.Succeed(addr(a))
		if s.Paused(addr(a)) {
			t.Fatal(a)
		}
	}
}

// TestDamaged 確認設定檔損壞時只允許本機，重新儲存後恢復。
func TestDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	for _, bad := range []string{"{", `{"settings":{"max_failures":0}}`, `{"settings":{"allow":[{"prefix":"x"}]}}`} {
		os.WriteFile(path, []byte(bad), 0o600)
		s, err := Open(path)
		if err == nil || !s.Status().LocalOnly || s.Admit(addr("203.0.113.9"), self) || !s.Admit(addr("127.0.0.1"), self) {
			t.Fatal("損壞時應只允許本機", bad, err)
		}
		for range 5 {
			s.Fail(addr("203.0.113.9"), self)
		}
		if b, _ := os.ReadFile(path); string(b) != bad {
			t.Fatal("不可覆蓋損壞的檔案")
		}
		if err := s.Set(defaults(), addr("127.0.0.1"), self); err != nil || !s.Admit(addr("203.0.113.10"), self) {
			t.Fatal(err)
		}
	}
}

// TestValidate 確認不合理的設定會被拒絕。
func TestValidate(t *testing.T) {
	for name, f := range map[string]func(*Settings){
		"全部":  func(s *Settings) { s.Allow = entries("0.0.0.0/0") },
		"空網段": func(s *Settings) { s.Trusted = []Entry{{}} },
		"備註": func(s *Settings) {
			s.Allow = []Entry{{netip.MustParsePrefix("10.0.0.0/8"), strings.Repeat("字", 101)}}
		},
		"次數":   func(s *Settings) { s.MaxFailures = 2 },
		"時間":   func(s *Settings) { s.Window = 0 },
		"上限太小": func(s *Settings) { s.BanMax = 30 },
		"太多筆":  func(s *Settings) { s.Allow = make([]Entry, 201) },
	} {
		s := defaults()
		if f(&s); s.Validate() == nil {
			t.Error("應該拒絕：", name)
		}
	}
}

// TestLimits 確認紀錄數量有上限。
func TestLimits(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a.json"))
	s.set.Allow = entries("10.0.0.0/8")
	a := addr("198.18.0.0")
	for range maxDenied * 2 {
		a = a.Next()
		s.Admit(a, self)
	}
	if n := len(s.denied); n != maxDenied {
		t.Fatal(n)
	}
	now := time.Now()
	for i := range maxBans {
		a = a.Next()
		p := netip.PrefixFrom(a, 32)
		s.bans[p] = &Ban{Prefix: p, Until: now.Add(time.Duration(i+1) * time.Minute)}
	}
	if s.makeRoom(now); len(s.bans) != maxBans-1 {
		t.Fatal(len(s.bans))
	}
}
