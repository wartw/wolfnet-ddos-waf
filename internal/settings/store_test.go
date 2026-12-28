package settings

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"crypto/ed25519"
	"encoding/pem"

	"scrubd/internal/authn"
	"scrubd/internal/config"
	"scrubd/internal/policy"
)

// base 是測試用的最小設定檔。
const base = `# 說明
node: {data_dir: /var/lib/x}
scrub:
  dry_run: true # 先觀察
syslog:
  enabled: false
  allow: []
  tls_key: ""
`

// fixture 建立設定檔並開啟。
func fixture(t *testing.T, body string) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scrubd.yaml")
	if err := policy.WriteFileAtomic(path, []byte(body)); err != nil {
		t.Fatal(err)
	}
	return open(t, path), path
}

// open 模擬服務啟動。
func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// apply 以 JSON 內容套用修改。
func apply(t *testing.T, s *Store, body string) (Plan, error) {
	t.Helper()
	in := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(body), &in); err != nil {
		t.Fatal(err)
	}
	rev, _, err := s.Values()
	if err != nil {
		t.Fatal(err)
	}
	return s.Apply("admin", rev, in, func(Plan) error { return nil })
}

// load 讀取設定檔。
func load(t *testing.T, path string) *config.Config {
	t.Helper()
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestLive 確認可即時套用的設定不會重新啟動，套用失敗時檔案與模組都維持原狀。
func TestLive(t *testing.T) {
	s, path := fixture(t, base)
	var got []bool
	fail := false
	s.Live("syslog.", func(c *config.Config) error {
		got = append(got, c.Syslog.Enabled)
		if fail && !c.Syslog.Enabled {
			return errors.New("不行")
		}
		return nil
	})
	if _, err := apply(t, s, `{"syslog.enabled":true}`); err == nil || !strings.Contains(err.Error(), "「可以送日誌的設備」") {
		t.Fatal("必須以介面上的名稱說明缺少的內容", err)
	}
	p, err := apply(t, s, `{"syslog.enabled":true,"syslog.allow":["10.0.0.1"," 10.0.5.9/24 ",""],"syslog.quota_mb":1000}`)
	if err != nil || p.Restart || p.Confirm || len(p.Changes) != 2 {
		t.Fatal(p, err)
	}
	c := load(t, path)
	if len(got) != 1 || !got[0] || !c.Syslog.Enabled || c.Syslog.Allow[1].String() != "10.0.5.0/24" {
		t.Fatal(got, c.Syslog)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "# 說明") || !strings.Contains(string(b), "# 先觀察") {
		t.Fatal("註解不見了")
	}
	if _, err := apply(t, s, `{"syslog.enabled":true}`); !errors.Is(err, ErrNothing) {
		t.Fatal(err)
	}
	fail = true
	if _, err := apply(t, s, `{"syslog.enabled":false}`); err == nil {
		t.Fatal("應該失敗")
	}
	if !load(t, path).Syslog.Enabled || !got[len(got)-1] {
		t.Fatal("沒有恢復原本的設定")
	}
}

// TestReject 確認不在清單的欄位、錯誤的型別、過期的版本與被拒絕的操作都不會改變檔案。
func TestReject(t *testing.T) {
	s, path := fixture(t, base)
	for _, body := range []string{`{"node.data_dir":"/tmp"}`, `{"admin.users":[]}`, `{"syslog.tls_key":"/etc/shadow"}`, `{"syslog.client_ca":"/etc/shadow"}`, `{"syslog.client_ca":{"text":"x"}}`,
		`{"syslog.allow":["bad"]}`, `{"syslog.quota_mb":1}`, `{"syslog.enabled":"yes"}`, `{"scrub.mode":"x"}`, `{"syslog.udp":"a\nb: c"}`, `{"scrub.block.duration":"-1m"}`, `{"nope":1}`} {
		if _, err := apply(t, s, body); err == nil {
			t.Errorf("%s 應該被拒絕", body)
		}
	}
	if _, err := s.Apply("a", "old", map[string]json.RawMessage{"syslog.score": []byte("false")}, nil); !errors.Is(err, ErrConflict) {
		t.Error(err)
	}
	rev, _, _ := s.Values()
	no := errors.New("密碼錯誤")
	if _, err := s.Apply("a", rev, map[string]json.RawMessage{"syslog.score": []byte("false")}, func(Plan) error { return no }); !errors.Is(err, no) {
		t.Error(err)
	}
	if b, _ := os.ReadFile(path); string(b) != base {
		t.Error("檔案不應改變")
	}
}

// TestTrial 確認需要重新啟動的設定：啟動失敗或逾時都會換回原本的內容，確認後才保留。
func TestTrial(t *testing.T) {
	s, path := fixture(t, base)
	off := `{"scrub.dry_run":false}`
	use := func(s *Store) {
		t.Helper()
		if p, err := apply(t, s, off); err != nil || !p.Restart || !p.Confirm {
			t.Fatal(p, err)
		}
		if load(t, path).Scrub.DryRun {
			t.Fatal("沒有寫入")
		}
		if _, err := apply(t, s, `{"syslog.score":false}`); !errors.Is(err, ErrWaiting) {
			t.Fatal(err)
		}
	}
	back := func(s *Store, why string) {
		t.Helper()
		b, _ := os.ReadFile(path)
		if st := s.State(); string(b) != base || st.Pending || st.Notice == nil || !strings.Contains(st.Notice.Reason, why) {
			t.Fatalf("%+v\n%s", st, b)
		}
		if err := s.Dismiss(); err != nil || open(t, path).State().Notice != nil {
			t.Fatal(err)
		}
	}
	use(s)
	if err := s.Run(t.Context()); !errors.Is(err, ErrRestart) {
		t.Fatal(err)
	}
	s = open(t, path) // 啟動時回報錯誤
	if !s.State().Pending || !s.Failed(errors.New("連接埠已被使用")) {
		t.Fatal("應該復原")
	}
	back(s, "連接埠已被使用")

	use(s)
	open(t, path) // 啟動後直接當掉，沒有機會回報
	back(open(t, path), "無法正常啟動")

	s = open(t, path)
	use(s)
	s = open(t, path)
	if err := s.ready(); err != nil {
		t.Fatal(err)
	}
	s = open(t, path) // 啟動成功後，確認之前又重新啟動，不可視為失敗
	if !s.State().Pending || s.Failed(errors.New("x")) {
		t.Fatal("已成功啟動過，不應復原")
	}
	s.pend.Deadline = time.Now().Add(100 * time.Millisecond)
	if err := s.Run(t.Context()); !errors.Is(err, ErrRestart) {
		t.Fatal(err)
	}
	back(s, "期限")

	use(s)
	s = open(t, path)
	if err := s.Confirm(); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(); !errors.Is(err, ErrNoPending) {
		t.Fatal(err)
	}
	s = open(t, path)
	if load(t, path).Scrub.DryRun || s.State().Pending || s.Failed(errors.New("x")) {
		t.Fatal("確認後必須保留")
	}
}

// TestNoConfirm 確認不影響連線的設定，啟動成功後自動保留。
func TestNoConfirm(t *testing.T) {
	s, path := fixture(t, base)
	if p, err := apply(t, s, `{"analysis.retention_days":30}`); err != nil || !p.Restart || p.Confirm {
		t.Fatal(p, err)
	}
	s = open(t, path)
	if s.State().Pending {
		t.Fatal("不需要確認")
	}
	ctx, cancel := context.WithTimeout(t.Context(), readyTime+2*time.Second)
	defer cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if load(t, path).Analysis.RetentionDays != 30 || s.pend != nil {
		t.Fatal("沒有保留")
	}
	if _, err := os.Stat(path + ".prev"); err == nil {
		t.Fatal("備份含有機密，不應留下")
	}
}

// TestObjects 確認人員與目標的新增、修改與改名會沿用機密，且介面永遠拿不到機密內容。
func TestObjects(t *testing.T) {
	s, path := fixture(t, base)
	s.Live("bastion.", func(*config.Config) error { return nil })
	pub, priv, _ := ed25519.GenerateKey(nil)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(block))
	sp, _ := ssh.NewPublicKey(pub)
	host := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	body, _ := json.Marshal(map[string]any{"bastion.enabled": true,
		"bastion.targets": []any{map[string]any{"name": "web", "protocol": "ssh", "address": "10.0.0.1:22", "user": "ops", "key_file": map[string]any{"text": key}, "host_key": host}},
		"bastion.users":   []any{map[string]any{"name": "alice", "authorized_keys": []string{host}, "password_hash": map[string]any{"text": "correct horse battery"}, "totp_secret": map[string]any{"new": true}, "targets": []string{"web"}}}})
	p, err := apply(t, s, string(body))
	if err != nil || !p.NeedPassword() || len(p.TOTP) != 1 || p.TOTP[0].User != "alice" {
		t.Fatal(p, err)
	}
	c := load(t, path)
	u, tg := c.Bastion.Users[0], c.Bastion.Targets[0]
	if !authn.VerifyPassword(u.PasswordHash, "correct horse battery") || u.TOTPSecret != p.TOTP[0].Secret || config.CheckSecretFile(tg.KeyFile) != nil {
		t.Fatal(u, tg)
	}
	_, vals, err := s.Values()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(vals)
	for _, secret := range []string{u.PasswordHash, u.TOTPSecret, tg.KeyFile, "PRIVATE"} {
		if strings.Contains(string(out), secret) {
			t.Error("機密外洩：", secret)
		}
	}
	// 改名並修改一個欄位，其餘內容沿用。
	if _, err := apply(t, s, `{"bastion.targets":[{"_id":"web","name":"web2","address":"10.0.0.2:22"}],"bastion.users":[{"_id":"alice","name":"alice","targets":["web2"]}]}`); err != nil {
		t.Fatal(err)
	}
	c = load(t, path)
	if x := c.Bastion.Targets[0]; x.Name != "web2" || x.KeyFile != tg.KeyFile || x.Address != "10.0.0.2:22" || c.Bastion.Users[0].TOTPSecret != u.TOTPSecret {
		t.Fatalf("%+v", x)
	}
	// 送回沒有改變的內容不算修改。
	if _, err := apply(t, s, `{"bastion.users":[{"_id":"alice","name":"alice","password_hash":{},"totp_secret":{}}]}`); !errors.Is(err, ErrNothing) {
		t.Fatal(err)
	}
	// 更換金鑰後，舊的檔案必須刪除。
	body, _ = json.Marshal(map[string]any{"bastion.targets": []any{map[string]any{"_id": "web2", "name": "web2", "key_file": map[string]any{"text": key + "\n"}}}})
	if _, err := apply(t, s, string(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tg.KeyFile); err == nil {
		t.Fatal("舊的金鑰仍在磁碟上")
	}
}

// TestUpdate 確認其他模組可以修改設定檔，驗證失敗時不會寫入。
func TestUpdate(t *testing.T) {
	s, path := fixture(t, base)
	ok := func(*config.Config) error { return nil }
	if err := s.Update(func(c *config.Config) (map[string]any, error) { return map[string]any{"node.name": "x"}, nil }, ok); err != nil || load(t, path).Node.Name != "x" {
		t.Fatal(err)
	}
	if err := s.Update(func(c *config.Config) (map[string]any, error) { return map[string]any{"scrub.mode": "bad"}, nil }, ok); err == nil {
		t.Fatal("應該失敗")
	}
}

// TestTidy 確認時間使用最短的寫法。
func TestTidy(t *testing.T) {
	for in, want := range map[string]string{"10m0s": "10m", "24h0m0s": "24h", "1h30m0s": "1h30m", "2s": "2s", "500ms": "500ms", "600s": "10m"} {
		if got := tidy(in); got != want {
			t.Errorf("%s 得到 %s", in, got)
		}
	}
}
