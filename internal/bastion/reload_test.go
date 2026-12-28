package bastion

import (
	"net/netip"
	"path/filepath"
	"testing"

	"scrubd/internal/audit"
	"scrubd/internal/config"
	"scrubd/internal/core"
)

// TestReload 確認修改人員與目標時，只有受影響的工作階段會結束，舊的登入身分也不能再使用。
func TestReload(t *testing.T) {
	dir := t.TempDir()
	log, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cfg := config.Bastion{MaxFailures: 5, FailureWindow: 1e9,
		Users:   []config.BastionUser{{Name: "alice", Targets: []string{"*"}}, {Name: "bob", Targets: []string{"db"}}, {Name: "carol", Targets: []string{"web"}}},
		Targets: []config.Target{{Name: "db", Address: "10.0.0.1:5432", Protocol: "tcp"}, {Name: "web", Address: "10.0.0.2:80", Protocol: "tcp"}}}
	s, err := New(cfg, dir, nil, core.NewEvents(10), log)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("192.0.2.1")
	killed := map[string]bool{}
	users := map[string]*user{}
	open := func(name, on string) error {
		u := s.dir.Load().users[name]
		users[name] = u
		tg, err := s.lookup(u, on)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = s.open(u, tg, "forward", src, "", func() { killed[name+"@"+on] = true })
		return err
	}
	for _, x := range [][2]string{{"alice", "db"}, {"alice", "web"}, {"bob", "db"}, {"carol", "web"}} {
		if err := open(x[0], x[1]); err != nil {
			t.Fatal(err)
		}
	}
	next := cfg
	next.Users = []config.BastionUser{cfg.Users[0], {Name: "bob", Targets: []string{"web"}}, cfg.Users[2]} // 改掉 bob 的權限
	next.Targets = []config.Target{cfg.Targets[0], {Name: "web", Address: "10.0.0.9:80", Protocol: "tcp"}} // 改掉 web 的位址
	if err := s.Reload(next); err != nil {
		t.Fatal(err)
	}
	if killed["alice@db"] || !killed["alice@web"] || !killed["bob@db"] || !killed["carol@web"] {
		t.Fatalf("結束的工作階段不正確：%v", killed)
	}
	if !s.current(users["alice"]) || s.current(users["bob"]) {
		t.Fatal("登入身分的有效狀態不正確")
	}
	if _, err := s.lookup(users["bob"], "db"); err == nil {
		t.Fatal("修改前登入的人員不可再使用原本的目標")
	}
	old := s.dir.Load().targets["db"]
	if err := s.Reload(config.Bastion{Users: next.Users[:1], Targets: next.Targets[1:]}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.open(users["alice"], old, "forward", src, "", func() {}); err == nil {
		t.Fatal("已移除的目標不可再連線")
	}
}
