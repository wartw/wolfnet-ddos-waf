package policy

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeBackend 記住最後套用的規則。
type fakeBackend struct {
	mu   sync.Mutex
	last Policy
	fail bool
}

// ApplyPolicy 記錄規則，或依設定模擬失敗。
func (f *fakeBackend) ApplyPolicy(_ context.Context, p Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("模擬失敗")
	}
	f.last = p
	return nil
}

// def 回傳目前套用的預設動作。
func (f *fakeBackend) def() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last.Default
}

// TestCommitConfirm 確認限時確認、逾時復原與重新載入。
func TestCommitConfirm(t *testing.T) {
	ctx, b, path := context.Background(), &fakeBackend{}, filepath.Join(t.TempDir(), "p.json")
	reverted := make(chan error, 1)
	s, err := Open(ctx, path, b, func(err error) { reverted <- err })
	if err != nil {
		t.Fatal(err)
	}
	s.window = 50 * time.Millisecond
	if err := s.Try(ctx, Policy{Default: "drop"}); err != nil || b.def() != "drop" {
		t.Fatal(err, b.def())
	}
	if err := <-reverted; err != nil || b.def() != "accept" || s.Get().Pending {
		t.Fatal("逾時後應自動復原", err)
	}
	if s.Confirm() == nil {
		t.Fatal("逾時後不可再確認")
	}
	s.window = time.Hour
	if err := errors.Join(s.Try(ctx, Policy{Default: "drop"}), s.Confirm()); err != nil {
		t.Fatal(err)
	}
	b2 := &fakeBackend{}
	if _, err := Open(ctx, path, b2, nil); err != nil || b2.def() != "drop" {
		t.Fatal("確認過的規則應在重啟後保留", err)
	}
	b.fail = true
	if s.Try(ctx, Policy{Default: "accept"}) == nil || s.Get().Pending || s.Get().Policy.Default != "drop" {
		t.Fatal("套用失敗時應維持原規則")
	}
}

// TestValidateRejects 確認不合法或有注入風險的內容都會被拒絕。
func TestValidateRejects(t *testing.T) {
	for _, in := range []string{
		`{"default":"x"}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","ports":"80; drop"}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","ports":"0"}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","ports":"90-80"}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"any","ports":"80"}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","src":["10.0.0.0/8"],"dst":["fd00::/8"]}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","if_in":["eth0\"; drop"]}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","if_in":["eth*"]}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","if_in":["eth0"],"direction":"out"}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","if_out":["eth0"]}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","direction":"x"}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"any","src_ports":"53"}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"tcp","src_groups":["不存在"]}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"any","services":["不存在"]}]}`,
		`{"default":"accept","services":[{"name":"a","proto":"tcp","ports":"80"}],"rules":[{"action":"drop","proto":"tcp","ports":"81","services":["a"]}]}`,
		`{"default":"accept","services":[{"name":"a","proto":"icmp"}],"rules":[{"action":"drop","proto":"any","src_ports":"53","services":["a"]}]}`,
		`{"default":"accept","services":[{"name":"a","proto":"icmp","ports":"80"}]}`,
		`{"default":"accept","addrs":[{"name":"空的","prefixes":[]}]}`,
		`{"default":"accept","addrs":[{"name":"a","prefixes":["10.0.0.0/8"]},{"name":"a","prefixes":["10.0.0.0/8"]}]}`,
		`{"default":"accept","addrs":[{"name":"a","prefixes":["fd00::/8"]}],"rules":[{"action":"drop","proto":"any","src_groups":["a"],"dst":["10.0.0.0/8"]}]}`,
		`{"default":"accept","rules":[{"enabled":true,"action":"drop","proto":"any","direction":"forward","if_out":["eth0"]}],"inspect":{"enabled":true,"src":["10.0.0.0/8"]}}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"any","src_geo":{"countries":["tw"]}}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"any","dst_geo":{"countries":["T}"]}}]}`,
		`{"default":"accept","rules":[{"action":"drop","proto":"any","src_geo":{"asns":[0]}}]}`,
		`{"default":"accept","addrs":[{"name":"a","geo":{"countries":["台灣"]}}]}`,
		`{"default":"accept","nat":[{"mode":"dnat","proto":"tcp","ports":"80","target":"127.0.0.1"}]}`,
		`{"default":"accept","nat":[{"mode":"dnat","proto":"tcp","ports":"80","target":"fe80::1%eth0"}]}`,
		`{"default":"accept","nat":[{"mode":"dnat","proto":"tcp","ports":"80-90","target":"10.0.0.1","target_port":80}]}`,
		`{"default":"accept","nat":[{"mode":"fullcone","proto":"udp","ports":"80","target":"10.0.0.1","target_port":81}]}`,
		`{"default":"accept","nat":[{"mode":"full","proto":"tcp","ports":"80","target":"10.0.0.1","snat":"fd00::1"}]}`,
		`{"default":"accept","nat":[{"enabled":true,"mode":"dnat","proto":"tcp","ports":"80-90","target":"10.0.0.1"},{"enabled":true,"mode":"dnat","proto":"tcp+udp","ports":"85","target":"10.0.0.2"}]}`,
	} {
		var p Policy
		if err := json.Unmarshal([]byte(in), &p); err != nil {
			t.Fatal(in, err)
		}
		if p.Validate() == nil {
			t.Errorf("應該拒絕：%s", in)
		}
	}
}

// TestResolve 確認群組與直接填寫的網段會合併，且 0.3.0 的規則檔不必修改。
func TestResolve(t *testing.T) {
	var p Policy
	if err := json.Unmarshal([]byte(`{"default":"accept","addrs":[{"name":"a","prefixes":["10.0.0.0/8","fd00::/8"]}],"services":[{"name":"w","proto":"tcp","ports":"80"}],
		"rules":[{"action":"reject","proto":"any","src":["192.0.2.1/32"],"src_groups":["a"],"services":["w"]},{"enabled":true,"action":"drop","proto":"tcp","ports":"22"}]}`), &p); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	x, err := p.Resolve(p.Rules[0])
	if err != nil || len(x.Src) != 3 || len(x.Dst) != 0 || len(x.Services) != 1 || x.Services[0].Ports != "80" {
		t.Fatalf("%+v %v", x, err)
	}
	if len(p.Rules[0].Src) != 1 {
		t.Fatal("展開群組不可改動原規則")
	}
	if x, err = p.Resolve(p.Rules[1]); err != nil || len(x.Services) != 1 || x.Services[0].Ports != "22" {
		t.Fatalf("%+v %v", x, err)
	}
}

// FuzzParsePorts 確認解析結果必定排序、不重疊，且只含數字格式。
func FuzzParsePorts(f *testing.F) {
	f.Add("80,443,1-5")
	f.Fuzz(func(t *testing.T, s string) {
		rs, err := ParsePorts(s)
		if err != nil {
			return
		}
		for i, r := range rs {
			if r.Lo == 0 || r.Lo > r.Hi || (i > 0 && rs[i-1].Hi >= r.Lo) {
				t.Fatalf("%q → %v", s, rs)
			}
		}
	})
}
