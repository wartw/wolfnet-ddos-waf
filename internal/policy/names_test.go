package policy

import "testing"

// TestNamesPort 確認只有啟用中、適用於本機、且指名連接埠的規則才算使用者自行管理。
func TestNamesPort(t *testing.T) {
	p := Policy{Services: []Service{{Name: "s", Proto: "tcp", Ports: "2222"}}, Rules: []Rule{
		{Enabled: true, Action: "accept", Proto: "any", Services: []string{"s"}},
		{Enabled: true, Action: "drop", Proto: "tcp+udp", Ports: "8000-8100", Direction: DirIn},
		{Enabled: false, Action: "drop", Proto: "tcp", Ports: "80"},
		{Enabled: true, Action: "drop", Proto: "tcp", Ports: "443", Direction: DirForward},
		{Enabled: true, Action: "drop", Proto: "any"},
	}}
	for k, want := range map[uint16]bool{2222: true, 8050: true, 80: false, 443: false, 9444: false} {
		if got := p.NamesPort("tcp", k); got != want {
			t.Errorf("%d = %v", k, got)
		}
	}
	if p.NamesPort("udp", 2222) {
		t.Error("協定不同不應符合")
	}
}
