package analysis

import (
	"testing"

	"scrubd/internal/core"
)

// TestVuln 確認弱點併入分析結果並依嚴重程度排序，但不會列為攻擊或受攻擊的對象。
func TestVuln(t *testing.T) {
	c, ev := &clock{}, core.NewEvents(100)
	a := setup(t, t.TempDir(), c, Options{Events: ev, Extra: func() []Finding {
		return []Finding{{ID: "vuln-critical", Level: "critical", Title: "x"}}
	}})
	ev.Observe(a.col)
	ev.Incident(core.Incident{Kind: core.KindVuln, Module: "vuln", Host: "192.0.2.1", Target: "192.0.2.1:23", Rule: "telnet", Severity: 2})
	if err := a.Analyze(); err != nil {
		t.Fatal(err)
	}
	r, _ := a.Latest()
	if len(r.Targets) != 0 || len(r.Rules) != 0 || len(r.Findings) == 0 || r.Findings[0].ID != "vuln-critical" {
		t.Fatal(r.Targets, r.Rules, r.Findings)
	}
}
