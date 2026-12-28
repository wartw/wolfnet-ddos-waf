package main

import (
	"strings"
	"testing"
	"text/template"
)

// TestSystemdUnit 確認服務設定可以產生，且啟動前的核心設定使用同一份設定檔。
func TestSystemdUnit(t *testing.T) {
	same := func(s string) string { return s }
	tm, err := template.New("unit").Funcs(template.FuncMap{"cmd": same, "cmdEscape": same,
		"Description": func() string { return "d" }, "Path": func() string { return "/bin/scrubd" },
		"Arguments": func() []string { return []string{"run", "-config", "/etc/scrubd/scrubd.yaml"} }}).Parse(systemdUnit)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := tm.Execute(&b, nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ExecStartPre=-+/bin/scrubd kernel-setup -config /etc/scrubd/scrubd.yaml\n",
		"ExecStart=/bin/scrubd run -config /etc/scrubd/scrubd.yaml\n", "ReadWritePaths=-/etc/scrubd\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("缺少 %q", want)
		}
	}
}
