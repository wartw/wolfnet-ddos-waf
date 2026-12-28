package main

import (
	"regexp"
	"testing"
)

// TestUnit 確認服務範本使用套件支援的語法；寫成 text/template 的「{{.Name}}」會讓安裝失敗並留下空的服務檔。
func TestUnit(t *testing.T) {
	if m := regexp.MustCompile(`\{\{\s*\.\w+`).FindString(systemdUnit); m != "" {
		t.Fatal("不支援的範本語法：", m)
	}
	if regexp.MustCompile(`(?m)^(After|Requires)=.*(sysinit|basic|network)\.target`).MatchString(systemdUnit) {
		t.Fatal("服務排在 network-pre.target 之前，不可再等待 sysinit 或網路，否則會形成相依迴圈")
	}
}
