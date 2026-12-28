package main

import (
	"context"
	_ "embed"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/kardianos/service"

	"scrubd/internal/adguard"
)

//go:embed scrubd-dns.service.tmpl
var dnsUnit string

// dnsUnitPath 是 DNS 服務的 systemd 設定檔位置。
const dnsUnitPath = "/etc/systemd/system/scrubd-dns.service"

// runDNS 執行 DNS 服務，負責 AdGuard Home 的下載、啟動與更新。只由 systemd 以沒有特權的帳號執行。
func runDNS() error {
	if os.Getuid() == 0 {
		return errors.New("DNS 服務不能以 root 執行，請使用 systemctl start scrubd-dns")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return adguard.Run(ctx, adguard.Options{Dir: adguard.StateDir, Socket: adguard.Socket, Bundled: adguard.Bundled, Port: 53})
}

// controlDNS 安裝或移除 DNS 服務。它不隨主程式停止，主程式重新啟動後不必重新載入名單。
func controlDNS(action string) error {
	if action != "install" && action != "uninstall" {
		return nil
	}
	_, err := os.Stat(dnsUnitPath)
	if exists := err == nil; exists == (action == "install") {
		return nil // 已經安裝，或從來沒有安裝過
	}
	s, err := service.New(nil, &service.Config{Name: "scrubd-dns", DisplayName: "scrubd DNS 過濾", Description: "scrubd DNS 過濾：執行並更新 AdGuard Home",
		Arguments: []string{"dns"}, Option: service.KeyValue{"SystemdScript": dnsUnit}})
	if err != nil {
		return errors.Join(errors.New("DNS 服務"), err)
	}
	return service.Control(s, action)
}
