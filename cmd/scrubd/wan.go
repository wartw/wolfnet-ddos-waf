package main

import (
	"context"
	_ "embed"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/kardianos/service"

	"scrubd/internal/config"
	"scrubd/internal/wan"
)

//go:embed scrubd-wan.service.tmpl
var wanUnit string

// wanUnitPath 是線路服務的 systemd 設定檔位置。
const wanUnitPath = "/etc/systemd/system/scrubd-wan.service"

// runWAN 執行線路服務，負責固定 IP、DHCP 與 PPPoE 連線。
// 設定檔有誤時改用預設的資料目錄繼續執行，避免因為無關的設定錯誤而斷線。
func runWAN(path string) error {
	dir := config.DefaultDataDir
	if cfg, err := config.Load(path); err != nil {
		slog.Warn("設定檔無法使用，改用預設的資料目錄", "dir", dir, "err", err)
	} else {
		dir = cfg.Node.DataDir
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return wan.Run(ctx, wan.Dir(dir))
}

// controlWAN 安裝或移除線路服務。啟動與停止不隨主程式進行，主程式更新時線路才不會中斷。
func controlWAN(path, action string) error {
	if action != "install" && action != "uninstall" {
		return nil
	}
	_, err := os.Stat(wanUnitPath)
	if exists := err == nil; exists == (action == "install") {
		return nil // 已經安裝，或從來沒有安裝過
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	s, err := service.New(nil, &service.Config{Name: "scrubd-wan", DisplayName: "scrubd 對外線路", Description: "scrubd 對外線路：固定 IP、DHCP 與 PPPoE",
		Arguments: []string{"wan", "-config", abs}, Option: service.KeyValue{"SystemdScript": wanUnit}})
	if err != nil {
		return errors.Join(errors.New("線路服務"), err)
	}
	return service.Control(s, action)
}
