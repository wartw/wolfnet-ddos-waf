package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"scrubd/internal/hostctl"
)

// hostCommand 執行主機維護的動作。serve 與 update 由 systemd 啟動；lock 供安裝光碟與安裝腳本使用。
func hostCommand(args []string) error {
	sub, err := arg(args, 0, "serve、update、lock、unlock、status 或 remove")
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("請以 root 執行")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch sub {
	case "serve":
		return hostctl.Serve(ctx, version)
	case "update":
		kind, err := arg(args, 1, "packages 或 self")
		if err != nil {
			return err
		}
		return hostctl.RunUpdate(ctx, kind, version)
	case "lock":
		// 執行中的主機必須從管理介面關閉，才能先確認沒有主機登入也能管理。
		if len(args) < 2 || args[1] != "--offline" {
			return errors.New("請在管理介面的「系統 → 主機維護」關閉主機登入；安裝光碟請加上 --offline")
		}
		code, err := hostctl.LockHost(true, "installer", os.Stderr)
		if err != nil {
			return err
		}
		if code != "" {
			fmt.Println(code) // 標準輸出只有救援碼，供安裝程式讀取
		}
		return nil
	case "unlock":
		return hostctl.UnlockHost("root", os.Stderr)
	case "remove": // 升級時不會呼叫，只有移除本系統時才使用
		return hostctl.RemoveUnits()
	case "status":
		var s hostctl.Status
		if err := hostctl.NewClient("", nil, nil).Call(ctx, "status", nil, &s); err != nil {
			return err
		}
		fmt.Printf("核心：%s\n等待換上的核心：%s\n更新執行中：%s\n已關閉登入：%t\n", s.Kernel, s.Pending, s.Updating, !s.Locked.IsZero())
		return nil
	}
	return fmt.Errorf("不認得的動作 %q", sub)
}
