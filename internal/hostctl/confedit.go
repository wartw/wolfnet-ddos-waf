package hostctl

import (
	"fmt"
	"os"
	"os/exec"

	"scrubd/internal/config"
	"scrubd/internal/policy"
	"scrubd/internal/settings"
)

// adminUser 產生只修改一個管理帳號的設定變更，其他帳號與欄位維持不變。
func adminUser(c *config.Config, name string, fields map[string]any) (map[string]any, error) {
	all, err := config.Values(c)
	if err != nil {
		return nil, err
	}
	admin, _ := all["admin"].(map[string]any)
	users, _ := admin["users"].([]any)
	for _, u := range users {
		if m, ok := u.(map[string]any); ok && m["name"] == name {
			for k, v := range fields {
				m[k] = v
			}
			return map[string]any{"admin.users": users}, nil
		}
	}
	return nil, fmt.Errorf("找不到管理帳號 %s", name)
}

// editConfig 從操作畫面修改設定檔。新的內容沒有通過檢查就不寫入；寫入前先停止服務，呼叫端必須再啟動。
func editConfig(changes map[string]any) error {
	b, err := os.ReadFile(config.DefaultPath)
	if err != nil {
		return err
	}
	out, err := config.Edit(b, changes)
	if err != nil {
		return err
	}
	if _, err := config.Parse(out); err != nil {
		return err
	}
	// 服務執行中若有等待確認的設定，逾時會換回舊檔，蓋掉這次的修改。
	exec.Command("systemctl", "stop", "scrubd").Run()
	if err := policy.WriteFileAtomic(config.DefaultPath, out); err != nil {
		return err
	}
	return settings.Keep(config.DefaultPath)
}
