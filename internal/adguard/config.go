package adguard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"
)

// initial 是第一次啟用時的設定，其餘由 AdGuard Home 自行補上預設值。
//
// ratelimit 預設以 /24 為單位計算，整間辦公室會共用一份上限，因此改為每個位址各自計算。
const initial = `schema_version: 28
dns:
  ratelimit: 300
  ratelimit_subnet_len_ipv4: 32
  ratelimit_subnet_len_ipv6: 64
  refuse_any: true
  upstream_dns:
    - https://dns10.quad9.net/dns-query
    - https://cloudflare-dns.com/dns-query
  upstream_mode: load_balance
  fallback_dns:
    - 9.9.9.10
    - 1.1.1.1
  bootstrap_dns:
    - 9.9.9.10
    - 149.112.112.10
    - 1.1.1.1
  enable_dnssec: true
filtering:
  protection_enabled: true
  filtering_enabled: true
filters:
  - enabled: true
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
    name: AdGuard DNS filter
    id: 1
querylog:
  enabled: true
  interval: 168h
statistics:
  enabled: true
  interval: 168h
`

// User 是本系統登入 AdGuard Home 使用的帳號。
const User = "scrubd"

// prepare 寫入必須由本系統決定的設定：管理介面只聽本機、DNS 只聽指定的位址、帳號只有本系統。
// 只能在 AdGuard Home 停止時呼叫；使用者的其他設定一律保留。
func prepare(file, web, password string, listen []string, port int) error {
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		b, err = []byte(initial), nil
	}
	if err != nil {
		return err
	}
	c := map[string]any{}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return err
	}
	// section 取出一段設定；不存在時建立。
	section := func(name string) map[string]any {
		m, ok := c[name].(map[string]any)
		if !ok {
			m = map[string]any{}
			c[name] = m
		}
		return m
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	c["users"] = []any{map[string]any{"name": User, "password": string(hash)}}
	c["auth_attempts"] = 0 // 帳號由程式產生且只能從本機連線；若保留鎖定，本機的其他程式故意試錯就能讓本系統無法操作
	section("http")["address"] = web
	if p, ok := section("http")["pprof"].(map[string]any); ok {
		p["enabled"] = false
	}
	dns := section("dns")
	dns["bind_hosts"] = append([]string{"127.0.0.1"}, listen...)
	dns["port"] = port
	section("tls")["enabled"] = false
	section("dhcp")["enabled"] = false // DHCP 由本系統負責
	if b, err = yaml.Marshal(c); err != nil {
		return err
	}
	return writeFile(file, b)
}

// writeFile 以先寫暫存檔再改名的方式更新檔案，中途斷電也不會留下寫到一半的內容。
func writeFile(file string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}
