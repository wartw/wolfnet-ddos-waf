// scrubd 是 Linux 上的 DDoS 清洗、防火牆與堡壘機服務。
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/template"
	"time"

	"github.com/kardianos/service"
	"golang.org/x/term"

	"scrubd/internal/audit"
	"scrubd/internal/authn"
	"scrubd/internal/autoopen"
	"scrubd/internal/bastion"
	"scrubd/internal/config"
	"scrubd/internal/feed"
	"scrubd/internal/hostctl"
	"scrubd/internal/platform"
	"scrubd/internal/policy"
	"scrubd/internal/settings"
)

// version 在編譯時由 -ldflags 填入。
var version = "dev"

//go:embed config.yaml.tmpl
var configTemplate string

const usage = `用法：scrubd <指令>

  init                    建立設定檔與第一個管理帳號
  check                   檢查設定檔
  run                     在前景執行
  wan                     執行線路服務（固定 IP、DHCP、PPPoE），由 systemd 啟動
  service <動作>          系統服務：install、uninstall、start、stop、restart
  host <動作>             主機維護：serve、update、lock、unlock、status、remove
  console                 主機螢幕上的操作畫面，由 systemd 啟動
  hash-password           產生管理介面的密碼雜湊
  totp <帳號>             產生動態驗證碼密鑰
  rdp-fingerprint <位址:埠>  取得 RDP 目標的憑證指紋
  audit-verify <檔案>     驗證稽核日誌是否遭到更動
  rules keygen <金鑰檔>   產生規則包簽章金鑰
  rules check <規則包>    檢查規則包
  rules sign <金鑰檔> <規則包>  簽章，輸出到 <規則包>.sig
  version                 顯示版本

多數指令可用 -config 指定設定檔，預設為 ` + "%s\n"

// initOpts 是 init 指令的選項，供安裝光碟依安裝畫面的內容建立設定檔。
var initOpts = struct {
	passwordStdin bool
	adminListen   string
}{adminListen: "127.0.0.1:9443"}

// main 解析指令並執行。
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, config.DefaultPath)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := fs.String("config", config.DefaultPath, "設定檔位置")
	fs.BoolVar(&initOpts.passwordStdin, "password-stdin", false, "init：從標準輸入讀取管理員密碼，不自動產生")
	fs.StringVar(&initOpts.adminListen, "admin-listen", initOpts.adminListen, "init：管理介面的監聽位址")
	opts := os.Args[2:]
	if os.Args[1] == "kernel-setup" && len(opts) > 0 && opts[0] == "run" {
		opts = opts[1:] // 服務範本只能整串帶入主程式的參數，略過其中的指令名稱
	}
	fs.Parse(opts)
	if err := dispatch(os.Args[1], *path, fs.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "錯誤：", err)
		os.Exit(1)
	}
}

// arg 取得第 i 個參數；沒有提供時回傳錯誤。
func arg(args []string, i int, name string) (string, error) {
	if i >= len(args) {
		return "", fmt.Errorf("缺少參數：%s", name)
	}
	return args[i], nil
}

// dispatch 依指令名稱執行對應功能。
func dispatch(cmd, path string, args []string) error {
	switch cmd {
	case "init":
		return initConfig(path)
	case "check":
		if _, err := config.Load(path); err != nil {
			return err
		}
		fmt.Println("設定檔正確")
		return nil
	case "run":
		return run(path)
	case "wan":
		return runWAN(path)
	case "dns":
		return runDNS()
	case "service":
		return control(path, args)
	case "kernel-setup": // 由系統服務在啟動前以完整權限執行
		return prepareKernel(path, "/proc/sys/", customSysctl)
	case "ports-clear": // 供移除程式使用：服務異常結束時，清除留在主機防火牆的放行
		autoopen.Clear(context.Background())
		return nil
	case "host":
		return hostCommand(args)
	case "console":
		return hostctl.Console(version, len(args) > 0 && args[0] == "rescue")
	case "hash-password":
		return hashPassword()
	case "totp":
		name, err := arg(args, 0, "帳號")
		if err != nil {
			return err
		}
		secret := authn.NewTOTPSecret()
		fmt.Printf("totp_secret: %s\n匯入驗證器：%s\n", secret, authn.TOTPURI("scrubd", name, secret))
		return nil
	case "rdp-fingerprint":
		addr, err := arg(args, 0, "位址:連接埠")
		if err != nil {
			return err
		}
		s256, s1, err := bastion.RDPFingerprint(addr)
		if err != nil {
			return err
		}
		fmt.Printf("cert_fingerprint: \"%s\"\n\n請在目標主機核對憑證後再使用。Windows 的憑證內容顯示的是 SHA-1 指紋：\n%s\n", s256, s1)
		return nil
	case "audit-verify":
		file, err := arg(args, 0, "檔案")
		if err != nil {
			return err
		}
		last, n, err := audit.VerifyFile(file)
		if err != nil {
			return err
		}
		fmt.Printf("驗證通過，共 %d 筆，最後雜湊 %s\n", n, last.Hash)
		return nil
	case "rules":
		return rules(args)
	case "version":
		fmt.Printf("scrubd %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	return fmt.Errorf("不認得的指令 %q", cmd)
}

// yamlString 把字串轉成安全的 YAML 值；JSON 字串同時也是合法的 YAML。
func yamlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// initConfig 建立設定檔與動態碼密鑰；沒有指定管理員密碼時，自動產生隨機密碼。
func initConfig(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s 已經存在，為避免覆蓋已停止", path)
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) || path == config.DefaultPath {
		if err := platform.SecureDir(dir); err != nil {
			return err
		}
	}
	raw := make([]byte, 15)
	rand.Read(raw)
	password := base64.RawURLEncoding.EncodeToString(raw)
	shown := password
	if initOpts.passwordStdin {
		// 多讀一些才能分辨過長的密碼；長度由 HashPassword 檢查。
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1024))
		if err != nil {
			return err
		}
		password, shown = strings.TrimRight(string(b), "\r\n"), "（使用你輸入的密碼）"
	}
	hash, err := authn.HashPassword(password)
	if err != nil {
		return err
	}
	secret := authn.NewTOTPSecret()
	host, _ := os.Hostname()
	var b strings.Builder
	t := template.Must(template.New("config").Parse(configTemplate))
	if err := t.Execute(&b, map[string]any{"Name": yamlString(host), "DataDir": yamlString(config.DefaultDataDir),
		"Hash": hash, "TOTP": secret, "Listen": yamlString(initOpts.adminListen)}); err != nil {
		return err
	}
	if _, err := config.Parse([]byte(b.String())); err != nil {
		return err
	}
	if err := policy.WriteFileAtomic(path, []byte(b.String())); err != nil {
		return err
	}
	fmt.Printf("已建立 %s\n\n以下資料只會顯示這一次，請立即保存：\n  帳號：admin\n  密碼：%s\n  驗證器匯入：%s\n\n"+
		"流量清洗目前為觀察模式，只記錄不封鎖；登入管理介面後，到「系統設定」關閉。\n"+
		"閘道模式會拒絕外部主動連入，請先把你的管理 IP 填入 allowlist，否則無法從外部登入這台主機。\n",
		path, shown, authn.TOTPURI("scrubd", "admin", secret))
	return nil
}

// hashPassword 讀取密碼並輸出雜湊；在終端機輸入時不顯示內容。
func hashPassword() error {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("請在終端機中執行")
	}
	ask := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	a, err := ask("密碼（至少 12 個字元）：")
	if err != nil {
		return err
	}
	b, err := ask("再輸入一次：")
	if err != nil {
		return err
	}
	if a != b {
		return errors.New("兩次輸入不同")
	}
	h, err := authn.HashPassword(a)
	if err != nil {
		return err
	}
	fmt.Println(h)
	return nil
}

// rules 處理規則包的金鑰、檢查與簽章。
func rules(args []string) error {
	sub, err := arg(args, 0, "keygen、check 或 sign")
	if err != nil {
		return err
	}
	file, err := arg(args, 1, "檔案")
	if err != nil {
		return err
	}
	switch sub {
	case "keygen":
		if _, err := os.Stat(file); err == nil {
			return fmt.Errorf("%s 已經存在", file)
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := policy.WriteFileAtomic(file, []byte(base64.StdEncoding.EncodeToString(key.Seed()))); err != nil {
			return err
		}
		fmt.Printf("私鑰已存到 %s，請離線保管。\npublic_key: %s\n", file, base64.StdEncoding.EncodeToString(pub))
		return nil
	case "check":
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		x, err := feed.ParseBundle(b)
		if err != nil {
			return err
		}
		fmt.Printf("規則包正確：版本 %d，共 %d 條\n", x.Version, len(x.Rules))
		return nil
	case "sign":
		target, err := arg(args, 2, "規則包")
		if err != nil {
			return err
		}
		if err := config.CheckSecretFile(file); err != nil {
			return err
		}
		k, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(k)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("金鑰檔內容不正確")
		}
		b, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		if _, err := feed.ParseBundle(b); err != nil {
			return err
		}
		return os.WriteFile(target+".sig", []byte(feed.SignBundle(ed25519.NewKeyFromSeed(seed), b)), 0o644)
	}
	return fmt.Errorf("不認得的動作 %q", sub)
}

//go:embed scrubd.service.tmpl
var systemdUnit string

// program 把主程式接到作業系統的服務管理員。
type program struct {
	path   string
	cancel context.CancelFunc
	done   chan struct{}
}

// Start 由服務管理員呼叫，必須立即返回。
func (p *program) Start(service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	go func() {
		defer close(p.done)
		if err := start(ctx, p.path); err != nil && ctx.Err() == nil {
			if errors.Is(err, settings.ErrRestart) {
				slog.Info("重新啟動服務以套用設定", "reason", err)
			} else {
				slog.Error("服務異常結束", "err", err)
			}
			os.Exit(1) // 交由服務管理員重新啟動
		}
	}()
	return nil
}

// Stop 要求結束並等待收尾完成。
func (p *program) Stop(service.Service) error {
	p.cancel()
	select {
	case <-p.done:
		return nil
	case <-time.After(40 * time.Second):
		return errors.New("逾時仍未結束")
	}
}

// newService 建立服務描述。
func newService(path string) (service.Service, *program, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	p := &program{path: abs}
	s, err := service.New(p, &service.Config{
		Name: "scrubd", DisplayName: "scrubd DDoS 清洗與堡壘機", Description: "流量清洗、防火牆、網站過濾與堡壘機",
		Arguments: []string{"run", "-config", abs},
		Option:    service.KeyValue{"SystemdScript": systemdUnit, "OnFailure": "restart", "OnFailureDelayDuration": "5s"},
	})
	return s, p, err
}

// control 安裝或操作系統服務。
func control(path string, args []string) error {
	action, err := arg(args, 0, "install、uninstall、start、stop 或 restart")
	if err != nil {
		return err
	}
	if action == "install" {
		if _, err := config.Load(path); err != nil {
			return fmt.Errorf("請先修正設定檔：%w", err)
		}
	}
	s, _, err := newService(path)
	if err != nil {
		return err
	}
	if err := service.Control(s, action); err != nil {
		return err
	}
	if err := errors.Join(controlWAN(path, action), controlDNS(action)); err != nil {
		return err
	}
	if action == "install" {
		if err := hostctl.InstallUnits(); err != nil {
			return fmt.Errorf("主機維護服務：%w", err)
		}
	}
	fmt.Println("完成")
	return nil
}

// run 執行主程式；由服務管理員啟動時改走服務流程。
func run(path string) error {
	if !service.Interactive() {
		s, _, err := newService(path)
		if err != nil {
			return err
		}
		return s.Run()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := start(ctx, path)
	if !errors.Is(err, settings.ErrRestart) || ctx.Err() != nil {
		return err
	}
	// 在前景執行時沒有系統服務代為重新啟動，因此以同樣的參數重新執行自己。
	stop()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "套用新設定，重新啟動")
	return syscall.Exec(exe, os.Args, os.Environ())
}
