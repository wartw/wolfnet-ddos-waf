// scrubd-agent 是安裝在受保護主機上的偵測程式，支援 Linux 與 Windows。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/kardianos/service"

	"scrubd/internal/agent"
)

// version 在編譯時由 -ldflags 填入。
var version = "dev"

const usage = `用法：scrubd-agent <指令>

  install -server <主機:埠> -token <註冊碼>  安裝或升級，並註冊到 scrubd
  uninstall                                 解除隔離並移除代理
  status                                    顯示註冊與隔離狀態
  release                                   在本機強制解除隔離（scrubd 無法使用時）
  run                                       在前景執行
  version                                   顯示版本

安裝、移除與解除隔離需要系統管理者權限。升級時不需要再填 -server 與 -token。
`

// main 解析指令並執行。
func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	server := fs.String("server", "", "scrubd 的位址，主機:連接埠")
	token := fs.String("token", "", "管理介面產生的註冊碼")
	fs.Parse(os.Args[2:])
	if err := dispatch(os.Args[1], *server, *token); err != nil {
		fmt.Fprintln(os.Stderr, "錯誤：", err)
		os.Exit(1)
	}
}

// dispatch 依指令名稱執行對應功能。
func dispatch(cmd, server, token string) error {
	switch cmd {
	case "install":
		return install(server, token)
	case "uninstall":
		return uninstall()
	case "status":
		return status()
	case "release":
		if err := agent.Release(stateDir()); err != nil {
			return err
		}
		fmt.Println("已在本機解除隔離。若 scrubd 仍要求隔離，代理連上後會再次隔離")
		return nil
	case "run":
		return run()
	case "version":
		fmt.Printf("scrubd-agent %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	return fmt.Errorf("不認得的指令 %q", cmd)
}

// program 把代理接到作業系統的服務管理員。
type program struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Start 由服務管理員呼叫，必須立即返回。
func (p *program) Start(service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	go func() {
		defer close(p.done)
		if err := runAgent(ctx); err != nil && ctx.Err() == nil {
			slog.Error("代理異常結束", "err", err)
			os.Exit(1) // 交由服務管理員重新啟動
		}
	}()
	return nil
}

// Stop 要求結束並等待最後一次回報。
func (p *program) Stop(service.Service) error {
	p.cancel()
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
	}
	return nil
}

// newService 建立服務描述。
func newService() (service.Service, error) {
	return service.New(&program{}, &service.Config{Name: "scrubd-agent", DisplayName: "scrubd 主機代理", Description: "偵測主機上的可疑行為並回報 scrubd",
		Executable: binPath(), Arguments: []string{"run"},
		Option: service.KeyValue{"SystemdScript": systemdUnit, "OnFailure": "restart", "OnFailureDelayDuration": "5s"}})
}

// runAgent 載入身分並執行代理。
func runAgent(ctx context.Context) error {
	a, err := agent.New(stateDir(), version)
	if err != nil {
		return err
	}
	slog.Info("代理已啟動", "version", version)
	return a.Run(ctx)
}

// run 執行代理；由服務管理員啟動時改走服務流程。
func run() error {
	if !service.Interactive() {
		s, err := newService()
		if err != nil {
			return err
		}
		return s.Run()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAgent(ctx)
}

// install 複製執行檔、註冊並啟動服務。已註冊過時沿用原本的身分，只更換執行檔。
func install(server, token string) error {
	if err := prepare(); err != nil {
		return err
	}
	_, err := agent.LoadIdentity(stateDir())
	known := err == nil
	if !known && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("既有的註冊資料無法讀取：%w", err)
	}
	if !known && (server == "" || token == "") {
		return errors.New("第一次安裝需要 -server 與 -token，請從管理介面的「主機」頁面複製指令")
	}
	if token != "" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		id, err := agent.Enroll(ctx, server, token, stateDir())
		if err != nil {
			return fmt.Errorf("註冊失敗：%w", err)
		}
		fmt.Println("註冊完成，代理編號", id.ID)
	}
	s, err := newService()
	if err != nil {
		return err
	}
	if _, err := s.Status(); !errors.Is(err, service.ErrNotInstalled) {
		service.Control(s, "stop") // 沒有在執行時會失敗，不影響後續
		if err := service.Control(s, "uninstall"); err != nil {
			return err
		}
	}
	if err := copySelf(); err != nil {
		return err
	}
	if err := service.Control(s, "install"); err != nil {
		return err
	}
	if err := service.Control(s, "start"); err != nil {
		return err
	}
	fmt.Println("代理", version, "已安裝並啟動")
	return nil
}

// copySelf 把目前的執行檔放到固定位置；先寫到旁邊再改名，不會留下寫到一半的檔案。
func copySelf() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self == binPath() {
		return nil
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(binPath()), ".scrubd-agent-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Chmod(0o755), out.Sync(), out.Close()); err == nil {
		err = replace(out.Name(), binPath())
	}
	if err != nil {
		os.Remove(out.Name())
	}
	return err
}

// replace 以新檔取代舊檔。Windows 剛停止的服務可能還鎖住檔案，因此重試幾秒。
func replace(from, to string) error {
	var err error
	for range 20 {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

// uninstall 停止並移除代理。先解除隔離，否則移除後主機會一直無法連線。
func uninstall() error {
	s, err := newService()
	if err != nil {
		return err
	}
	service.Control(s, "stop")
	errs := []error{agent.Release(stateDir())}
	if _, err := s.Status(); !errors.Is(err, service.ErrNotInstalled) {
		errs = append(errs, service.Control(s, "uninstall"))
	}
	errs = append(errs, os.RemoveAll(stateDir()))
	if err := os.Remove(binPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Println("執行檔仍在使用中，請稍後手動刪除：", binPath())
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Println("代理已移除。請在管理介面的「主機」頁面一併移除這台主機")
	return nil
}

// status 顯示註冊與隔離狀態。
func status() error {
	id, err := agent.LoadIdentity(stateDir())
	if err != nil {
		return fmt.Errorf("尚未註冊，或沒有權限讀取：%w", err)
	}
	fmt.Printf("版本：%s\n伺服器：%s\n代理編號：%s\n", version, id.Server, id.ID)
	if b, err := os.ReadFile(filepath.Join(stateDir(), "isolation.json")); err == nil {
		fmt.Printf("隔離狀態：%s\n", b)
	} else {
		fmt.Println("隔離狀態：未隔離")
	}
	return nil
}
