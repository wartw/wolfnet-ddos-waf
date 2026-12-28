package main

import (
	"errors"
	"os"
)

// binPath 是執行檔的安裝位置。
func binPath() string { return "/usr/local/bin/scrubd-agent" }

// stateDir 是身分與基準資料的位置，只有 root 可以存取。
func stateDir() string { return "/var/lib/scrubd-agent" }

// prepare 確認權限並建立目錄。
func prepare() error {
	if os.Geteuid() != 0 {
		return errors.New("請以 root 執行，例如 sudo")
	}
	if err := os.MkdirAll("/usr/local/bin", 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	return os.Chmod(stateDir(), 0o700)
}

// systemdUnit 是服務設定。代理必須能讀取所有程序與設定檔，因此以 root 執行，
// 但拿掉用不到的能力、把系統目錄設為唯讀。隔離狀態在網路啟動之前就先恢復。
// 不可寫 After=sysinit.target：部分發行版（如使用 cloud-init 的 Ubuntu）的網路在 sysinit 之前啟動，
// 會形成相依迴圈，systemd 會放棄啟動其中一個服務。
const systemdUnit = `[Unit]
Description={{Description}}
DefaultDependencies=no
After=local-fs.target systemd-tmpfiles-setup.service nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
StartLimitIntervalSec=0

[Service]
ExecStart={{Path | cmdEscape}}{{range Arguments}} {{. | cmd}}{{end}}
Restart=always
RestartSec=5
TimeoutStopSec=30
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_KILL
NoNewPrivileges=yes
StateDirectory=scrubd-agent
StateDirectoryMode=0700
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
`
