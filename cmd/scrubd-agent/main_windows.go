package main

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// installDir 是安裝目錄。放在 Program Files，一般使用者無法事先建立同名目錄或替換檔案。
func installDir() string {
	d, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		d = `C:\Program Files`
	}
	return filepath.Join(d, "scrubd-agent")
}

// binPath 是執行檔的安裝位置。
func binPath() string { return filepath.Join(installDir(), "scrubd-agent.exe") }

// stateDir 是身分與基準資料的位置。
func stateDir() string { return filepath.Join(installDir(), "state") }

// prepare 確認權限並建立目錄；狀態目錄含有私鑰，只允許 SYSTEM 與系統管理員存取。
func prepare() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("請以系統管理員身分執行")
	}
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(stateDir(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// systemdUnit 只用於 Linux。
const systemdUnit = ""
