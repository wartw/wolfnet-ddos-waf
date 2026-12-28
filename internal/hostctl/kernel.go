package hostctl

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"golang.org/x/sys/unix"
)

// running 回傳執行中的核心版本。
func running() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// digits 判斷字元是否為數字。
func digits(r rune) bool { return unicode.IsDigit(r) }

// compareVersion 依「數字比大小、其餘比文字」的方式比較兩個版本。
func compareVersion(a, b string) int {
	for a != "" && b != "" {
		if digits(rune(a[0])) && digits(rune(b[0])) {
			x, y := a[:len(a)-len(strings.TrimLeftFunc(a, digits))], b[:len(b)-len(strings.TrimLeftFunc(b, digits))]
			a, b = a[len(x):], b[len(y):]
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return len(x) - len(y)
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
			continue
		}
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		a, b = a[1:], b[1:]
	}
	return len(a) - len(b)
}

// newestKernel 從 /boot 的檔名找出版本最新的核心，略過救援用的核心。
func newestKernel(names []string) string {
	best := ""
	for _, n := range names {
		v, ok := strings.CutPrefix(filepath.Base(n), "vmlinuz-")
		if !ok || strings.Contains(v, "rescue") || strings.HasSuffix(v, ".old") {
			continue
		}
		if best == "" || compareVersion(v, best) > 0 {
			best = v
		}
	}
	return best
}

// nextKernel 回傳下次開機會使用的核心；無法判斷時回傳空白。
// RHEL 系列可以指定預設核心，因此以 grubby 為準；Debian 系列一律使用最新的核心。
func nextKernel() string {
	if p := firstExisting("/usr/sbin/grubby", "/sbin/grubby"); p != "" {
		if out, err := exec.Command(p, "--default-kernel").Output(); err == nil {
			if v := newestKernel([]string{strings.TrimSpace(string(out))}); v != "" {
				return v
			}
		}
	}
	names, _ := filepath.Glob("/boot/vmlinuz-*")
	return newestKernel(names)
}

// pendingKernel 回傳重新開機後會換上的新核心；不會更換時回傳空白。
// 有些更新沿用相同的版本名稱，因此也檢查檔案是否在開機之後才寫入。
func pendingKernel() string {
	cur, next := running(), nextKernel()
	if next == "" {
		return ""
	}
	if next != cur {
		return next
	}
	var st syscall.Stat_t
	boot, err := bootTime()
	if err != nil || syscall.Stat("/boot/vmlinuz-"+next, &st) != nil {
		return ""
	}
	if int64(st.Ctim.Sec) > boot.Unix() {
		return next + "+rebuild"
	}
	return ""
}

var moduleSuffix = regexp.MustCompile(`\.ko(\.[a-z0-9]+)?$`)

// moduleName 把模組檔名整理成 /proc/modules 使用的名稱。
func moduleName(path string) string {
	return strings.ReplaceAll(moduleSuffix.ReplaceAllString(filepath.Base(path), ""), "-", "_")
}

// kernelModules 列出某個核心具備的模組，包含內建的。
func kernelModules(dir string) map[string]bool {
	out := map[string]bool{}
	for _, f := range []string{"modules.dep", "modules.builtin"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			continue
		}
		for l := range strings.Lines(string(b)) {
			name, _, _ := strings.Cut(strings.TrimSpace(l), ":")
			if name != "" {
				out[moduleName(name)] = true
			}
		}
	}
	return out
}

// loadedModules 列出目前載入的模組。
func loadedModules() []string {
	f, err := os.Open("/proc/modules")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		name, _, _ := strings.Cut(sc.Text(), " ")
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// kernelVersion 去掉「相同版本的更新」標記。
func kernelVersion(id string) string { return strings.TrimSuffix(id, "+rebuild") }

// checkKernel 在重新開機之前檢查新核心。missing 是目前使用中、但新核心沒有的模組；
// fatal 說明一定無法正常運作的原因，沒有問題時為空白。
func checkKernel(id string) (missing []string, fatal string) {
	v := kernelVersion(id)
	have := kernelModules("/lib/modules/" + v)
	if len(have) == 0 {
		return nil, "新核心的模組不完整"
	}
	if !have["nf_tables"] {
		return nil, "新核心缺少防火牆模組 nf_tables"
	}
	initrd := func(v string) string {
		return firstExisting("/boot/initrd.img-"+v, "/boot/initramfs-"+v+".img", "/boot/initrd-"+v)
	}
	if initrd(running()) != "" {
		if p := initrd(v); p == "" {
			return nil, "新核心缺少開機用的 initramfs"
		} else if fi, err := os.Stat(p); err != nil || fi.Size() < 1<<20 {
			return nil, "新核心的 initramfs 不完整"
		}
	}
	for _, m := range loadedModules() {
		if !have[m] {
			missing = append(missing, m)
		}
	}
	return missing, ""
}

var unitInCgroup = regexp.MustCompile(`([^/]+\.service)(?:/|$)`)

// staleUnits 列出仍在使用舊版程式庫的服務：檔案已被更新取代，要重新啟動才會換成新版。
func staleUnits() []string {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	seen := map[string]bool{}
	for _, d := range dirs {
		if !usesDeleted(d + "/maps") {
			continue
		}
		b, _ := os.ReadFile(d + "/cgroup")
		if m := unitInCgroup.FindStringSubmatch(strings.TrimSpace(string(b))); m != nil {
			// 執行升級的程序本身會用到被換掉的舊版，結束後就不存在。
			if !strings.HasPrefix(m[1], "scrubd-update@") {
				seen[m[1]] = true
			}
		} else if d == "/proc/1" {
			seen["systemd"] = true
		}
	}
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	slices.Sort(out)
	return out
}

// usesDeleted 判斷程序是否載入了已被刪除的系統程式或程式庫。
func usesDeleted(maps string) bool {
	f, err := os.Open(maps)
	if err != nil {
		return false
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		l := sc.Text()
		if !strings.HasSuffix(l, " (deleted)") {
			continue
		}
		x := strings.Fields(l)
		if len(x) >= 6 && strings.Contains(x[1], "x") && (strings.HasPrefix(x[5], "/usr/") || strings.HasPrefix(x[5], "/lib")) {
			return true
		}
	}
	return false
}
