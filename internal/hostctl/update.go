package hostctl

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Result 是一次更新的結果。
type Result struct {
	Kind    string    `json:"kind"` // packages 或 self
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`     // 尚未結束時為零值
	Error   string    `json:"error"`   // 成功時為空白
	Changes []string  `json:"changes"` // 更新、新增或移除的套件
	Held    []string  `json:"held"`    // 套件庫有新版，但沒有更新的套件
	Release string    `json:"release"` // 本系統可以升級到的版本；沒有新版時為空白
}

// updater 執行一次更新，並把過程寫入紀錄檔。
type updater struct {
	ctx context.Context
	log io.Writer
	pm  string
}

// managers 是支援自動更新的套件管理程式。
var managers = []string{"apt-get", "dnf", "yum", "zypper"}

// manager 找出這台主機的套件管理程式；不支援時回傳空白。
func manager() string {
	for _, m := range managers {
		if _, err := exec.LookPath(m); err == nil {
			return m
		}
	}
	return ""
}

// RunUpdate 執行更新並保存結果，由 scrubd-update@.service 啟動。
// 更新可能會重新啟動 scrubd 或 scrubd-host，因此必須是獨立的程序。
func RunUpdate(ctx context.Context, kind, version string) error {
	if kind != "packages" && kind != "self" {
		return errors.New("更新種類只能是 packages 或 self")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(stateDir+"/update.lock", false)
	if err != nil {
		return errors.New("另一個更新正在執行")
	}
	defer unlock()
	log, err := os.OpenFile(logFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	u := &updater{ctx: ctx, log: io.MultiWriter(log, os.Stdout), pm: manager()}
	r := Result{Kind: kind, Start: time.Now(), Changes: []string{}, Held: []string{}}
	if err := writeJSON(resultFile, r); err != nil {
		return err
	}
	if kind == "self" {
		err = u.upgradeSelf(version, &r)
	} else {
		err = u.packages(&r)
		// 查不到新版不影響套件更新的結果。
		if rel, e := latestRelease(ctx); e != nil {
			fmt.Fprintln(u.log, "無法查詢本系統的新版：", e)
		} else if compareVersion(rel.version, version) > 0 {
			r.Release = rel.version
		}
	}
	r.End = time.Now()
	what := map[string]string{"packages": "套件更新", "self": "系統升級"}[kind]
	if err != nil {
		r.Error = err.Error()
		record("alert", "host.update.failed", "system", "%s失敗：%v", what, err)
	} else if len(r.Changes) > 0 {
		record("info", "host.update", "system", "%s完成，共 %d 項變更", what, len(r.Changes))
	}
	return errors.Join(err, writeJSON(resultFile, r))
}

// run 執行指令並把輸出寫入紀錄；失敗時附上最後幾行輸出。
func (u *updater) run(name string, args ...string) error {
	out, err := u.output(name, args...)
	if err == nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return fmt.Errorf("%s：%w：%s", name, err, strings.Join(lines, "；"))
}

// output 執行指令並回傳輸出。環境變數固定，避免套件詢問問題或在更新途中重新啟動網路服務。
func (u *updater) output(name string, args ...string) (string, error) {
	fmt.Fprintf(u.log, "\n$ %s %s\n", name, strings.Join(args, " "))
	var tail tailBuffer
	c := exec.CommandContext(u.ctx, name, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_SUSPEND=1"}
	c.Stdout = io.MultiWriter(u.log, &tail)
	c.Stderr = c.Stdout
	// 逾時的時候先要求正常結束，避免套件資料庫停在一半。
	c.Cancel = func() error { return c.Process.Signal(os.Interrupt) }
	c.WaitDelay = 2 * time.Minute
	err := c.Run()
	return string(tail), err
}

// tailBuffer 只保留最後 256 KB 的輸出。
type tailBuffer []byte

// Write 加入輸出並捨棄較舊的部分。
func (t *tailBuffer) Write(p []byte) (int, error) {
	*t = append(*t, p...)
	if n := len(*t) - 256<<10; n > 0 {
		*t = slices.Clone((*t)[n:])
	}
	return len(p), nil
}

// aptOptions 是每次呼叫 apt-get 都要帶的選項：等待其他程式釋放鎖定，並保留管理者改過的設定檔。
var aptOptions = []string{"-q", "-y", "-o", "DPkg::Lock::Timeout=600", "-o", "APT::Update::Error-Mode=any",
	"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

// apt 執行 apt-get。
func (u *updater) apt(args ...string) error {
	return u.run("apt-get", append(slices.Clone(aptOptions), args...)...)
}

// packages 更新所有套件，包含核心。不會移除套件，也不會升級到下一個發行版本。
func (u *updater) packages(r *Result) error {
	if u.pm == "" {
		return errors.New("這個發行版不支援自動更新")
	}
	before := u.installed()
	u.cleanKernels() // 先清掉舊核心，避免 /boot 空間不足
	if err := enoughSpace(); err != nil {
		return err
	}
	var err error
	switch u.pm {
	case "apt-get":
		// 上次若在安裝途中斷電，先完成剩下的設定。
		err = u.run("dpkg", "--force-confdef", "--force-confold", "--configure", "-a")
		if err == nil {
			err = u.apt("update")
		}
		if err == nil {
			// 新核心是新的套件，需要 --with-new-pkgs；這個方式不會移除任何套件。
			err = u.apt("--with-new-pkgs", "upgrade")
		}
		if out, e := u.output("apt-get", "-s", "-q", "--with-new-pkgs", "upgrade"); e == nil {
			r.Held = append(r.Held, keptBack(out)...)
		}
	case "zypper":
		err = u.run("zypper", "--non-interactive", "refresh")
		if err == nil {
			err = u.run("zypper", "--non-interactive", "update")
		}
	default:
		err = u.run(u.pm, "-y", "--refresh", "upgrade")
	}
	if err == nil {
		err = u.completeKernel()
	}
	r.Changes = append(r.Changes, diffPackages(before, u.installed())...)
	return errors.Join(err, u.hardenBoot(), u.checkProtection())
}

// hardenBoot 在核心更新後重新套用開機選單的保護；沒有關閉登入的主機不處理。
func (u *updater) hardenBoot() error {
	l, err := loadLock()
	if err != nil || l == nil {
		return err
	}
	return lockBoot(u.log)
}

// completeKernel 補上新核心缺少的模組套件。PPPoE 等模組在另一個套件，不會隨核心自動安裝。
func (u *updater) completeKernel() error {
	id := pendingKernel()
	if id == "" {
		return nil
	}
	v := kernelVersion(id)
	missing, fatal := checkKernel(id)
	if len(missing) > 0 {
		fmt.Fprintf(u.log, "新核心缺少使用中的模組：%s\n", strings.Join(missing, "、"))
		switch u.pm { // 找不到套件時由管理介面列出缺少的模組，不視為更新失敗
		case "apt-get":
			_ = u.apt("--no-install-recommends", "install", "linux-modules-extra-"+v)
		case "dnf", "yum":
			_ = u.run(u.pm, "-y", "install", "kernel-modules-extra-"+v)
		}
		_, fatal = checkKernel(id)
	}
	if fatal != "" {
		return fmt.Errorf("%s（%s），請勿重新開機", fatal, v)
	}
	return nil
}

// checkProtection 確認更新沒有清掉防護規則。nftables 套件更新時可能重新載入規則而清空全部內容。
func (u *updater) checkProtection() error {
	missing := func() bool {
		return exec.Command("systemctl", "is-active", "--quiet", "scrubd").Run() == nil &&
			exec.Command("nft", "list", "table", "inet", "scrubd").Run() != nil
	}
	if !missing() {
		return nil
	}
	time.Sleep(time.Minute) // 可能正在啟動
	if !missing() {
		return nil
	}
	record("alert", "host.protect", "system", "更新後防護規則不存在，已重新啟動防護服務")
	return u.run("systemctl", "restart", "scrubd")
}

// enoughSpace 確認磁碟空間足夠，避免更新到一半失敗。
func enoughSpace() error {
	for path, need := range map[string]uint64{"/": 1 << 30, "/var": 1 << 30, "/boot": 200 << 20} {
		var s unix.Statfs_t
		if unix.Statfs(path, &s) != nil {
			continue
		}
		if free := s.Bavail * uint64(s.Bsize); free < need {
			return fmt.Errorf("%s 只剩 %d MB，更新至少需要 %d MB", path, free>>20, need>>20)
		}
	}
	return nil
}

// installed 列出已安裝的套件與版本。
func (u *updater) installed() map[string]string {
	c := exec.CommandContext(u.ctx, "rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE} \n")
	if u.pm == "apt-get" {
		c = exec.CommandContext(u.ctx, "dpkg-query", "-W", "-f", "${Package} ${Version} ${db:Status-Status}\n")
	}
	b, _ := c.Output()
	out := map[string]string{}
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 2 || (len(f) == 3 && f[2] != "installed") {
			continue
		}
		// 同名套件可以同時安裝多個版本，例如 RHEL 系列的核心。
		if v := out[f[0]]; v != "" {
			vs := append(strings.Split(v, ", "), f[1])
			slices.Sort(vs)
			out[f[0]] = strings.Join(vs, ", ")
		} else {
			out[f[0]] = f[1]
		}
	}
	return out
}

// diffPackages 比較更新前後的套件。
func diffPackages(before, after map[string]string) []string {
	var out []string
	for n, v := range after {
		if old, ok := before[n]; !ok {
			out = append(out, "新增 "+n+" "+v)
		} else if old != v {
			out = append(out, n+" "+old+" → "+v)
		}
	}
	for n, v := range before {
		if _, ok := after[n]; !ok {
			out = append(out, "移除 "+n+" "+v)
		}
	}
	slices.Sort(out)
	return out
}

// keptBack 從 apt-get 的輸出找出沒有更新的套件。
func keptBack(out string) []string {
	var list []string
	in := false
	for l := range strings.Lines(out) {
		if in && strings.HasPrefix(l, "  ") {
			list = append(list, strings.Fields(l)...)
			continue
		}
		in = strings.Contains(l, "have been kept back") || strings.Contains(l, "deferred due to phasing")
	}
	return list
}

var kernelPackage = regexp.MustCompile(`^linux-(image|image-unsigned|headers|modules|modules-extra|tools)-\d`)

// cleanKernels 移除 apt 判定不再需要的舊核心；執行中與最新的核心會由 apt 保留。
// dnf 本身就會限制核心數量，不必處理。失敗時不影響更新。
func (u *updater) cleanKernels() {
	if u.pm != "apt-get" {
		return
	}
	cur, next := running(), nextKernel()
	// 另外安裝的模組套件會讓舊核心永遠無法清除，因此改標記為自動安裝。
	if out, err := u.output("apt-mark", "showmanual"); err == nil {
		for p := range strings.FieldsSeq(out) {
			if strings.HasPrefix(p, "linux-modules-") && kernelPackage.MatchString(p) && !strings.HasSuffix(p, cur) && !strings.HasSuffix(p, next) {
				u.output("apt-mark", "auto", p)
			}
		}
	}
	out, err := u.output("apt-get", "-s", "-q", "autoremove")
	if err != nil {
		return
	}
	var old []string
	for l := range strings.Lines(out) {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "Remv" && kernelPackage.MatchString(f[1]) && !strings.HasSuffix(f[1], cur) && !strings.HasSuffix(f[1], next) {
			old = append(old, f[1])
		}
	}
	if len(old) > 0 {
		_ = u.apt(append([]string{"purge"}, old...)...)
	}
}

// ── 本系統的升級 ──────────────────────────────────────────

// releaseURL 是查詢最新正式版本的位置；草稿與預覽版不會出現在這裡。
const releaseURL = "https://api.github.com/repos/wartw/wolfnet-ddos-waf/releases/latest"

// maxRelease 是發行檔的大小上限。
const maxRelease = 400 << 20

var releaseTag = regexp.MustCompile(`^v(\d+\.\d+\.\d+)$`)

// release 是一個已發行的版本。
type release struct {
	version string
	files   map[string]string // 檔名對應下載位址
}

// download 開啟 HTTPS 下載；拒絕被轉到未加密的位址。
func download(ctx context.Context, url string) (io.ReadCloser, error) {
	c := &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("下載被轉到不安全的位址")
		}
		return nil
	}}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "scrubd")
	res, err := c.Do(r)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("下載失敗：%s", res.Status)
	}
	return res.Body, nil
}

// latestRelease 查詢最新版本。
func latestRelease(ctx context.Context) (release, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	b, err := download(ctx, releaseURL)
	if err != nil {
		return release{}, err
	}
	defer b.Close()
	return parseRelease(io.LimitReader(b, 4<<20))
}

// parseRelease 解析 GitHub 的回應；只接受 HTTPS 的下載位址。
func parseRelease(r io.Reader) (release, error) {
	var v struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(r).Decode(&v); err != nil {
		return release{}, err
	}
	m := releaseTag.FindStringSubmatch(v.Tag)
	if m == nil {
		return release{}, fmt.Errorf("版本名稱 %q 不正確", v.Tag)
	}
	out := release{version: m[1], files: map[string]string{}}
	for _, a := range v.Assets {
		if strings.HasPrefix(a.URL, "https://") {
			out.files[a.Name] = a.URL
		}
	}
	return out, nil
}

// assetName 決定要下載的檔案：以 DEB 安裝的主機用 DEB，其餘用內含安裝腳本的壓縮檔。
func assetName(version string, deb bool) string {
	if !deb {
		return "scrubd-" + version + ".tar.gz"
	}
	arch := runtime.GOARCH
	if a := map[string]string{"arm": "armhf", "386": "i386"}[arch]; a != "" {
		arch = a
	}
	return "scrubd_" + version + "_" + arch + ".deb"
}

// sumOf 從 SHA256SUMS 找出檔案的雜湊值。
func sumOf(sums io.Reader, name string) (string, error) {
	for sc := bufio.NewScanner(sums); sc.Scan(); {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && len(f[0]) == 64 {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("SHA256SUMS 沒有 %s", name)
}

// upgradeSelf 下載最新版本、核對雜湊值並安裝。備份、檢查與失敗復原由安裝腳本負責。
func (u *updater) upgradeSelf(current string, r *Result) error {
	rel, err := latestRelease(u.ctx)
	if err != nil {
		return fmt.Errorf("查詢新版：%w", err)
	}
	if compareVersion(rel.version, current) <= 0 {
		return fmt.Errorf("目前的 %s 已是最新版本", current)
	}
	deb := exec.Command("dpkg-query", "-W", "scrubd").Run() == nil
	name := assetName(rel.version, deb)
	if rel.files[name] == "" || rel.files["SHA256SUMS"] == "" {
		return fmt.Errorf("版本 %s 沒有提供 %s 或 SHA256SUMS", rel.version, name)
	}
	b, err := download(u.ctx, rel.files["SHA256SUMS"])
	if err != nil {
		return err
	}
	want, err := sumOf(io.LimitReader(b, 1<<20), name)
	b.Close()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(stateDir, "upgrade-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, name)
	if err := u.fetch(rel.files[name], file, want); err != nil {
		return err
	}
	if deb {
		// apt 會以 _apt 帳號讀取檔案，目錄必須能進入。
		if err := errors.Join(os.Chmod(stateDir, 0o711), os.Chmod(dir, 0o755), os.Chmod(file, 0o644)); err != nil {
			return err
		}
		defer os.Chmod(stateDir, 0o700)
		err = u.apt("install", file)
	} else {
		if err := u.run("tar", "--no-same-owner", "-xzf", file, "-C", dir); err != nil {
			return err
		}
		scripts, _ := filepath.Glob(dir + "/*/install.sh")
		if len(scripts) != 1 {
			return errors.New("壓縮檔內找不到安裝腳本")
		}
		err = u.run("/bin/bash", scripts[0])
	}
	if err != nil {
		return err
	}
	r.Changes = append(r.Changes, "scrubd "+current+" → "+rel.version)
	return nil
}

// fetch 下載檔案並核對雜湊值。
func (u *updater) fetch(url, path, want string) error {
	fmt.Fprintln(u.log, "下載", url)
	b, err := download(u.ctx, url)
	if err != nil {
		return err
	}
	defer b.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(b, maxRelease+1))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if n > maxRelease {
		return errors.New("發行檔過大")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s 的雜湊值不符，已停止升級", filepath.Base(path))
	}
	return nil
}
