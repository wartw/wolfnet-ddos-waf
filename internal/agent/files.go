package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"scrubd/internal/edrproto"
	"scrubd/internal/policy"
)

// watchRule 說明一組檔案變更時代表什麼。
type watchRule struct {
	globs     []string // 檔案、目錄或萬用字元；目錄只看第一層
	recursive bool     // 目錄連同子目錄
	kind      string
	rule      string
	name      string
	severity  int
	content   bool // 檢查內容是否藏有惡意命令；有的話提高為嚴重
}

const (
	maxHashSize  = 32 << 20 // 超過的檔案只比對大小與時間
	maxContent   = 64 << 10
	maxFiles     = 20000 // 監看的檔案總數上限
	maxFileFinds = 20    // 一次掃描最多逐筆回報的變更，超過就合併
)

// fileState 是檔案的狀態；Hash 只在大小或時間改變時重算。
type fileState struct {
	Size  int64  `json:"s"`
	MTime int64  `json:"m"`
	Mode  uint32 `json:"o"`
	Hash  string `json:"h"`
}

// Files 定期比對重要檔案。基準存在磁碟，代理停止期間的變更在下次啟動時也會被發現。
type Files struct {
	path  string // 基準檔位置
	goos  string
	rules []watchRule
	base  map[string]fileState
	seen  map[string]bool // 已建立過基準的監看項目，避免新增監看路徑時把既有檔案當成新增
	bad   error           // 基準檔無法讀取
}

// baseline 是寫入磁碟的格式。
type baseline struct {
	Files map[string]fileState `json:"files"`
	Seen  []string             `json:"seen"`
}

// OpenFiles 載入上次的基準。
func OpenFiles(path, goos string, rules []watchRule) *Files {
	f := &Files{path: path, goos: goos, rules: rules, base: map[string]fileState{}, seen: map[string]bool{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			f.bad = err
		}
		return f
	}
	var x baseline
	if err := json.Unmarshal(b, &x); err != nil {
		f.bad = fmt.Errorf("檔案基準損壞，已重新建立：%w", err)
		return f
	}
	if x.Files != nil {
		f.base = x.Files
	}
	for _, s := range x.Seen {
		f.seen[s] = true
	}
	return f
}

// userWatch 把伺服器指定的路徑轉成監看規則。
func userWatch(paths []string) watchRule {
	return watchRule{globs: paths, recursive: true, kind: edrproto.KindFile, rule: "watched_file", name: "監看的檔案變更（T1565）", severity: 3}
}

// Scan 比對一次，回傳所有變更。extra 是伺服器指定的額外路徑。
func (f *Files) Scan(extra []string) ([]edrproto.Finding, error) {
	var out []edrproto.Finding
	if f.bad != nil {
		out = append(out, edrproto.Finding{Time: time.Now(), Kind: edrproto.KindAgent, Rule: "baseline_damaged", Name: "檔案基準損壞", Severity: 2, Text: f.bad.Error(), Count: 1})
		f.bad = nil
	}
	rules := f.rules
	if len(extra) > 0 {
		rules = append(slices.Clone(rules), userWatch(extra))
	}
	next, seen := map[string]fileState{}, map[string]bool{}
	var changed, errs = 0, []error{}
	report := func(r watchRule, p, what string) {
		if changed++; changed > maxFileFinds {
			return
		}
		x := edrproto.Finding{Time: time.Now(), Kind: r.kind, Rule: r.rule, Name: r.name, Severity: r.severity, Target: p, Text: what + "：" + p, Count: 1}
		if r.content && what != "刪除" {
			if b, err := readRegular(p, maxContent); err == nil {
				if why := InspectContent(f.goos, string(b)); why != "" {
					x.Severity, x.Text = 1, x.Text+"；內容可疑："+why
				}
			}
		}
		out = append(out, x)
	}
	owner := map[string]watchRule{} // 用來判斷消失的檔案屬於哪條規則
	for _, r := range rules {
		for _, g := range r.globs {
			seen[g] = true
			for _, p := range expand(g, r.recursive) {
				if _, dup := next[p]; dup || len(next) >= maxFiles {
					continue
				}
				old, had := f.base[p]
				st, err := stat(p, old, had)
				if err != nil {
					if had && !errors.Is(err, fs.ErrNotExist) { // 暫時讀不到，不當成刪除
						next[p] = old
						errs = append(errs, err)
					}
					continue
				}
				next[p] = st
				switch {
				case !had && f.seen[g]:
					report(r, p, "新增")
				case had && st.Hash != old.Hash:
					report(r, p, "內容變更")
				case had && st.Mode != old.Mode:
					report(r, p, "權限變更")
				}
			}
			for p := range f.base {
				if _, ok := next[p]; !ok && covers(g, p, r.recursive) {
					if _, dup := owner[p]; !dup {
						owner[p] = r
					}
				}
			}
		}
	}
	for p, r := range owner {
		if _, ok := next[p]; !ok {
			report(r, p, "刪除")
		}
	}
	if changed > maxFileFinds {
		out = append(out, edrproto.Finding{Time: time.Now(), Kind: edrproto.KindFile, Rule: "many_changes", Name: "大量檔案變更", Severity: 3, Count: changed,
			Text: fmt.Sprintf("一次有 %d 個監看的檔案變更，只列出前 %d 個。若剛更新過系統屬於正常情況", changed, maxFileFinds)})
	}
	if changed > 0 || len(seen) != len(f.seen) || len(next) != len(f.base) {
		b, err := json.Marshal(baseline{next, keys(seen)})
		if err == nil {
			err = policy.WriteFileAtomic(f.path, b)
		}
		errs = append(errs, err)
	}
	f.base, f.seen = next, seen
	return out, errors.Join(errs...)
}

// keys 取出排序後的鍵。
func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// expand 展開萬用字元與目錄，只列出一般檔案。不跟隨符號連結，避免被引導去讀其他位置。
func expand(glob string, recursive bool) []string {
	var out []string
	matches, _ := filepath.Glob(glob)
	for _, m := range matches {
		fi, err := os.Lstat(m)
		if err != nil {
			continue
		}
		if fi.Mode().IsRegular() {
			out = append(out, m)
			continue
		}
		if !fi.IsDir() {
			continue
		}
		filepath.WalkDir(m, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return nil
			case d.IsDir() && p != m && !recursive:
				return fs.SkipDir
			case d.Type().IsRegular():
				out = append(out, p)
			}
			if len(out) >= maxFiles {
				return fs.SkipAll
			}
			return nil
		})
	}
	return out
}

// covers 判斷路徑是否屬於某個監看項目。
func covers(glob, p string, recursive bool) bool {
	for q := p; ; {
		if ok, _ := filepath.Match(glob, q); ok {
			return true
		}
		up := filepath.Dir(q)
		if up == q || (!recursive && q != p) {
			return false
		}
		q = up
	}
}

// stat 取得檔案狀態；大小與時間都沒變時沿用原本的雜湊。
func stat(p string, old fileState, had bool) (fileState, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return fileState{}, err
	}
	st := fileState{Size: fi.Size(), MTime: changeTime(fi), Mode: uint32(fi.Mode())}
	if had && st.Size == old.Size && st.MTime == old.MTime {
		st.Hash = old.Hash
		return st, nil
	}
	if st.Size > maxHashSize {
		st.Hash = fmt.Sprintf("size:%d:%d", st.Size, st.MTime)
		return st, nil
	}
	f, err := openRegular(p)
	if err != nil {
		return st, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashSize+1)); err != nil {
		return st, err
	}
	st.Hash = hex.EncodeToString(h.Sum(nil))
	return st, nil
}

// openRegular 開啟一般檔案。使用者能控制自己的家目錄，可能把檔案換成連結或管線，
// 因此開啟時不跟隨連結、不等待，開啟後再確認一次類型。
func openRegular(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|safeOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.Join(err, fmt.Errorf("%s 不是一般檔案", p))
	}
	return f, nil
}

// readRegular 讀取檔案開頭最多 max 位元組。
func readRegular(p string, max int64) ([]byte, error) {
	f, err := openRegular(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// CheckWatch 檢查監看路徑是否合理。
func CheckWatch(p string) error {
	win := len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
	if (!win && !strings.HasPrefix(p, "/")) || len(p) > 500 || strings.ContainsAny(p, "\x00\r\n") || strings.Contains(p, "..") {
		return fmt.Errorf("監看路徑 %q 必須是絕對路徑", p)
	}
	if strings.Trim(p, "/") == "" || (win && len(strings.TrimRight(p, `\/`)) <= 2) {
		return errors.New("不可監看整個磁碟")
	}
	return nil
}

// localPaths 只留下適用於目前作業系統的路徑；同一份設定會同時送給 Linux 與 Windows 主機。
func localPaths(ps []string) []string {
	var out []string
	for _, p := range ps {
		if CheckWatch(p) == nil && strings.HasPrefix(p, "/") == (runtime.GOOS != "windows") {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}
