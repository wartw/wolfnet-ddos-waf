package adguard

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	maxArchive = 100 << 20 // 壓縮檔上限
	maxBinary  = 200 << 20 // 解開後的執行檔上限，避免壓縮炸彈
	maxText    = 1 << 20
)

// source 是一個官方下載點。
type source struct {
	name string
	// latest 查詢最新的正式版本。
	latest func(ctx context.Context, c *http.Client) (string, error)
	// base 回傳指定版本的檔案所在目錄。
	base func(version string) string
}

// sources 依優先順序列出下載點：GitHub 為主，AdGuard 自己的下載站為備用。
func sources() []source {
	const gh, cdn = "https://github.com/AdguardTeam/AdGuardHome/releases", "https://static.adtidy.org/adguardhome/release"
	return []source{githubSource("GitHub", gh), staticSource("AdGuard 下載站", cdn)}
}

// githubSource 建立 GitHub 下載點。最新版本由網頁的重新導向得知，不受 API 的次數限制。
func githubSource(name, root string) source {
	return source{name: name, base: func(v string) string { return root + "/download/" + v },
		latest: func(ctx context.Context, c *http.Client) (string, error) {
			r, err := http.NewRequestWithContext(ctx, http.MethodHead, root+"/latest", nil)
			if err != nil {
				return "", err
			}
			n := *c
			n.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			res, err := n.Do(r)
			if err != nil {
				return "", err
			}
			res.Body.Close()
			v := path.Base(res.Header.Get("Location"))
			if !versionRE.MatchString(v) {
				return "", fmt.Errorf("回應 %d，沒有版本資訊", res.StatusCode)
			}
			return v, nil
		}}
}

// staticSource 建立靜態檔案下載點；它只提供最新版本。
func staticSource(name, root string) source {
	return source{name: name, base: func(string) string { return root },
		latest: func(ctx context.Context, c *http.Client) (string, error) {
			b, err := fetch(ctx, c, root+"/version.json", maxText)
			if err != nil {
				return "", err
			}
			var x struct {
				Version string `json:"version"`
			}
			if err := json.Unmarshal(b, &x); err != nil || !versionRE.MatchString(x.Version) {
				return "", errors.New("版本資訊的格式不正確")
			}
			return x.Version, nil
		}}
}

// versionRE 只接受正式版本；測試版（帶有 -b、-a 等字尾）不使用。
var versionRE = regexp.MustCompile(`^v(\d{1,5})\.(\d{1,5})\.(\d{1,5})$`)

// newer 判斷版本 a 是否比 b 新。b 不是正式版本時一律視為較舊。
func newer(a, b string) bool {
	x, y := versionRE.FindStringSubmatch(a), versionRE.FindStringSubmatch(b)
	if x == nil {
		return false
	}
	if y == nil {
		return true
	}
	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

// archiveName 是這台主機適用的檔名。
func archiveName() string {
	arch := runtime.GOARCH
	if arch == "arm" {
		arch = "armv7"
	}
	return "AdGuardHome_linux_" + arch + ".tar.gz"
}

// fetch 下載一個檔案，超過上限時視為失敗。
func fetch(ctx context.Context, c *http.Client, url string, limit int64) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("回應 %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("檔案過大")
	}
	return b, err
}

// checksum 從 checksums.txt 取出指定檔案的 SHA-256。
func checksum(text []byte, name string) (string, error) {
	s := bufio.NewScanner(bytes.NewReader(text))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 2 && path.Base(strings.TrimPrefix(f[1], "*")) == name {
			if b, err := hex.DecodeString(f[0]); err == nil && len(b) == sha256.Size {
				return strings.ToLower(f[0]), nil
			}
		}
	}
	return "", errors.New("雜湊清單沒有 " + name)
}

// latest 依序詢問各下載點；第一個有回應的結果就採用。
func latest(ctx context.Context, c *http.Client, ss []source) (string, error) {
	var errs []error
	for _, s := range ss {
		one, cancel := context.WithTimeout(ctx, 30*time.Second)
		v, err := s.latest(one, c)
		cancel()
		if err == nil {
			return v, nil
		}
		errs = append(errs, fmt.Errorf("%s：%w", s.name, err))
	}
	return "", errors.Join(errs...)
}

// download 取得指定版本的壓縮檔並核對雜湊值。
//
// 雜湊清單和檔案來自同一處時，只能防止下載損壞；因此會盡量再和其他下載點的清單比對，內容不一致就拒絕使用。
func download(ctx context.Context, c *http.Client, ss []source, version string) ([]byte, error) {
	name := archiveName()
	sums := map[string]string{} // 下載點 → 雜湊值
	var errs []error
	for _, s := range ss {
		one, cancel := context.WithTimeout(ctx, 30*time.Second)
		b, err := fetch(one, c, s.base(version)+"/checksums.txt", maxText)
		if err == nil && s.base(version) == s.base("") { // 只提供最新版的下載點，要先確認是同一版
			var v string
			if v, err = s.latest(one, c); err == nil && v != version {
				err = fmt.Errorf("目前提供 %s，不是 %s", v, version)
			}
		}
		cancel()
		var sum string
		if err == nil {
			sum, err = checksum(b, name)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s：%w", s.name, err))
			continue
		}
		sums[s.name] = sum
	}
	want := ""
	for _, sum := range sums {
		if want != "" && sum != want {
			return nil, errors.New("不同下載點的雜湊值不一致，為了安全不使用這個版本")
		}
		want = sum
	}
	for _, s := range ss {
		if sums[s.name] == "" {
			continue
		}
		one, cancel := context.WithTimeout(ctx, 10*time.Minute)
		b, err := fetch(one, c, s.base(version)+"/"+name, maxArchive)
		cancel()
		if err == nil {
			if got := sha256.Sum256(b); hex.EncodeToString(got[:]) == want {
				return b, nil
			}
			err = errors.New("檔案的雜湊值不符")
		}
		errs = append(errs, fmt.Errorf("%s：%w", s.name, err))
	}
	return nil, errors.Join(errs...)
}

// extract 從壓縮檔取出執行檔，寫入 dir/AdGuardHome。壓縮檔內的其他路徑一律忽略，不會寫到別處。
func extract(archive []byte, dir string) error {
	z, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return errors.New("壓縮檔內沒有 AdGuard Home 執行檔")
		}
		if err != nil {
			return err
		}
		if path.Clean(h.Name) != "AdGuardHome/AdGuardHome" || h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > maxBinary {
			return errors.New("執行檔過大")
		}
		f, err := os.OpenFile(filepath.Join(dir, binName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, t)
		return errors.Join(err, f.Sync(), f.Close())
	}
}
