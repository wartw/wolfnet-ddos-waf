package webfilter

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"scrubd/internal/policy"
)

// 運算題使用 scrypt，每次嘗試都要用到 1 MB 記憶體。一般的 SHA-256 運算題，
// 專用程式比瀏覽器快上百倍，等於只罰到真人；scrypt 在瀏覽器與專用程式的速度相近，
// 顯示卡也受限於記憶體，機器人因此沒有便宜的算法。這些數字必須與 bot/bot.js 相同。
const (
	powN     = 1024 // scrypt 的 N，每次嘗試使用 128*N*r = 1 MB
	powR     = 8
	powParts = 2 // 一題分成幾個小題；分開可減少運氣造成的時間差異
	// stampWork 是交卷前要另外完成的 SHA-256 次數。伺服器先用一次 SHA-256 檢查它，
	// 不合格就不必計算 scrypt，攻擊者因此無法用亂填的答案耗盡伺服器的處理器。
	stampWork = 1 << 15

	challengeTTL = 10 * time.Minute // 題目的有效時間；舊手機可能需要較久
)

// powLevels 是各難度平均需要的 scrypt 次數。每次在電腦的瀏覽器約 2 到 3 毫秒，且會用多個核心同時計算。
var powLevels = map[int]int{1: 200, 2: 600, 3: 2000}

// maxWork 是加重之後的上限，避免正常訪客因為共用位址而永遠算不完。
const maxWork = 16000

// challenge 是一道題目。內容簽章後交給瀏覽器保管，伺服器不必記住，大量索取題目不會佔用記憶體。
type challenge struct {
	ID     string `json:"i"`
	Host   string `json:"h"`
	Source string `json:"s"`
	Agent  string `json:"a"` // 瀏覽器名稱的雜湊
	Work   int    `json:"w"`
	Click  bool   `json:"c"` // 是否需要訪客按下按鈕
	Expire int64  `json:"e"`
}

// answer 是瀏覽器交回的答案。
type answer struct {
	Token  string           `json:"token"`
	Nonces [powParts]uint32 `json:"nonces"`
	Stamp  uint32           `json:"stamp"`
	Probe  probe            `json:"probe"`
}

// signer 以伺服器的金鑰簽發題目與通行憑證。
type signer struct{ key []byte }

// openSigner 讀取金鑰，第一次啟動時產生。金鑰會保存，重新啟動後訪客不必重新驗證。
func openSigner(file string) (signer, error) {
	b, err := os.ReadFile(file)
	if err == nil && len(b) != 32 {
		return signer{}, errors.New(file + " 內容損壞，刪除後會自動重新產生")
	}
	if errors.Is(err, fs.ErrNotExist) {
		b = make([]byte, 32)
		rand.Read(b)
		err = policy.WriteFileAtomic(file, b)
	}
	return signer{b}, err
}

// mac 計算簽章；purpose 區分用途，避免題目被拿來冒充通行憑證。
func (s signer) mac(purpose, body string) []byte {
	h := hmac.New(sha256.New, s.key)
	h.Write([]byte(purpose + "\x00" + body))
	return h.Sum(nil)
}

// seal 把內容簽章成一段可以放進網頁與 Cookie 的文字。
func (s signer) seal(purpose string, v any) string {
	b, _ := json.Marshal(v) // 只用於本套件的簡單結構，不會失敗
	body := base64.RawURLEncoding.EncodeToString(b)
	return body + "." + base64.RawURLEncoding.EncodeToString(s.mac(purpose, body))
}

// open 驗證簽章並取出內容；任何不符都回傳 false。
func (s signer) open(purpose, token string, v any) bool {
	body, sig, ok := strings.Cut(token, ".")
	if !ok || len(token) > 1024 {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, s.mac(purpose, body)) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	return err == nil && json.Unmarshal(b, v) == nil
}

// below 判斷雜湊是否達到平均嘗試 work 次才會出現一次的門檻。
func below(sum []byte, work int) bool {
	return binary.BigEndian.Uint32(sum) < uint32(min(math.MaxUint32, (1<<32)/uint64(max(1, work))))
}

// powSeed 是由題目算出的起點，每道題目都不同，答案因此無法預先計算或共用。
func powSeed(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:16])
}

// checkStamp 檢查交卷前的 SHA-256 工作，只需要一次雜湊。
func (a *answer) checkStamp(seed string) bool {
	s := "stamp:" + seed
	for _, n := range a.Nonces {
		s += ":" + strconv.FormatUint(uint64(n), 10)
	}
	h := sha256.Sum256([]byte(s + ":" + strconv.FormatUint(uint64(a.Stamp), 10)))
	return below(h[:], stampWork)
}

// checkWork 重算每個小題；第一個錯誤就停止。每個小題約 2.5 毫秒，呼叫前必須先限制同時數量。
func (a *answer) checkWork(seed string, work int) bool {
	for i, n := range a.Nonces {
		k, err := scrypt.Key([]byte(seed+":"+strconv.Itoa(i)+":"+strconv.FormatUint(uint64(n), 10)), []byte(seed), powN, powR, 1, 32)
		if err != nil || !below(k, work/powParts) {
			return false
		}
	}
	return true
}
