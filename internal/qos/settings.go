// Package qos 依每條對外線路的頻寬與目前的使用人數，自動分配並調整每位使用者的頻寬。
//
// 做法：
//   - 每條線路的總速率略低於使用者填寫的 Mbps，讓排隊發生在本機，延遲才能由本機控制。
//   - 每位使用者（一個內網 IP）有一份保底頻寬；線路有空閒時可以借用，不會被固定上限卡死。
//   - 一部分頻寬不分給任何人，當作冗餘，新加入的使用者與突發流量可以立刻使用。
//   - 線路滿載且延遲升高時自動調降總速率，恢復後再調高。
//
// 線路與 Mbps 由多線路功能（internal/sdwan）管理，本套件只讀取，不另外保存。
package qos

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Settings 是使用者可以調整的 QoS 設定。
type Settings struct {
	Enabled  bool     `json:"enabled"`
	LANs     []string `json:"lans"`      // 內網介面；只管理這些介面與對外線路之間的流量
	Users    int      `json:"users"`     // 預計使用人數；0 代表依實際使用情況估算
	Reserve  int      `json:"reserve"`   // 不預先分配的冗餘比例（百分比）
	UserDown float64  `json:"user_down"` // 每人下載上限（Mbps）；0 代表不另外限制
	UserUp   float64  `json:"user_up"`
	AutoTune bool     `json:"auto_tune"` // 依線路延遲自動調整總速率
}

// 設定值的範圍。
const (
	minReserve = 5
	maxReserve = 50
	maxUsers   = 100_000
	maxLANs    = 32
	maxMbps    = 400_000
)

// Defaults 是第一次使用時的設定：關閉，保留兩成冗餘。
func Defaults() Settings { return Settings{LANs: []string{}, Reserve: 20, AutoTune: true} }

// ifaceRE 限制介面名稱的字元；名稱會寫進 tc 與 nft 的指令。開頭不可為連字號，避免被當成選項。
var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

// Validate 檢查設定內容。
func (s Settings) Validate() error {
	if s.Reserve < minReserve || s.Reserve > maxReserve {
		return fmt.Errorf("冗餘比例必須介於 %d%% 與 %d%%", minReserve, maxReserve)
	}
	if s.Users < 0 || s.Users > maxUsers {
		return fmt.Errorf("使用人數必須介於 0 與 %d", maxUsers)
	}
	for _, v := range []float64{s.UserDown, s.UserUp} {
		// 太小的上限會讓連線無法使用；這個寫法同時排除 NaN。
		if v != 0 && !(v >= 0.5 && v <= maxMbps) {
			return errors.New("每人上限必須至少 0.5 Mbps；不限制時請填 0")
		}
	}
	if len(s.LANs) > maxLANs {
		return fmt.Errorf("內網介面最多 %d 個", maxLANs)
	}
	for i, n := range s.LANs {
		if !ifaceRE.MatchString(n) || n == "lo" || strings.HasPrefix(n, ifbName) {
			return fmt.Errorf("內網介面 %q 不合法", n)
		}
		if slices.Contains(s.LANs[:i], n) {
			return fmt.Errorf("內網介面 %s 重複", n)
		}
	}
	if s.Enabled && len(s.LANs) == 0 {
		return errors.New("請至少選擇一個內網介面")
	}
	return nil
}

// load 讀取設定檔；沒有檔案時使用預設值。內容有問題時回傳預設值（關閉）與說明。
func load(path string) (Settings, error) {
	s := Defaults()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	if err == nil {
		err = s.Validate()
	}
	if err != nil {
		return Defaults(), fmt.Errorf("%s 無法使用，QoS 暫時關閉：%w", path, err)
	}
	return s, nil
}
