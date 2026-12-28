package settings

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"scrubd/internal/authn"
	"scrubd/internal/certstore"
	"scrubd/internal/feed"
)

const (
	maxText  = 4096
	maxList  = 5000
	maxItems = 1000
	maxFile  = 1 << 20
)

// Stored 是檔案、密碼與動態碼在介面上的樣子：只說明有沒有設定，不提供內容。
type Stored struct {
	Set  bool   `json:"set"`
	Info string `json:"info,omitempty"` // 憑證的名稱與到期日；機密內容不提供任何說明
}

// input 是介面送來的檔案、密碼或動態碼。全部留空代表不變。
type input struct {
	Text  string `json:"text"`
	Cert  string `json:"cert"`
	Key   string `json:"key"`
	New   bool   `json:"new"`   // 產生新的動態碼密鑰
	Clear bool   `json:"clear"` // 移除
}

// NewTOTP 是剛產生的動態碼，只在儲存成功時顯示一次。
type NewTOTP struct {
	User   string `json:"user"`
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// batch 收集一次修改所需要的內容；確認無誤之前不會寫入任何檔案。
type batch struct {
	dir   string            // 上傳檔案的目錄
	files map[string][]byte // 等待寫入的檔案
	totp  []NewTOTP
}

// add 登記一個等待寫入的檔案並回傳位置。檔名隨機，新舊檔案同時存在，復原時舊檔仍可使用。
func (b *batch) add(ext, content string) string {
	x := make([]byte, 12)
	rand.Read(x)
	p := filepath.Join(b.dir, hex.EncodeToString(x)+ext)
	b.files[p] = []byte(strings.TrimRight(content, "\r\n") + "\n")
	return p
}

// lookup 依位置取出設定值；沒有時為 nil。
func lookup(m map[string]any, key string) any {
	var v any = m
	for part := range strings.SplitSeq(key, ".") {
		x, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = x[part]
	}
	return v
}

// shown 把設定值轉成介面使用的內容。機密只回報是否已設定。
func shown(f Field, v any) any {
	switch f.Type {
	case Duration:
		s, _ := v.(string)
		return tidy(s)
	case Multi, List, Nets, Ifaces:
		out := []string{}
		l, _ := v.([]any)
		for _, x := range l {
			s := fmt.Sprint(x)
			if f.Type == Nets {
				s = plainNet(s)
			}
			out = append(out, s)
		}
		return out
	case Objects:
		out := []map[string]any{}
		l, _ := v.([]any)
		for _, x := range l {
			m, _ := x.(map[string]any)
			o := map[string]any{"_id": fmt.Sprint(m[f.Item[0].Key])}
			for _, i := range f.Item {
				o[i.Key] = shown(i, m[i.Key])
			}
			out = append(out, o)
		}
		return out
	case Cert, File:
		s, _ := v.(string)
		return Stored{s != "", describe(s)}
	case Secret, Password, TOTP:
		s, _ := v.(string)
		return Stored{Set: s != ""}
	case Bool:
		return v == true
	case Int:
		if v == nil {
			return 0
		}
		return v
	}
	if v == nil {
		return ""
	}
	return v
}

// describe 說明憑證檔的名稱與到期日；不是憑證時只回報檔案能否讀取。
func describe(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "檔案無法讀取"
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		return ""
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		return "憑證無法解析"
	}
	name := c.Subject.CommonName
	if len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	return fmt.Sprintf("%s，%s 到期", cmp.Or(name, "未命名"), c.NotAfter.Local().Format("2006-01-02"))
}

// plainNet 把只有一個位址的網段寫成 IP，方便閱讀。
func plainNet(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil && p.IsSingleIP() {
		return p.Addr().String()
	}
	return s
}

// tidy 把時間整理成最短的寫法，例如 10m0s 變成 10m。
func tidy(s string) string {
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	s = d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

// same 判斷兩個值在介面上是否相同。
func same(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// text 檢查一般文字：不接受控制字元，避免混入換行之類看不見的內容。
func text(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errors.New("必須是文字")
	}
	s = strings.TrimSpace(s)
	if len(s) > maxText || strings.ContainsFunc(s, unicode.IsControl) {
		return "", errors.New("內容過長或含有不可見的字元")
	}
	return s, nil
}

// parse 把介面送來的內容轉成設定檔的值。old 是目前設定檔的值，changed 代表內容有改變。
// 位置欄位（憑證、金鑰等）只接受上傳內容，不接受路徑，避免被用來讀取主機上的其他檔案。
func (b *batch) parse(f Field, raw json.RawMessage, old any) (v any, changed bool, err error) {
	switch f.Type {
	case Bool:
		var x bool
		if err := json.Unmarshal(raw, &x); err != nil {
			return nil, false, errors.New("必須是開或關")
		}
		v = x
	case Int:
		var x float64
		if err := json.Unmarshal(raw, &x); err != nil {
			return nil, false, errors.New("必須是數字")
		}
		if x < float64(f.Min) || x > float64(f.Max) {
			return nil, false, fmt.Errorf("必須介於 %d 與 %d", f.Min, f.Max)
		}
		v = x
		if x == math.Trunc(x) {
			v = int64(x)
		}
	case Text:
		if v, err = text(raw); err != nil {
			return nil, false, err
		}
	case Duration:
		s, err := text(raw)
		if err != nil {
			return nil, false, err
		}
		if d, err := time.ParseDuration(s); err != nil || d <= 0 {
			return nil, false, errors.New("必須是大於 0 的時間")
		}
		v = tidy(s)
	case Select:
		s, err := text(raw)
		if err != nil {
			return nil, false, err
		}
		if !f.allows(s) {
			return nil, false, errors.New("沒有這個選項")
		}
		v = s
	case Multi, List, Nets, Ifaces:
		if v, err = b.list(f, raw); err != nil {
			return nil, false, err
		}
	case Objects:
		return b.objects(f, raw, old)
	default:
		return b.stored(f, raw, "")
	}
	if same(shown(f, normal(v)), shown(f, old)) {
		return nil, false, nil
	}
	return v, true, nil
}

// normal 把字串清單轉成與設定檔讀出的內容相同的型別，才能比較。
func normal(v any) any {
	l, ok := v.([]string)
	if !ok {
		return v
	}
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// allows 判斷選項是否存在。
func (f Field) allows(s string) bool {
	return slices.ContainsFunc(f.Options, func(o Option) bool { return o.Value == s })
}

// list 解析清單，去除空白與重複。
func (b *batch) list(f Field, raw json.RawMessage) ([]string, error) {
	var in []string
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("必須是清單")
	}
	if len(in) > maxList {
		return nil, fmt.Errorf("最多 %d 筆", maxList)
	}
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if len(s) > maxText || strings.ContainsFunc(s, unicode.IsControl) {
			return nil, errors.New("內容過長或含有不可見的字元")
		}
		if f.Type == Multi && !f.allows(s) {
			return nil, fmt.Errorf("沒有「%s」這個選項", s)
		}
		if f.Type == Nets {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				a, aerr := netip.ParseAddr(s)
				if aerr != nil || a.Zone() != "" {
					return nil, fmt.Errorf("「%s」不是正確的 IP 或網段", s)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			s = p.Masked().String()
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// objects 解析多筆資料。每筆以 _id（修改前的名稱）對應原本的內容，沒有重新輸入的機密會沿用。
func (b *batch) objects(f Field, raw json.RawMessage, old any) (any, bool, error) {
	var in []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, false, errors.New("必須是清單")
	}
	if len(in) > maxItems {
		return nil, false, fmt.Errorf("最多 %d 筆", maxItems)
	}
	id := f.Item[0]
	before := map[string]map[string]any{}
	olds, _ := old.([]any)
	for _, x := range olds {
		if m, ok := x.(map[string]any); ok {
			before[fmt.Sprint(m[id.Key])] = m
		}
	}
	out, seen, changed := []any{}, map[string]bool{}, len(in) != len(olds)
	for n, row := range in {
		var was string
		if r := row["_id"]; r != nil {
			if err := json.Unmarshal(r, &was); err != nil {
				return nil, false, errors.New("資料編號不正確")
			}
		}
		prev := before[was] // 新增的資料沒有舊內容，讀取 nil 是安全的
		name := ""
		if r := row[id.Key]; r != nil {
			var err error
			if name, err = text(r); err != nil {
				return nil, false, fmt.Errorf("第 %d 筆的%s：%w", n+1, id.Label, err)
			}
		}
		if name == "" || seen[name] {
			return nil, false, fmt.Errorf("第 %d 筆的%s不可空白或重複", n+1, id.Label)
		}
		seen[name] = true
		item := map[string]any{}
		for k, x := range prev { // 沿用所有原本的內容，下面只覆蓋有送來的欄位
			if s, ok := x.(string); ok && s == "" || x == nil || x == false {
				continue // 不把空的欄位寫回設定檔
			}
			item[k] = x
		}
		touched := prev == nil
		for _, i := range f.Item {
			r := row[i.Key]
			if r == nil {
				continue
			}
			var v any
			var ch bool
			var err error
			if i.Type == Password || i.Type == TOTP || i.Type == Secret || i.Type == File {
				v, ch, err = b.stored(i, r, name)
			} else {
				v, ch, err = b.parse(i, r, prev[i.Key])
			}
			if err != nil {
				return nil, false, fmt.Errorf("「%s」的%s：%w", name, i.Label, err)
			}
			if !ch {
				continue
			}
			touched = true
			if v == nil || v == "" || v == false {
				delete(item, i.Key)
			} else {
				item[i.Key] = v
			}
		}
		// 順序也有意義：憑證機構依序嘗試。
		changed = changed || touched || n < len(olds) && fmt.Sprint(olds[n].(map[string]any)[id.Key]) != name
		out = append(out, item)
	}
	if !changed {
		return nil, false, nil
	}
	return out, true, nil
}

// stored 處理檔案、密碼與動態碼。owner 是這筆資料的名稱，用於產生動態碼。
func (b *batch) stored(f Field, raw json.RawMessage, owner string) (any, bool, error) {
	var in input
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return nil, false, errors.New("內容格式不正確")
	}
	if in.Clear {
		return nil, true, nil
	}
	if len(in.Text) > maxFile || len(in.Cert) > maxFile || len(in.Key) > maxFile {
		return nil, false, errors.New("檔案過大")
	}
	switch f.Type {
	case TOTP:
		if !in.New {
			return nil, false, nil
		}
		s := authn.NewTOTPSecret()
		b.totp = append(b.totp, NewTOTP{owner, s, authn.TOTPURI("scrubd", owner, s)})
		return s, true, nil
	case Password:
		if in.Text == "" {
			return nil, false, nil
		}
		h, err := authn.HashPassword(in.Text)
		return h, err == nil, err
	case File, Secret:
		if strings.TrimSpace(in.Text) == "" {
			return nil, false, nil
		}
		if err := checkFile(f.Check, in.Text); err != nil {
			return nil, false, err
		}
		return b.add(".txt", in.Text), true, nil
	}
	return nil, false, errors.New("不支援的欄位")
}

// cert 處理憑證與私鑰，兩者必須相符。
func (b *batch) cert(raw json.RawMessage) (cert, key any, changed bool, err error) {
	var in input
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, nil, false, errors.New("內容格式不正確")
	}
	if in.Clear {
		return nil, nil, true, nil
	}
	if strings.TrimSpace(in.Cert+in.Key) == "" {
		return nil, nil, false, nil
	}
	c, k, err := certstore.Parse(in.Cert, in.Key)
	if err != nil {
		return nil, nil, false, err
	}
	return b.add(".crt", c), b.add(".key", k), true, nil
}

// checkFile 檢查上傳內容，讓錯誤在套用之前就出現。
func checkFile(kind, s string) error {
	switch kind {
	case "ca":
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(s)) {
			return errors.New("沒有可用的憑證，請上傳 PEM 格式")
		}
	case "bundle":
		if _, err := feed.ParseBundle([]byte(s)); err != nil {
			return err
		}
	case "sshkey":
		if _, err := ssh.ParsePrivateKey([]byte(s)); err != nil {
			return errors.New("不是可用的 SSH 私鑰，或私鑰有密碼保護")
		}
	}
	return nil
}

// brief 把設定值寫成稽核與確認畫面使用的文字，不含機密。
func brief(f Field, v any) string {
	switch x := shown(f, normal(v)).(type) {
	case Stored:
		if x.Set {
			return "已設定"
		}
		return "沒有設定"
	case bool:
		if x {
			return "開"
		}
		return "關"
	case []string:
		if f.Type == Multi {
			for i, s := range x {
				for _, o := range f.Options {
					if o.Value == s {
						x[i] = o.Label
					}
				}
			}
		}
		return clip(strings.Join(x, "、"))
	case []map[string]any:
		var names []string
		for _, m := range x {
			names = append(names, fmt.Sprint(m["_id"]))
		}
		return clip(strings.Join(names, "、"))
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		for _, o := range f.Options {
			if o.Value == x {
				return o.Label
			}
		}
		return clip(x)
	default:
		return fmt.Sprint(x)
	}
}

// clip 限制文字長度；空白時明確寫出來。
func clip(s string) string {
	if s == "" {
		return "空白"
	}
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}

// revOf 計算內容的版本編號，用來發現其他人同時修改。
func revOf(b []byte) string {
	x := sha256.Sum256(b)
	return hex.EncodeToString(x[:8])
}
