// Package accel 在大量資料中同時搜尋許多字串，有可用的 GPU 時交給 GPU，否則使用 CPU。
//
// 安全原則：顯示卡驅動是龐大的外部程式，因此絕不載入主程式，而是由獨立、沒有特權的
// scrubd-gpu 服務執行。它回報的每個位置都會由 CPU 重新比對，錯誤或惡意的結果無法製造假的命中；
// 每次搜尋也會埋入一個隨機的檢查點，GPU 沒有找到它就視為故障，改由 CPU 重做。
package accel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

const (
	// MinPattern 是字串的最短長度；太短的字串到處都會出現，沒有意義。
	MinPattern = 4
	// MaxPattern 是字串的最長長度。
	MaxPattern = 256
	// MaxPatterns 是一次最多搜尋的字串數。
	MaxPatterns = 50_000

	// BloomBits 是第一層過濾表的位元數（以 2 為底的對數）；16 KB 可完整放進 CPU 與 GPU 的快取。
	BloomBits = 17
	hashMul   = 0x9E3779B1
	foldMask  = 0x20202020
)

// Pattern 是一個要搜尋的字串。
type Pattern struct {
	Bytes  []byte
	NoCase bool // 英文字母不分大小寫
}

// Hit 是一個命中：第 Pattern 個字串出現在 Offset。
type Hit struct {
	Offset  int
	Pattern int
}

// ref 指出某個鍵值屬於哪個字串，以及鍵值在字串中的位置。
type ref struct{ pattern, shift int }

// Set 是編譯好的一組字串，可以重複使用，也可以同時用於多個搜尋。
type Set struct {
	patterns []Pattern
	refs     map[uint32][]ref
	keys     []uint32
	bloom    []uint32
}

// Compile 檢查並編譯一組字串。每個字串取最少見的 4 個位元組當作鍵值，先找鍵值再比對全文。
func Compile(ps []Pattern) (*Set, error) {
	if len(ps) == 0 || len(ps) > MaxPatterns {
		return nil, fmt.Errorf("字串數量必須介於 1 與 %d", MaxPatterns)
	}
	s := &Set{refs: map[uint32][]ref{}}
	for i, p := range ps {
		if len(p.Bytes) < MinPattern || len(p.Bytes) > MaxPattern {
			return nil, fmt.Errorf("第 %d 個字串的長度必須介於 %d 與 %d 個位元組", i+1, MinPattern, MaxPattern)
		}
		p.Bytes = slices.Clone(p.Bytes)
		if p.NoCase {
			lower(p.Bytes)
		}
		s.patterns = append(s.patterns, p)
		at := rarest(p.Bytes)
		k := Key(p.Bytes[at:])
		if s.refs[k] == nil {
			s.keys = append(s.keys, k)
		}
		s.refs[k] = append(s.refs[k], ref{i, at})
	}
	s.bloom = Bloom(s.keys)
	return s, nil
}

// Key 取出 b 開頭 4 個位元組並抹去大小寫差異。抹去的方式很粗略，只會多出候選，不會漏掉。
func Key(b []byte) uint32 { return binary.LittleEndian.Uint32(b) | foldMask }

// Bloom 建立第一層過濾表：鍵值對應的位元為 1，其餘為 0。
func Bloom(keys []uint32) []uint32 {
	t := make([]uint32, 1<<(BloomBits-5))
	for _, k := range keys {
		h := k * hashMul >> (32 - BloomBits)
		t[h>>5] |= 1 << (h & 31)
	}
	return t
}

// Table 建立第二層的雜湊表，供 GPU 確認鍵值；長度是 2 的次方，空格為 0（鍵值不可能是 0）。
func Table(keys []uint32) []uint32 {
	n := 16
	for n < len(keys)*2 {
		n *= 2
	}
	t := make([]uint32, n)
	for _, k := range keys {
		i := int(k*hashMul>>7) & (n - 1)
		for t[i] != 0 && t[i] != k {
			i = (i + 1) & (n - 1)
		}
		t[i] = k
	}
	return t
}

// rarest 選出字串中最少見的 4 個位元組的位置，減少需要全文比對的次數。
func rarest(b []byte) int {
	best, score := 0, -1
	for i := 0; i+MinPattern <= len(b); i++ {
		n := 0
		for j, c := range b[i : i+MinPattern] {
			if !bytes.Contains(b[i:i+j], []byte{c}) {
				n += 2
			}
			switch {
			case c == 0, c == 0xff, c == ' ':
				n -= 2
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '/', c == '.':
			default:
				n++
			}
		}
		if n > score {
			best, score = i, n
		}
	}
	return best
}

// lower 把英文大寫字母就地轉成小寫。
func lower(b []byte) {
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
}

// verify 完整比對鍵值出現在 at 的所有字串，命中的加到 out。at 不需要事先檢查。
func (s *Set) verify(data []byte, at int, out []Hit) []Hit {
	if at < 0 || at > len(data)-MinPattern {
		return out
	}
	for _, r := range s.refs[Key(data[at:])] {
		p, from := &s.patterns[r.pattern], at-r.shift
		if from < 0 || from+len(p.Bytes) > len(data) {
			continue
		}
		if got := data[from : from+len(p.Bytes)]; bytes.Equal(got, p.Bytes) || p.NoCase && equalFold(got, p.Bytes) {
			out = append(out, Hit{from, r.pattern})
		}
	}
	return out
}

// equalFold 比對內容，忽略英文大小寫；want 必須已是小寫。
func equalFold(got, want []byte) bool {
	for i, c := range got {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != want[i] {
			return false
		}
	}
	return true
}

// MaxHits 是單一區塊最多保留的命中數，避免過於常見的字串耗盡記憶體。
const MaxHits = 2_000_000

// ErrTooMany 代表命中數過多。
var ErrTooMany = errors.New("命中數過多，請使用較長或較少見的字串")
