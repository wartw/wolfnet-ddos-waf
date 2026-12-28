package accel

import (
	"context"
	"encoding/binary"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
)

// chunk 是 CPU 搜尋時每次領取的工作量。
const chunk = 256 << 10

// cpuWorkers 是 CPU 搜尋使用的執行緒數；只用一半的核心，其餘留給清洗與轉發。
func cpuWorkers() int { return max(1, runtime.GOMAXPROCS(0)/2) }

// scanCPU 用 CPU 搜尋 data，結果依位置排序。
func (s *Set) scanCPU(ctx context.Context, data []byte) ([]Hit, error) {
	var next, total atomic.Int64
	n := cpuWorkers()
	parts := make([][]Hit, n)
	var wg sync.WaitGroup
	for w := range n {
		wg.Go(func() {
			var out []Hit
			for ctx.Err() == nil && total.Load() <= MaxHits {
				from := int(next.Add(chunk)) - chunk
				if from >= len(data) {
					break
				}
				before := len(out)
				out = s.scanRange(data, from, min(from+chunk, len(data)), out)
				total.Add(int64(len(out) - before))
			}
			parts[w] = out
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if total.Load() > MaxHits {
		return nil, ErrTooMany
	}
	return sorted(slices.Concat(parts...)), nil
}

// scanRange 搜尋鍵值起點落在 [from, to) 的命中；字串本身可以超出這個範圍。
func (s *Set) scanRange(data []byte, from, to int, out []Hit) []Hit {
	bloom := (*[1 << (BloomBits - 5)]uint32)(s.bloom)
	to = min(to, len(data)-MinPattern+1)
	i := from
	// 一次讀 8 個位元組，檢查其中 4 個起點，減少讀取記憶體的次數。
	for ; i+4 <= to && i+8 <= len(data); i += 4 {
		w := binary.LittleEndian.Uint64(data[i:]) | foldMask<<32 | foldMask
		for j := range 4 {
			h := uint32(w>>(8*j)) * hashMul >> (32 - BloomBits)
			if bloom[h>>5]>>(h&31)&1 != 0 {
				out = s.verify(data, i+j, out)
			}
		}
	}
	for ; i < to; i++ {
		out = s.verify(data, i, out)
	}
	return out
}

// sorted 依位置與字串編號排序，並去除重複。
func sorted(hits []Hit) []Hit {
	slices.SortFunc(hits, func(a, b Hit) int {
		if a.Offset != b.Offset {
			return a.Offset - b.Offset
		}
		return a.Pattern - b.Pattern
	})
	return slices.Compact(hits)
}
