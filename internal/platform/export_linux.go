//go:build linux

package platform

// Counter 是一個具名計數器的累計值，供使用獨立規則表的模組讀取。
type Counter struct{ Packets, Bytes uint64 }

// Counters 讀取一張 inet 規則表的所有具名計數器；成本與名單大小無關。
func Counters(table string) (map[string]Counter, error) {
	raw, err := readCounters(table)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Counter, len(raw))
	for k, v := range raw {
		out[k] = Counter{v.packets, v.bytes}
	}
	return out, nil
}
