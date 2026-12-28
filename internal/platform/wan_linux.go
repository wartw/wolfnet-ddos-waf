package platform

import "context"

// LoadNFT 把一段規則當成單一交易套用，供使用獨立規則表的功能呼叫；任何一行有錯就整批不生效。
func LoadNFT(ctx context.Context, script string) error {
	n, err := newNFT()
	if err != nil {
		return err
	}
	return n.load(ctx, script)
}

// CounterPackets 讀取指定規則表內各計數器的封包數。
func CounterPackets(table string) (map[string]uint64, error) {
	cs, err := readCounters(table)
	if err != nil {
		return nil, err
	}
	out := make(map[string]uint64, len(cs))
	for name, c := range cs {
		out[name] = c.packets
	}
	return out, nil
}
