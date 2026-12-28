package vulnscan

import (
	"errors"
	"strconv"
	"strings"
)

// SNMP 查詢的項目。前三項是標準資訊，其餘是各廠牌存放系統版本的位置。
const (
	oidDescr = "1.3.6.1.2.1.1.1.0"
	oidName  = "1.3.6.1.2.1.1.5.0"
	oidROS   = "1.3.6.1.4.1.14988.1.1.4.4.0"   // MikroTik：RouterOS 版本
	oidForti = "1.3.6.1.4.1.12356.101.4.1.1.0" // Fortinet：FortiOS 版本
	oidPalo  = "1.3.6.1.4.1.25461.2.1.2.1.1.0" // Palo Alto：PAN-OS 版本
	oidDSM   = "1.3.6.1.4.1.6574.1.5.3.0"      // Synology：DSM 版本
)

var errBER = errors.New("SNMP 回應格式錯誤")

// tlv 組出一段 BER 資料。
func tlv(tag byte, body []byte) []byte {
	n := len(body)
	switch {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, body...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, body...)
	}
	return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, body...)
}

// encodeOID 把 1.3.6 形式的編號轉成 BER 內容。
func encodeOID(s string) []byte {
	var out []byte
	parts := strings.Split(s, ".")
	for i, p := range parts {
		n, _ := strconv.Atoi(p)
		switch i {
		case 0:
			out = append(out, byte(n*40))
			continue
		case 1:
			out[0] += byte(n)
			continue
		}
		var b []byte
		for b = []byte{byte(n & 0x7f)}; n > 0x7f; {
			n >>= 7
			b = append([]byte{byte(n&0x7f) | 0x80}, b...)
		}
		out = append(out, b...)
	}
	return out
}

// snmpGet 組出 SNMP v2c 的讀取要求。v2c 對不存在的項目會個別回報，因此可以一次查詢所有廠牌。
func snmpGet(community string, id uint16, oids ...string) []byte {
	var binds []byte
	for _, o := range oids {
		binds = append(binds, tlv(0x30, append(tlv(6, encodeOID(o)), 5, 0))...)
	}
	pdu := append(tlv(2, []byte{byte(id >> 8), byte(id)}), 2, 1, 0, 2, 1, 0) // 編號在 256 與 32767 之間，剛好兩個位元組
	pdu = append(pdu, tlv(0x30, binds)...)
	msg := append([]byte{2, 1, 1}, tlv(4, []byte(community))...)
	return tlv(0x30, append(msg, tlv(0xa0, pdu)...))
}

// next 取出下一段 BER 資料。
func next(b []byte) (tag byte, body, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errBER
	}
	tag, n, b := b[0], int(b[1]), b[2:]
	if n >= 0x80 {
		k := n & 0x7f
		if k < 1 || k > 2 || len(b) < k {
			return 0, nil, nil, errBER
		}
		n = 0
		for _, x := range b[:k] {
			n = n<<8 | int(x)
		}
		b = b[k:]
	}
	if n > len(b) {
		return 0, nil, nil, errBER
	}
	return tag, b[:n], b[n:], nil
}

// want 取出下一段資料並確認類型。
func want(b []byte, tag byte) (body, rest []byte, err error) {
	t, body, rest, err := next(b)
	if err == nil && t != tag {
		err = errBER
	}
	return body, rest, err
}

// parseSNMP 解析回應，回傳文字類型的值，順序與查詢相同；沒有值的項目為空字串。
func parseSNMP(b []byte, id uint16, count int) ([]string, error) {
	msg, _, err := want(b, 0x30)
	if err != nil {
		return nil, err
	}
	for _, t := range []byte{2, 4} { // 版本與社群名稱
		if _, msg, err = want(msg, t); err != nil {
			return nil, err
		}
	}
	pdu, _, err := want(msg, 0xa2)
	if err != nil {
		return nil, err
	}
	for i := range 3 { // 編號、錯誤代碼、錯誤位置
		var v []byte
		if v, pdu, err = want(pdu, 2); err != nil {
			return nil, err
		}
		if i == 0 && (len(v) < 2 || v[len(v)-2] != byte(id>>8) || v[len(v)-1] != byte(id)) {
			return nil, errors.New("SNMP 回應的編號不符")
		}
	}
	binds, _, err := want(pdu, 0x30)
	if err != nil {
		return nil, err
	}
	out := make([]string, count)
	for i := 0; i < count && len(binds) > 0; i++ {
		var one []byte
		if one, binds, err = want(binds, 0x30); err != nil {
			return nil, err
		}
		if _, one, err = want(one, 6); err != nil {
			return nil, err
		}
		t, v, _, err := next(one)
		if err != nil {
			return nil, err
		}
		if t == 4 {
			out[i] = clean(string(v), 400)
		}
	}
	return out, nil
}
