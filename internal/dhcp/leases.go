package dhcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"scrubd/internal/policy"
)

// Lease 是一筆發放紀錄。到期後仍會保留，讓同一台裝置盡量拿回原本的 IP。
type Lease struct {
	Interface string     `json:"interface"`
	MAC       hwAddr     `json:"mac"`
	IP        netip.Addr `json:"ip"`
	Name      string     `json:"name"` // 裝置自報，僅供參考
	First     time.Time  `json:"first"`
	Last      time.Time  `json:"last"`
	Expires   time.Time  `json:"expires"`
}

// leaseLine 是檔案中的一行；Gone 代表這筆紀錄已刪除。
type leaseLine struct {
	Lease
	Gone bool `json:"gone,omitempty"`
}

// leaseKey 以介面區分，同一張網卡接到不同網段時各有自己的紀錄。
type leaseKey struct {
	iface string
	mac   hwAddr
}

// ipKey 是以位址查詢時的鍵。
type ipKey struct {
	iface string
	ip    netip.Addr
}

// leaseDB 保存所有紀錄。每次變更只在檔案結尾加一行，發放位址時不必重寫整份檔案。
type leaseDB struct {
	path string

	mu    sync.Mutex
	byMAC map[leaseKey]Lease
	byIP  map[ipKey]hwAddr
	file  *os.File
	lines int
}

// openLeases 載入紀錄並整理檔案。最後一行可能因為斷電而不完整，略過即可。
func openLeases(path string) (*leaseDB, error) {
	d := &leaseDB{path: path, byMAC: map[leaseKey]Lease{}, byIP: map[ipKey]hwAddr{}}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var l leaseLine
		if json.Unmarshal(sc.Bytes(), &l) != nil || !l.IP.Is4() {
			continue
		}
		d.remove(leaseKey{l.Interface, l.MAC})
		if !l.Gone {
			d.insert(l.Lease)
		}
	}
	return d, d.compact()
}

// remove 從記憶體移除一筆。呼叫者必須持有鎖。
func (d *leaseDB) remove(k leaseKey) {
	if l, ok := d.byMAC[k]; ok {
		delete(d.byMAC, k)
		delete(d.byIP, ipKey{k.iface, l.IP})
	}
}

// insert 加入一筆，並取代同一個位址的舊紀錄。呼叫者必須持有鎖。
func (d *leaseDB) insert(l Lease) {
	k := leaseKey{l.Interface, l.MAC}
	d.remove(k)
	if old, ok := d.byIP[ipKey{l.Interface, l.IP}]; ok {
		d.remove(leaseKey{l.Interface, old})
	}
	d.byMAC[k], d.byIP[ipKey{l.Interface, l.IP}] = l, l.MAC
}

// compact 以目前的內容重寫檔案，去掉過期的歷史。呼叫者必須持有鎖。
func (d *leaseDB) compact() error {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	for _, l := range d.byMAC {
		if err := e.Encode(leaseLine{Lease: l}); err != nil {
			return err
		}
	}
	if err := policy.WriteFileAtomic(d.path, b.Bytes()); err != nil {
		return err
	}
	f, err := os.OpenFile(d.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if d.file != nil {
		d.file.Close()
	}
	d.file, d.lines = f, len(d.byMAC)
	return nil
}

// write 把變更加到檔案結尾；歷史太長時改為整理檔案。呼叫者必須持有鎖。
func (d *leaseDB) write(l leaseLine) error {
	if d.lines > 4*len(d.byMAC)+1000 {
		return d.compact()
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	d.lines++
	_, err = d.file.Write(append(b, '\n'))
	return err
}

// put 新增或更新一筆。記憶體一定會更新；回傳的錯誤只代表檔案寫入失敗。
func (d *leaseDB) put(l Lease) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.insert(l)
	return d.write(leaseLine{Lease: l})
}

// drop 刪除一筆，回傳是否存在。
func (d *leaseDB) drop(iface string, mac hwAddr) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := leaseKey{iface, mac}
	l, ok := d.byMAC[k]
	if !ok {
		return false, nil
	}
	d.remove(k)
	return true, d.write(leaseLine{Lease: l, Gone: true})
}

// find 查詢裝置的紀錄。
func (d *leaseDB) find(iface string, mac hwAddr) (Lease, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l, ok := d.byMAC[leaseKey{iface, mac}]
	return l, ok
}

// holder 查詢位址目前的紀錄屬於誰。
func (d *leaseDB) holder(iface string, ip netip.Addr) (Lease, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	mac, ok := d.byIP[ipKey{iface, ip}]
	return d.byMAC[leaseKey{iface, mac}], ok
}

// list 依介面與位址排序回傳所有紀錄。
func (d *leaseDB) list() []Lease {
	d.mu.Lock()
	out := make([]Lease, 0, len(d.byMAC))
	for _, l := range d.byMAC {
		out = append(out, l)
	}
	d.mu.Unlock()
	slices.SortFunc(out, func(a, b Lease) int {
		if a.Interface != b.Interface {
			if a.Interface < b.Interface {
				return -1
			}
			return 1
		}
		return a.IP.Compare(b.IP)
	})
	return out
}

// close 關閉檔案。
func (d *leaseDB) close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.file.Close()
}
