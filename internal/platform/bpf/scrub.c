// 清洗引擎的 XDP 層：在網卡驅動收到封包的當下就丟棄攻擊流量，不必經過 Linux 網路堆疊。
//
// 原則：
//  - 只處理「一定要丟」的封包：封鎖名單、動態名單，以及單一來源超量的 SYN。
//  - 看不懂的封包一律放行，交給後面的 nftables 判斷；nftables 永遠保有完整規則。
//  - 不修改封包內容，也不讀取傳輸層標頭以外的資料。
//
// 修改後執行 go generate ./internal/platform 重新編譯，並把產生的 scrub.o 一起提交。

#include <linux/bpf.h>
#include <linux/types.h>

// 以下是 libbpf 標頭中會用到的極少部分，直接寫在這裡，編譯時就不需要另外安裝套件。
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name
#define inline_fn static __attribute__((always_inline))
#define be16(x) ((__u16)__builtin_bswap16(x)) // 只編譯小端序版本，支援的 CPU 都是小端序

static void *(*const map_lookup)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*const map_update)(void *map, const void *key, const void *value, __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static __u64 (*const now_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;

#define SECOND 1000000000ULL

// 由使用者空間在載入前填入。
const volatile __u8 dry_run = 0;     // 觀察模式：只掛載，不丟棄
const volatile __u8 sampling = 0;    // 是否留樣
const volatile __u64 syn_limit = 0;  // 單一來源每秒 SYN 上限；0 為不檢查

// 網段比對的鍵：前面是遮罩長度，後面是網路位元組序的位址。
struct net4 { __u32 bits; __u32 addr; };
struct net6 { __u32 bits; __u8 addr[16]; };

// count 是封包數與位元組數。
struct count { __u64 packets, bytes; };

// window 是一秒為單位的計數窗格。
struct window { __u64 start, n; };

// 單一位址用雜湊表，成本固定；網段才用前綴樹。封鎖的值是到期時間，程式卡住時仍會自動解除。
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, __u32); __type(value, __u64); } block4 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct net4); __type(value, __u64); } block4_net SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct net6); __type(value, __u64); } block6_net SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, __u32); __type(value, __u8); } feed4 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct net4); __type(value, __u8); } feed4_net SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct net6); __type(value, __u8); } feed6_net SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct net4); __type(value, __u8); } allow4_net SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 1); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct net6); __type(value, __u8); } allow6_net SEC(".maps");

// 每個來源的 SYN 計數；表滿時淘汰最久沒出現的來源，偽造來源的洪水不會耗盡記憶體。IPv6 以 /64 為一個來源。
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 131072); __type(key, __u32); __type(value, struct window); } syn4 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 131072); __type(key, __u64); __type(value, struct window); } syn6 SEC(".maps");
// 超量來源與累計超出的封包數，供使用者空間判定是否封鎖。
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384); __type(key, __u32); __type(value, __u64); } over4 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384); __type(key, __u64); __type(value, __u64); } over6 SEC(".maps");

// 各原因的丟棄量，每顆 CPU 各自累計，不互相爭搶。
enum { REASON_BLOCK, REASON_FEED, REASON_SYN, REASONS };
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, REASONS); __type(key, __u32); __type(value, struct count); } drops SEC(".maps");
// 留樣額度。
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct window); } sample_quota SEC(".maps");

#define SAMPLES_PER_CPU 20 // 每顆 CPU 每秒交給 nftables 留樣的封包數

// packet_len 取得從 IP 標頭起算的封包長度，與 nftables 的計算方式相同。
// 標頭宣稱的長度可以造假，因此以實際內容的大致長度當上限，攻擊者最多只能讓統計多算一倍。
//
// 這裡和其他地方都只用固定位移讀取封包，也不相減指標，讓新舊核心的檢查程式都能接受。
inline_fn __u32 packet_len(void *ip, void *end, __u32 claimed) {
	__u32 most = 65535;
	if (ip + 64 > end) most = 64;
	else if (ip + 128 > end) most = 128;
	else if (ip + 256 > end) most = 256;
	else if (ip + 512 > end) most = 512;
	else if (ip + 1024 > end) most = 1024;
	else if (ip + 2048 > end) most = 2048;
	return claimed < most ? claimed : most;
}

// drop 計入丟棄量並丟棄。
inline_fn int drop(__u32 len, __u32 reason) {
	struct count *c = map_lookup(&drops, &reason);
	if (c) {
		c->packets++;
		c->bytes += len;
	}
	return XDP_DROP;
}

// drop_listed 丟棄名單內的封包。每秒留少量給 nftables：它有相同的名單，會留樣後丟棄並計數。
inline_fn int drop_listed(__u32 len, __u32 reason) {
	if (sampling) {
		__u32 zero = 0;
		struct window *w = map_lookup(&sample_quota, &zero);
		if (w) {
			__u64 now = now_ns();
			if (now - w->start >= SECOND) {
				w->start = now;
				w->n = 0;
			}
			if (w->n < SAMPLES_PER_CPU) {
				w->n++;
				return XDP_PASS;
			}
		}
	}
	return drop(len, reason);
}

// syn_over 累計一個來源的 SYN，回報是否超過上限。多顆 CPU 同時更新時可能少算幾個，不影響判定。
inline_fn int syn_over(void *seen, const void *src) {
	__u64 now = now_ns();
	struct window *w = map_lookup(seen, src);
	if (!w) {
		struct window fresh = {now, 1};
		map_update(seen, src, &fresh, BPF_ANY);
		return 0;
	}
	if (now - w->start >= SECOND) {
		w->start = now;
		w->n = 1;
		return 0;
	}
	__sync_fetch_and_add(&w->n, 1);
	return w->n > syn_limit;
}

// drop_syn 記下超量的來源並丟棄。
inline_fn int drop_syn(__u32 len, void *over, const void *src) {
	__u64 one = 1, *n = map_lookup(over, src);
	if (n)
		__sync_fetch_and_add(n, 1);
	else
		map_update(over, src, &one, BPF_ANY);
	return drop(len, REASON_SYN);
}

// is_syn 判斷是否為要求建立連線的封包：SYN 已設定，且沒有 FIN、RST、ACK。
inline_fn int is_syn(void *tcp, void *end) {
	__u8 *p = tcp;
	return (void *)(p + 14) <= end && (p[13] & 0x17) == 0x02;
}

// handle4 處理 IPv4 封包。允許名單只在準備丟棄時才查，正常流量不必付出這個成本。
inline_fn int handle4(void *ip, void *end) {
	__u8 *p = ip;
	if ((void *)(p + 20) > end || (p[0] >> 4) != 4)
		return XDP_PASS;
	__u32 src = *(__u32 *)(p + 12), len = packet_len(ip, end, be16(*(__u16 *)(p + 2)));
	struct net4 key = {32, src};
	__u64 *until = map_lookup(&block4, &src);
	if (!until)
		until = map_lookup(&block4_net, &key);
	if (until && now_ns() < *until)
		return map_lookup(&allow4_net, &key) ? XDP_PASS : drop_listed(len, REASON_BLOCK);
	if (map_lookup(&feed4, &src) || map_lookup(&feed4_net, &key))
		return map_lookup(&allow4_net, &key) ? XDP_PASS : drop_listed(len, REASON_FEED);
	// 後續分段沒有 TCP 標頭，不能拿來判斷。帶有 IP 選項的封包極少見，交給 nftables 計數。
	if (!syn_limit || p[9] != 6 || p[0] != 0x45 || (*(__u16 *)(p + 6) & be16(0x1fff)))
		return XDP_PASS;
	if (!is_syn(p + 20, end) || !syn_over(&syn4, &src) || map_lookup(&allow4_net, &key))
		return XDP_PASS;
	return drop_syn(len, &over4, &src);
}

// handle6 處理 IPv6 封包。帶有擴充標頭的 SYN 不在這裡計數，由 nftables 處理。
inline_fn int handle6(void *ip, void *end) {
	__u8 *p = ip;
	if ((void *)(p + 40) > end || (p[0] >> 4) != 6)
		return XDP_PASS;
	__u32 len = packet_len(ip, end, 40 + (__u32)be16(*(__u16 *)(p + 4)));
	struct net6 key = {.bits = 128};
	__builtin_memcpy(key.addr, p + 8, 16);
	__u64 *until = map_lookup(&block6_net, &key);
	if (until && now_ns() < *until)
		return map_lookup(&allow6_net, &key) ? XDP_PASS : drop_listed(len, REASON_BLOCK);
	if (map_lookup(&feed6_net, &key))
		return map_lookup(&allow6_net, &key) ? XDP_PASS : drop_listed(len, REASON_FEED);
	if (!syn_limit || p[6] != 6 || !is_syn(p + 40, end))
		return XDP_PASS;
	__u64 src;
	__builtin_memcpy(&src, p + 8, 8);
	if (!syn_over(&syn6, &src) || map_lookup(&allow6_net, &key))
		return XDP_PASS;
	return drop_syn(len, &over6, &src);
}

// pppoe 解開 PPPoE 連線封包；撥號上網時，IP 封包會再包一層 PPPoE 與 PPP 標頭。控制封包與看不懂的內容一律放行。
inline_fn int pppoe(void *p, void *end) {
	__u8 *h = p;
	if ((void *)(h + 8) > end || h[0] != 0x11 || h[1] != 0)
		return XDP_PASS;
	__u16 proto = *(__u16 *)(h + 6);
	if (proto == be16(0x0021))
		return handle4(p + 8, end);
	if (proto == be16(0x0057))
		return handle6(p + 8, end);
	return XDP_PASS;
}

// scrub_xdp_ip 是沒有乙太網路標頭的介面（例如 ppp0、WireGuard、tun）的進入點，封包直接從 IP 標頭開始。
SEC("xdp")
int scrub_xdp_ip(struct xdp_md *ctx) {
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if (dry_run || data + 1 > end)
		return XDP_PASS;
	__u8 version = *(__u8 *)data >> 4;
	if (version == 4)
		return handle4(data, end);
	if (version == 6)
		return handle6(data, end);
	return XDP_PASS;
}

// scrub_xdp 是乙太網路介面的進入點：解開乙太網路標頭與最多兩層 VLAN，再依 IP 版本處理。
SEC("xdp")
int scrub_xdp(struct xdp_md *ctx) {
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if (dry_run || data + 14 > end)
		return XDP_PASS;
	__u16 type = *(__u16 *)(data + 12);
	void *next = data + 14;
	for (int i = 0; i < 2; i++) {
		if (type != be16(0x8100) && type != be16(0x88a8))
			break;
		if (next + 4 > end)
			return XDP_PASS;
		type = *(__u16 *)(next + 2);
		next += 4;
	}
	if (type == be16(0x0800))
		return handle4(next, end);
	if (type == be16(0x86dd))
		return handle6(next, end);
	if (type == be16(0x8864))
		return pppoe(next, end);
	return XDP_PASS;
}

// 只使用不限授權的輔助函式，因此不需要宣告為 GPL。
char _license[] SEC("license") = "Proprietary";
