// 壓力測試用的封包產生器，只有測試會載入，不會放進執行檔。
//
// 掛在一張虛擬網卡上，把每個封包換成隨機的來源位址與連接埠後轉送到受測的網卡，模擬來源眾多的攻擊。

#include <linux/bpf.h>
#include <linux/types.h>

#define SEC(name) __attribute__((section(name), used))
#define be16(x) ((__u16)__builtin_bswap16(x))
#define be32(x) __builtin_bswap32(x)

static long (*const redirect)(__u32 ifindex, __u64 flags) = (void *)BPF_FUNC_redirect;
static __u32 (*const random)(void) = (void *)BPF_FUNC_get_prandom_u32;

const volatile __u32 ifindex = 0; // 送出的介面
const volatile __u32 base = 0;    // 來源網段的起點
const volatile __u32 mask = 0;    // 來源位址隨機變動的範圍

// flood 填入隨機來源、重算 IP 檢查碼後送出。封包固定為乙太網路加上沒有選項的 IPv4。
SEC("xdp")
int flood(struct xdp_md *ctx) {
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if (data + 14 + 20 + 4 > end)
		return XDP_DROP;
	__u16 *ip = data + 14;
	__u32 r = random();
	*(__u32 *)(ip + 6) = be32(base + (r & mask));
	ip[10] = (__u16)(random() | 4); // 來源連接埠
	ip[5] = 0;
	__u32 sum = 0;
	for (int i = 0; i < 10; i++)
		sum += ip[i];
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	ip[5] = ~sum;
	return redirect(ifindex, 0);
}

char _license[] SEC("license") = "Proprietary";
