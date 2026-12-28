// 在資料中尋找一組 4 位元組的鍵值，回報出現的位置。只用 OpenCL 1.2 的功能，各家顯示卡都能編譯。
// 每個工作單元負責 4 個起點：讀取自己與下一個整數，再以位移組出 4 種對齊方式。
__kernel void scan(__global const uint *restrict data,
                   __constant uint *restrict bloom, // 第一層：鍵值雜湊對應的位元
                   __global const uint *restrict table, // 第二層：開放定址的雜湊表，0 為空格
                   const uint table_mask,
                   __global volatile uint *restrict count,
                   __global uint *restrict out,
                   const uint capacity)
{
    const uint i = (uint)get_global_id(0);
    const uint a = data[i], b = data[i + 1];
    for (uint j = 0; j < 4; j++) {
        const uint w = (j ? (a >> (8 * j)) | (b << (32 - 8 * j)) : a) | 0x20202020u;
        const uint h = w * 0x9E3779B1u;
        const uint bit = h >> (32 - BLOOM_BITS);
        if (!((bloom[bit >> 5] >> (bit & 31)) & 1u)) continue;
        for (uint t = (h >> 7) & table_mask; table[t]; t = (t + 1) & table_mask) {
            if (table[t] != w) continue;
            const uint n = atomic_inc(count);
            if (n < capacity) out[n] = i * 4 + j;
            break;
        }
    }
}
