#!/bin/sh
# 編譯 XDP 程式與測試用的封包產生器，由 go generate 呼叫。需要 clang、llvm-strip 與 Linux 核心標頭（linux-libc-dev）。
# BPF 位元碼與 CPU 種類無關，同一份檔案供 x86 與 ARM 使用。
set -eu
cd "$(dirname "$0")"
build() {
  clang -O2 -g -Wall -Werror -target bpfel -mcpu=v2 -I"/usr/include/$(uname -m)-linux-gnu" -c "$1" -o "$2"
  llvm-strip -g "$2" # 移除除錯資訊，保留載入需要的 BTF
}
build scrub.c scrub.o
build flood.c ../testdata/flood.o
