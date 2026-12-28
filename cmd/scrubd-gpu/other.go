//go:build !(linux && (amd64 || arm64))

// scrubd-gpu 只支援 64 位元的 Linux；其他平台沒有對應的顯示卡驅動。
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "scrubd-gpu 只支援 64 位元的 Linux")
	os.Exit(1)
}
