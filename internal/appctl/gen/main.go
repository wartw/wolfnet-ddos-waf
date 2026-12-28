// gen 由 domain-list-community 的完整資料產生執行檔內附的精簡版，只保留目錄用到的清單。
//
// 用法：go run ./internal/appctl/gen dlc.dat_plain.yml internal/appctl/domains.txt
package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"slices"

	"scrubd/internal/appctl"
)

// main 讀取來源檔、確認所有清單都存在，再依固定順序輸出。
func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "用法：gen 來源檔 輸出檔")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	want := appctl.Lists()
	lists, err := appctl.ParseLists(b, want)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var out bytes.Buffer
	missing := false
	for _, n := range slices.Sorted(maps.Keys(want)) {
		if len(lists[n]) == 0 {
			fmt.Fprintln(os.Stderr, "找不到清單：", n)
			missing = true
		}
		fmt.Fprintf(&out, "- name: %s\n", n)
		for _, r := range lists[n] {
			fmt.Fprintf(&out, "- \"%s\"\n", r)
		}
	}
	if missing {
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], out.Bytes(), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
