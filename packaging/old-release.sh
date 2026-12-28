#!/usr/bin/env bash
# 用第一個公開版本（0.16.0）的原始碼製作壓縮檔 out/scrubd-old.tar.gz，供測試從舊版升級。
set -Eeuo pipefail

readonly COMMIT=213436bdf9dd6d321b7e5000a755d18fa061a7a0b51c1fdbbbb5e90e98dbeb8b VERSION=0.16.0
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT

git cat-file -e "$COMMIT^{commit}" 2>/dev/null || git fetch -q --depth 1 origin "$COMMIT"
git archive --prefix=scrubd/ "$COMMIT" | tar -x -C "$WORK"
# 當時的原始碼還沒有編譯腳本，借用現在的。
mkdir "$WORK/scrubd/packaging"
cp packaging/build-dist.sh packaging/guacd.py "$WORK/scrubd/packaging/"
"$WORK/scrubd/packaging/build-dist.sh" "$VERSION" amd64
rm -r "$WORK/scrubd/packaging" "$WORK"/scrubd/dist/guacd-*
mv "$WORK/scrubd/deploy/install.sh" "$WORK/scrubd/install.sh"
mkdir -p out
tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf out/scrubd-old.tar.gz scrubd
