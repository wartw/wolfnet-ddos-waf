#!/usr/bin/env bash
# 把 dist/ 與原始碼打包成 scrubd-<版本>.tar.gz，供不使用 DEB 的發行版以 install.sh 安裝。輸出到 out/。
set -Eeuo pipefail

readonly VERSION=${1:?用法：tarball.sh <版本>}
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
mkdir -p out
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT

git archive --prefix=scrubd/ HEAD | tar -x -C "$WORK"
cp -r dist "$WORK/scrubd/dist"
# 安裝腳本放在最上層，解開後就能看到。
mv "$WORK/scrubd/deploy/install.sh" "$WORK/scrubd/install.sh"
tar -C "$WORK" --owner=0 --group=0 --numeric-owner -czf "out/scrubd-$VERSION.tar.gz" scrubd
