#!/usr/bin/env bash
# 編譯所有執行檔到 dist/，並產生 SHA256SUMS。
# 用法：packaging/build-dist.sh <版本> [CPU ...]；CPU 為 amd64、arm64、armv7、386，不填則全部編譯。
set -Eeuo pipefail

readonly VERSION=${1:?用法：build-dist.sh <版本> [CPU ...]}
shift
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+([~+][0-9A-Za-z.~+]+)?$ ]] || { echo "版本格式不正確：$VERSION" >&2; exit 1; }
ARCHES=("$@")
((${#ARCHES[@]})) || ARCHES=(amd64 arm64 armv7 386)

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
rm -rf dist
mkdir dist

# build 編譯一個程式：build <作業系統> <CPU> <程式名稱>。
build() {
  local os=$1 arch=$2 name=$3 goarch=$2 goarm="" ext=""
  if [[ $arch == armv7 ]]; then goarch=arm goarm=7; fi
  if [[ $os == windows ]]; then ext=.exe; fi
  echo "==> $name $os/$arch"
  CGO_ENABLED=0 GOOS=$os GOARCH=$goarch GOARM=$goarm \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "dist/$name-$os-$arch$ext" "./cmd/$name"
}

for a in "${ARCHES[@]}"; do
  build linux "$a" scrubd
  # GPU 服務只支援 64 位元。
  # guacd 的官方映像檔也只有這兩種。
  case $a in
    amd64 | arm64)
      build linux "$a" scrubd-gpu
      python3 packaging/guacd.py "$a" "dist/guacd-linux-$a.tar.xz" ;;
  esac
done
# 主機代理供其他機器下載，因此每種平台都要編譯，與本機的 CPU 無關。
for a in amd64 arm64 armv7 386; do build linux "$a" scrubd-agent; done
for a in amd64 arm64 386; do build windows "$a" scrubd-agent; done

(cd dist && sha256sum -- * >SHA256SUMS)
