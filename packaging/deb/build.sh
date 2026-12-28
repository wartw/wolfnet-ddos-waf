#!/usr/bin/env bash
# 把 dist/ 的執行檔打包成 DEB。先執行 packaging/build-dist.sh。
# 用法：packaging/deb/build.sh <版本> <CPU ...>；CPU 為 amd64、arm64、armv7、386。輸出到 out/。
set -Eeuo pipefail

readonly VERSION=${1:?用法：build.sh <版本> <CPU ...>}
shift
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
mkdir -p out
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT

for arch in "$@"; do
  case $arch in
    amd64 | arm64) deb=$arch ;;
    armv7) deb=armhf ;;
    386) deb=i386 ;;
    *) echo "不支援的 CPU：$arch" >&2; exit 1 ;;
  esac
  root=$WORK/$deb
  lib=$root/usr/lib/scrubd
  doc=$root/usr/share/doc/scrubd
  install -d -m 755 "$root" "$root/DEBIAN" "$lib/dist" "$lib/deploy" "$doc/licenses" "$root/usr/sbin" "$root/usr/lib/systemd/system"

  # 安裝、升級、備份與復原都沿用 install.sh，套件只負責帶檔案與呼叫它。
  install -m 755 deploy/install.sh "$lib/install.sh"
  install -m 644 deploy/99-scrubd.conf deploy/scrubd-gpu.service deploy/scrubd-gpu.socket deploy/scrubd-suricata*.{service,timer} deploy/scrubd-guacd.service "$lib/deploy/"
  install -m 755 deploy/scrubd-suricata "$lib/deploy/"
  # 專用主機（安裝光碟）的登入限制設定。
  if [[ -f deploy/appliance.sh ]]; then install -m 755 deploy/appliance.sh "$lib/deploy/"; fi
  install -m 755 "dist/scrubd-linux-$arch" "$lib/dist/"
  if [[ -f dist/scrubd-gpu-linux-$arch ]]; then install -m 755 "dist/scrubd-gpu-linux-$arch" "$lib/dist/"; fi
  if [[ -f dist/guacd-linux-$arch.tar.xz ]]; then install -m 644 "dist/guacd-linux-$arch.tar.xz" "$lib/dist/"; fi
  install -m 644 dist/scrubd-agent-* "$lib/dist/"
  (cd "$lib/dist" && sha256sum -- * >SHA256SUMS && chmod 644 SHA256SUMS)
  install -m 755 packaging/deb/scrubd-setup "$root/usr/sbin/scrubd-setup"
  install -m 644 packaging/deb/scrubd-firstboot.service "$root/usr/lib/systemd/system/"
  install -m 644 README.md THIRD_PARTY.md "$doc/"
  # 本專案以 AGPL-3.0 授權，另售商業授權；copyright 是 Debian 規定的授權檔名稱。
  for f in LICENSE COMMERCIAL.md CONTRIBUTING.md; do
    if [[ -f $f ]]; then install -m 644 "$f" "$doc/"; fi
  done
  cat packaging/deb/copyright THIRD_PARTY.md >"$doc/copyright"
  chmod 644 "$doc/copyright"
  install -m 644 licenses/* "$doc/licenses/"

  for f in postinst prerm postrm; do install -m 755 "packaging/deb/$f" "$root/DEBIAN/$f"; done
  size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
  sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$deb/" -e "s/@SIZE@/$size/" packaging/deb/control >"$root/DEBIAN/control"
  chmod 644 "$root/DEBIAN/control"
  (cd "$root" && find usr -type f -print0 | sort -z | xargs -0 md5sum >DEBIAN/md5sums && chmod 644 DEBIAN/md5sums)

  dpkg-deb --root-owner-group -Zxz --build "$root" "out/scrubd_${VERSION}_$deb.deb"
done
