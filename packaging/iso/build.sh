#!/usr/bin/env bash
# 製作可開機的安裝光碟：用 Ubuntu 套件庫組成基本系統，加上 scrubd 的 DEB 與安裝畫面。
# 用法（需要 root，並在相同 CPU 的主機執行）：packaging/iso/build.sh <版本> <DEB 檔>。輸出到 out/。
#
# 光碟內有兩層：base 是要裝到硬碟的系統；base.live 只多了安裝畫面與字型，僅在光碟上使用。
set -Eeuo pipefail

readonly VERSION=${1:?用法：build.sh <版本> <DEB 檔>}
DEB=$(readlink -f -- "${2:?用法：build.sh <版本> <DEB 檔>}")
readonly SUITE=noble
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
OUT=$HERE/../../out
ARCH=$(dpkg --print-architecture)
((EUID == 0)) || { echo "請用 root 執行" >&2; exit 1; }
# 在獨立的掛載空間執行，任何掛載與卸載都不影響主機。
if [[ -z ${SCRUBD_ISO_NS:-} ]]; then SCRUBD_ISO_NS=1 exec unshare --mount --propagation private "$0" "$@"; fi
[[ $(dpkg-deb -f "$DEB" Architecture) == "$ARCH" ]] || { echo "DEB 與這台主機的 CPU 不同" >&2; exit 1; }

case $ARCH in
  amd64)
    MIRROR=http://archive.ubuntu.com/ubuntu SECURITY=http://security.ubuntu.com/ubuntu
    BOOT_PKGS=(grub-pc grub-efi-amd64-signed intel-microcode amd64-microcode)
    EFI_DIR=x86_64-efi EFI=x64 EFI_BOOT=BOOTX64.EFI SERIAL=ttyS0 ;;
  arm64)
    MIRROR=http://ports.ubuntu.com/ubuntu-ports SECURITY=$MIRROR
    BOOT_PKGS=(grub-efi-arm64 grub-efi-arm64-signed)
    EFI_DIR=arm64-efi EFI=aa64 EFI_BOOT=BOOTAA64.EFI SERIAL=ttyAMA0 ;;
  *) echo "安裝光碟只支援 amd64 與 arm64" >&2; exit 1 ;;
esac

# 裝到硬碟的套件。硬碟陣列、ZFS 與撥號工具都包含在內，安裝時不需要網路。
BASE_PKGS=(
  ubuntu-minimal linux-generic initramfs-tools zstd shim-signed efibootmgr "${BOOT_PKGS[@]}"
  mdadm zfsutils-linux zfs-initramfs zfs-zed gdisk dosfstools smartmontools
  netplan.io systemd-resolved systemd-timesyncd ca-certificates unattended-upgrades
  suricata suricata-update nftables iproute2 ppp ethtool tcpdump pciutils irqbalance
  sudo nano less curl bash-completion lsof
)
# 只有光碟需要的套件。
LIVE_PKGS=(casper dialog qrencode kmscon fonts-wqy-microhei squashfs-tools parted)

WORK=$(mktemp -d "${TMPDIR:-/var/tmp}/scrubd-iso.XXXXXX")
ROOT=$WORK/base LIVE=$WORK/live MERGED=$WORK/merged ISO=$WORK/iso

# cleanup 卸載所有掛載點後才刪除暫存目錄，避免誤刪主機的 /dev 等內容。
cleanup() {
  local m
  for m in "$ROOT" "$MERGED"; do unmount_api "$m"; done
  if mountpoint -q "$MERGED"; then umount "$MERGED"; fi
  if grep -q " $WORK" /proc/mounts; then echo "仍有掛載點，保留 $WORK" >&2; else rm -rf --one-file-system -- "$WORK"; fi
}
# mount_api 掛載 chroot 內安裝套件需要的虛擬檔案系統。
mount_api() {
  mount -t proc proc "$1/proc"
  mount -t sysfs -o ro sysfs "$1/sys"
  mount --bind /dev "$1/dev"
  mount -t tmpfs tmpfs "$1/run"
}
# unmount_api 卸載上述檔案系統。
unmount_api() {
  local p
  for p in run dev sys proc; do if mountpoint -q "$1/$p"; then umount -R "$1/$p" 2>/dev/null || umount -lR "$1/$p"; fi; done
}
# in_root 在指定的根目錄執行指令；保留代理伺服器設定，供下載套件使用。
in_root() {
  local r=$1
  shift
  chroot "$r" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 HOME=/root \
    DEBIAN_FRONTEND=noninteractive "http_proxy=${http_proxy:-}" "https_proxy=${https_proxy:-}" "$@"
}
trap cleanup EXIT

echo "==> 建立基本系統"
mkdir -p "$ROOT" "$LIVE" "$WORK/ovl" "$MERGED" "$ISO" "$OUT"
include=$(IFS=,; echo "${BASE_PKGS[*]}")
cat >"$WORK/sources.list" <<EOF
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] $MIRROR $SUITE main universe
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] $MIRROR $SUITE-updates main universe
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] $SECURITY $SUITE-security main universe
EOF
# 開機程式要等安裝時知道是哪顆硬碟才設定，因此先回答「不安裝」。
cat >"$WORK/preseed" <<'EOF'
grub-pc grub-pc/install_devices multiselect
grub-pc grub-pc/install_devices_empty boolean true
EOF
mmdebstrap --mode=root --variant=apt --architectures="$ARCH" --include="$include" \
  --essential-hook="copy-in $WORK/preseed /tmp" --essential-hook='chroot "$1" debconf-set-selections /tmp/preseed' \
  "$SUITE" "$ROOT" "$WORK/sources.list"

echo "==> 安裝 scrubd"
unmount_api "$ROOT" # mmdebstrap 可能留下沒有卸載的 /sys
mount_api "$ROOT"
cp -- "$DEB" "$ROOT/tmp/scrubd.deb"
in_root "$ROOT" apt-get install -y --no-install-recommends /tmp/scrubd.deb
[[ -L $ROOT/etc/systemd/system/multi-user.target.wants/scrubd-firstboot.service && ! -e $ROOT/etc/scrubd ]] ||
  { echo "scrubd 應該延到第一次開機才設定" >&2; exit 1; }
in_root "$ROOT" ln -sf /usr/share/zoneinfo/Asia/Taipei /etc/localtime
echo Asia/Taipei >"$ROOT/etc/timezone"
# 專用主機預設為閘道模式；Suricata 由 scrubd 的服務執行，不用發行版的服務。
in_root "$ROOT" systemctl disable suricata.service
install -D -m 644 "$HERE/firstboot-gateway.conf" "$ROOT/etc/systemd/system/scrubd-firstboot.service.d/gateway.conf"
install -D -m 755 "$HERE/scrubd-md-boot" "$ROOT/usr/local/sbin/scrubd-md-boot"
install -m 644 "$HERE/scrubd-md-boot.service" "$ROOT/etc/systemd/system/scrubd-md-boot.service"
# 系統沒有任何可以登入的帳號，也沒有 SSH，只能從 WEB 管理介面操作。
in_root "$ROOT" passwd -l root
cat >"$ROOT/etc/issue" <<'EOF'
scrubd (\n)
Management: https://\4:9443

EOF
in_root "$ROOT" dpkg-query -W -f '${source:Package} ${source:Version} ${Package} ${Version}\n' | sort >"$OUT/scrubd-$VERSION-$ARCH.packages.txt"
unmount_api "$ROOT"

# clean 移除快取與每台主機必須不同的識別資料：機器識別碼與亂數種子。
clean() {
  rm -rf "$1"/var/cache/apt/*.bin "$1"/var/cache/apt/archives/*.deb "$1"/var/lib/apt/lists/* "$1"/tmp/* "$1"/var/log/apt "$1"/var/log/*.log
  rm -f "$1"/var/lib/systemd/random-seed "$1"/var/lib/dbus/machine-id "$1"/etc/hostid "$1"/etc/resolv.conf
}
clean "$ROOT"
: >"$ROOT/etc/machine-id"
ln -s ../run/systemd/resolve/stub-resolv.conf "$ROOT/etc/resolv.conf"

echo "==> 建立光碟專用的安裝環境"
mount -t overlay overlay -o "lowerdir=$ROOT,upperdir=$LIVE,workdir=$WORK/ovl" "$MERGED"
rm "$MERGED/etc/resolv.conf"
cat /etc/resolv.conf >"$MERGED/etc/resolv.conf"
mount_api "$MERGED"
in_root "$MERGED" apt-get update
in_root "$MERGED" apt-get install -y --no-install-recommends "${LIVE_PKGS[@]}"
install -m 755 "$HERE/scrubd-installer" "$MERGED/usr/local/sbin/scrubd-installer"
echo "$VERSION" >"$MERGED/etc/scrubd-image-version"
cp -r "$HERE/live/." "$MERGED/"
# 光碟環境不需要對外服務，也不自動組合硬碟上原有的陣列。
in_root "$MERGED" systemctl mask scrubd-firstboot.service unattended-upgrades.service apt-daily.timer \
  apt-daily-upgrade.timer casper-md5check.service zfs-import-scan.service zfs-import-cache.service systemd-networkd-wait-online.service
ln -sf /dev/null "$MERGED/etc/udev/rules.d/64-md-raid-assembly.rules"
in_root "$MERGED" systemctl enable kmsconvt@tty1.service
# 只保留掛載光碟需要的步驟；其餘是建立示範帳號與桌面設定。
find "$MERGED/usr/share/initramfs-tools/scripts/casper-bottom" -type f \
  ! -name 05mountpoints ! -name 12fstab ! -name 18hostname -delete
in_root "$MERGED" env CASPER_GENERATE_UUID=1 update-initramfs -c -k all
mkdir -p "$ISO/casper" "$ISO/boot/grub" "$ISO/.disk"
cp -L "$MERGED/boot/vmlinuz" "$ISO/casper/vmlinuz"
cp -L "$MERGED/boot/initrd.img" "$ISO/casper/initrd"
in_root "$MERGED" sh -c 'mkdir /tmp/initrd && unmkinitramfs /boot/initrd.img /tmp/initrd && find /tmp/initrd -name uuid.conf -exec cat {} +' >"$ISO/.disk/casper-uuid-generic"
[[ -s $ISO/.disk/casper-uuid-generic ]] || { echo "找不到光碟識別碼" >&2; exit 1; }
rm -rf "$MERGED"/boot/initrd.img-* "$MERGED/tmp/initrd"
unmount_api "$MERGED"
clean "$MERGED"
ln -s ../run/systemd/resolve/stub-resolv.conf "$MERGED/etc/resolv.conf"
umount "$MERGED"

echo "==> 壓縮系統映像"
mksquashfs "$ROOT" "$ISO/casper/base.squashfs" -noappend -no-progress -comp zstd -Xcompression-level "${ZSTD_LEVEL:-19}"
mksquashfs "$LIVE" "$ISO/casper/base.live.squashfs" -noappend -no-progress -comp zstd -Xcompression-level "${ZSTD_LEVEL:-19}"
(cd "$ISO" && sha256sum casper/base.squashfs >casper/base.squashfs.sha256)

echo "==> 製作開機檔"
echo "scrubd $VERSION $ARCH" >"$ISO/.disk/info"
cat >"$ISO/boot/grub/grub.cfg" <<EOF
set timeout=5
set default=0
menuentry "Install scrubd $VERSION" {
  linux /casper/vmlinuz boot=casper layerfs-path=base.live.squashfs quiet loglevel=3 console=$SERIAL,115200 console=tty0
  initrd /casper/initrd
}
menuentry "Install scrubd $VERSION (safe graphics)" {
  linux /casper/vmlinuz boot=casper layerfs-path=base.live.squashfs nomodeset console=$SERIAL,115200 console=tty0
  initrd /casper/initrd
}
EOF
# 使用微軟簽章的 shim 與 Canonical 簽章的 GRUB，安全開機（Secure Boot）可以保持開啟。
esp=$WORK/esp.img
truncate -s 16M "$esp"
mkfs.vfat -n ESP "$esp" >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT
shim=$ROOT/usr/lib/shim/shim$EFI.efi.signed.latest
[[ -e $shim || -L $shim ]] || shim=$ROOT/usr/lib/shim/shim$EFI.efi.signed
# 連結可能指向 /etc/alternatives，需以映像檔的根目錄解讀。
shim=$ROOT$(chroot "$ROOT" readlink -f "${shim#"$ROOT"}")
mcopy -i "$esp" "$shim" "::/EFI/BOOT/$EFI_BOOT"
mcopy -i "$esp" "$ROOT/usr/lib/grub/$EFI_DIR-signed/gcd$EFI.efi.signed" "::/EFI/BOOT/grub$EFI.efi"
mcopy -i "$esp" "$ROOT/usr/lib/shim/mm$EFI.efi" "::/EFI/BOOT/mm$EFI.efi"
# 在 Windows 用工具製作隨身碟時，需要光碟內也有同一份 EFI 目錄。
mcopy -s -i "$esp" ::/EFI "$ISO/"

iso_name=scrubd-$VERSION-$ARCH.iso
args=(-as mkisofs -r -J -joliet-long -V "SCRUBD_${ARCH^^}" -o "$OUT/$iso_name" -partition_offset 16
  -append_partition 2 C12A7328-F81F-11D2-BA4B-00A0C93EC93B "$esp" -appended_part_as_gpt)
if [[ $ARCH == amd64 ]]; then
  mkdir -p "$ISO/boot/grub/i386-pc"
  # 傳統 BIOS：光碟使用 eltorito，隨身碟使用 boot_hybrid。
  grub-mkimage -d "$ROOT/usr/lib/grub/i386-pc" -O i386-pc-eltorito -p /boot/grub -o "$ISO/boot/grub/i386-pc/eltorito.img" \
    biosdisk iso9660 part_gpt part_msdos fat normal linux search search_fs_file configfile all_video gfxterm test echo
  args+=(--grub2-mbr "$ROOT/usr/lib/grub/i386-pc/boot_hybrid.img" --mbr-force-bootable
    -c /boot/boot.catalog -b /boot/grub/i386-pc/eltorito.img -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info -eltorito-alt-boot)
fi
args+=(-e --interval:appended_partition_2:all:: -no-emul-boot "$ISO")
xorriso "${args[@]}"
ls -lh "$OUT/$iso_name"
