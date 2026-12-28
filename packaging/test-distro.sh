#!/usr/bin/env bash
# 用官方雲端映像檔開一台虛擬機，測試在該發行版的全新安裝與移除。
# 用法：packaging/test-distro.sh <映像檔網址> <scrubd 的 .tar.gz 或 .deb> [舊版 .tar.gz]；有舊版時測試升級。
# 需要 qemu-system-x86、cloud-image-utils 與 /dev/kvm。
set -Eeuo pipefail

readonly URL=$1
PACKAGE=$(readlink -f -- "$2")
OLD=()
if [[ -n ${3:-} ]]; then OLD=("$(readlink -f -- "$3")"); fi
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
WORK=$(mktemp -d /var/tmp/scrubd-distro.XXXXXX)
trap 'kill "${VM:-0}" 2>/dev/null || true; rm -rf -- "$WORK"' EXIT

curl -fsSL --retry 3 -o "$WORK/disk.img" "$URL"
qemu-img resize -q "$WORK/disk.img" 20G
ssh-keygen -q -t ed25519 -N '' -f "$WORK/key"
cat >"$WORK/user-data" <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$WORK/key.pub")"]
EOF
echo "instance-id: test" >"$WORK/meta-data"
cloud-localds "$WORK/seed.img" "$WORK/user-data" "$WORK/meta-data"
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 -display none -serial "file:$WORK/serial.log" \
  -drive "file=$WORK/disk.img,if=virtio,cache=unsafe" -drive "file=$WORK/seed.img,if=virtio,format=raw" \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:12222-:22 &
VM=$!

opts=(-i "$WORK/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
guest() { ssh "${opts[@]}" -p 12222 tester@127.0.0.1 "$@"; }
for _ in $(seq 60); do guest true 2>/dev/null && break; sleep 3; done
guest true || { echo "::error::虛擬機沒有開機完成"; tail -n 50 "$WORK/serial.log"; exit 1; }
guest 'cloud-init status --wait >/dev/null; . /etc/os-release; echo "== $PRETTY_NAME，核心 $(uname -r)"'
scp -q "${opts[@]}" -P 12222 "$PACKAGE" "${OLD[@]}" "$HERE/test-guest.sh" tester@127.0.0.1:/tmp/
guest "sudo bash /tmp/test-guest.sh '/tmp/$(basename "$PACKAGE")' ${OLD[*]:+/tmp/$(basename "${OLD[*]}")}"
