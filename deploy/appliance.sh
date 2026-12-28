#!/usr/bin/env bash
# 把主機設為專用設備：關閉所有登入，只留下 WEB 管理介面與主機螢幕上的操作畫面。
# 由安裝光碟在目標系統的 chroot 內執行，可以重複執行；只寫檔案，不操作執行中的服務。
# 標準輸出只有一行救援碼（第一次執行時），其他訊息都送到標準錯誤。
set -Eeuo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

((EUID == 0)) || { echo "請以 root 執行" >&2; exit 1; }
BIN=$(command -v scrubd || true)
[[ -n $BIN ]] || BIN=/usr/local/bin/scrubd
[[ -f /etc/systemd/system/scrubd-host.service || -f /usr/lib/systemd/system/scrubd-host.service ]] || "$BIN" service install >&2
exec "$BIN" host lock --offline
