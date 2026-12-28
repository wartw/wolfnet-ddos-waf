#!/usr/bin/env bash
# scrubd 安裝腳本：補齊缺少的套件、安裝或升級 scrubd，並保留既有設定。
# 可以重複執行。用法請看 usage，或執行 ./install.sh --help。
set -Eeuo pipefail
umask 077
export LC_ALL=C
# 只使用系統目錄的指令，避免以 root 執行到被人放在其他目錄的同名程式。
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

readonly BIN=/usr/local/bin/scrubd
readonly LINK=/usr/bin/scrubd   # RHEL 系列的 sudo 不搜尋 /usr/local/bin，需要這個連結
readonly CONF=/etc/scrubd/scrubd.yaml
readonly DATA=/var/lib/scrubd
readonly UNIT=/etc/systemd/system/scrubd.service
readonly WAN_UNIT=/etc/systemd/system/scrubd-wan.service   # 對外線路：固定 IP、DHCP 與 PPPoE
readonly DNS_UNIT=/etc/systemd/system/scrubd-dns.service   # DNS 過濾：執行並更新 AdGuard Home
readonly WAN_SYSCTL=/etc/sysctl.d/98-scrubd-wan.conf
readonly HOST_UNIT=/etc/systemd/system/scrubd-host.service   # 主機維護：更新、重新開機與登入管制
readonly HOST_LOCK=/etc/scrubd-host/lock.json                # 存在時代表主機已關閉登入
readonly GUARD_SYSCTL=/etc/sysctl.d/97-scrubd-guard.conf
readonly SYSCTL=/etc/sysctl.d/99-scrubd.conf
readonly MODULES=/etc/modules-load.d/scrubd.conf
readonly BACKUPS=/var/backups/scrubd
readonly AGENTS=/usr/local/share/scrubd/agents   # 供主機下載的代理程式
readonly KEEP_BACKUPS=5
readonly LOGIN_FILE=/etc/scrubd/initial-login.txt   # 套件安裝時存放首次登入資料，只有 root 可讀
readonly GPU_BIN=/usr/local/bin/scrubd-gpu
readonly GPU_UNIT=/etc/systemd/system/scrubd-gpu
readonly IDS_BIN=/usr/local/sbin/scrubd-suricata   # 本系統專用的 Suricata，與發行版的服務分開
readonly IDS_EVE=/var/log/scrubd-suricata/eve.json
readonly IDS_MIN_KB=1800000                        # 載入完整規則約需 1 GB，記憶體太小時不安裝

readonly RDP_ROOT=/usr/local/lib/scrubd/guacd   # 堡壘機 RDP 元件，自成一個根目錄
readonly RDP_UNIT=/etc/systemd/system/scrubd-guacd.service

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ACTION=install
GATEWAY=0
HOST_ONLY=0
FIRST_BOOT=0   # 由 scrubd-firstboot 服務使用
START=1
UPDATE_DEPS=1
USE_GPU=1
USE_IDS=1
FORCE=0
PACKAGED=0     # 由 DEB 套件呼叫：相依套件交給 apt，登入資料存檔而不顯示
ALLOW=()
PM=""          # 套件管理程式
APT_READY=0    # 是否已更新過 apt 套件清單
CONF_CHANGED=0 # 這次是否改過設定檔，需要重新啟動才會生效
BACKUP=""      # 這次升級的備份目錄
SWAPPED=0      # 已開始換版，失敗時需要復原
NEWBIN=""      # 等待換上的新執行檔

# usage 顯示用法。
usage() {
  cat <<'EOF'
用法：sudo ./install.sh [選項]

不加選項時會自動判斷：沒有安裝過就全新安裝，已安裝就升級並保留設定。

  --allow <IP 或網段>  加入允許名單，永遠不會被封鎖；可以重複使用（只在全新安裝時有效）
  --gateway           當作清洗閘道，取代路由器（全新安裝的預設值）；升級時可用來改成閘道
  --host              只保護這台主機，不轉送其他裝置的流量（只在全新安裝時有效）
  --no-start          只安裝，不啟動服務
  --no-deps-update    只補裝缺少的套件，不更新已安裝的套件
  --no-gpu            不安裝 GPU 加速服務（預設只在偵測到顯示卡時安裝）
  --no-suricata       不安裝封包規則偵測（Suricata）
  --force             允許換成較舊的版本
  --check             只檢查環境，不做任何變更
  --uninstall         移除程式與服務，保留設定、記錄與備份
  -h, --help          顯示這份說明
EOF
}

# info 顯示進度。
info() { printf '==> %s\n' "$*"; }
# warn 顯示警告，但繼續執行。
warn() { printf '警告：%s\n' "$*" >&2; }
# die 顯示錯誤並結束。
die() { printf '錯誤：%s\n' "$*" >&2; exit 1; }
# have 判斷指令是否存在。
have() { command -v "$1" >/dev/null 2>&1; }

# valid_ip 粗略檢查 IP 或網段的字元與格式，避免把其他內容寫進設定檔；完整檢查由 scrubd check 負責。
valid_ip() {
  [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ || ( $1 == *:* && $1 =~ ^[0-9A-Fa-f:.]{2,45}(/[0-9]{1,3})?$ ) ]]
}

# parse_args 解析命令列選項。
parse_args() {
  while (($#)); do
    case $1 in
      --allow)
        (($# >= 2)) || die "--allow 後面要接 IP 或網段"
        valid_ip "$2" || die "--allow 的內容不是 IP 或網段：$2"
        ALLOW+=("$2"); shift ;;
      --gateway) GATEWAY=1 ;;
      --host) HOST_ONLY=1 ;;
      --first-boot) FIRST_BOOT=1 ;;
      --no-start) START=0 ;;
      --no-deps-update) UPDATE_DEPS=0 ;;
      --no-gpu) USE_GPU=0 ;;
      --no-suricata) USE_IDS=0 ;;
      --force) FORCE=1 ;;
      --packaged) PACKAGED=1 ;; # 供 DEB 套件使用，不列在說明中
      --check) ACTION=check ;;
      --uninstall) ACTION=uninstall ;;
      -h | --help) usage; exit 0 ;;
      *) usage >&2; die "不認得的選項：$1" ;;
    esac
    shift
  done
  ((!GATEWAY || !HOST_ONLY)) || die "--gateway 與 --host 只能選一個"
}

# detect_system 確認作業系統可用，並找出套件管理程式。
detect_system() {
  [[ $(uname -s) == Linux ]] || die "scrubd 只支援 Linux"
  [[ -d /run/systemd/system ]] || die "這台主機沒有使用 systemd，無法安裝為系統服務（容器內也不支援）"
  local p
  for p in apt-get dnf yum zypper pacman; do
    # 套件安裝途中 apt 已被鎖定，不能再呼叫它；相依套件由 DEB 的 Depends 補齊。
    ((!PACKAGED)) || break
    if have "$p"; then PM=$p; break; fi
  done
  # os-release 由發行版提供；在子程序讀取，避免覆蓋本腳本的變數。
  OS_NAME=$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-Linux}") || OS_NAME=Linux
}

# find_payload 依 CPU 選擇執行檔並核對雜湊值。
find_payload() {
  local arch dist sum
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    armv7l | armv8l) arch=armv7 ;;
    i386 | i686) arch=386 ;;
    *) die "不支援的 CPU：$(uname -m)" ;;
  esac
  dist=$HERE/dist
  [[ -d $dist ]] || dist=$HERE/../dist
  PAYLOAD=$dist/scrubd-linux-$arch
  [[ -f $PAYLOAD && -f $dist/SHA256SUMS ]] || die "找不到 dist/scrubd-linux-$arch 或 SHA256SUMS，請保留壓縮檔的完整目錄結構"
  sum=$(awk -v f="scrubd-linux-$arch" '$2 == f || $2 == "*" f { print $1 }' "$dist/SHA256SUMS")
  [[ $sum =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS 沒有 scrubd-linux-$arch 的雜湊值"
  PAYLOAD_SUM=$sum
  [[ $(sha256sum "$PAYLOAD" | cut -d' ' -f1) == "$sum" ]] || die "執行檔的雜湊值不符，檔案可能損壞或遭到更動，請重新下載"
  # GPU 服務只有 64 位元版本。
  GPU_PAYLOAD=$dist/scrubd-gpu-linux-$arch
  if [[ -f $GPU_PAYLOAD ]]; then
    sum=$(awk -v f="scrubd-gpu-linux-$arch" '$2 == f || $2 == "*" f { print $1 }' "$dist/SHA256SUMS")
    [[ $(sha256sum "$GPU_PAYLOAD" | cut -d' ' -f1) == "$sum" ]] || die "scrubd-gpu 的雜湊值不符，請重新下載"
  fi
}

# install_agents 放置各平台的主機代理，供受保護的主機從「主機」頁下載。
# 每個檔案都先核對雜湊；代理不影響防護本身，因此缺少時只提醒，不中斷安裝。
install_agents() {
  local dist=${PAYLOAD%/*} f name sum found=0
  mkdir -p "$AGENTS"
  chmod 755 "${AGENTS%/*}" "$AGENTS"
  for f in "$dist"/scrubd-agent-*; do
    [[ -f $f ]] || continue
    name=${f##*/}
    sum=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1 }' "$dist/SHA256SUMS")
    [[ $sum =~ ^[0-9a-f]{64}$ && $(sha256sum "$f" | cut -d' ' -f1) == "$sum" ]] || die "$name 的雜湊值不符，請重新下載"
    found=1
    if [[ -f $AGENTS/$name && $(sha256sum "$AGENTS/$name" | cut -d' ' -f1) == "$sum" ]]; then continue; fi
    install -m 644 "$f" "$AGENTS/.$name.new"
    mv -f "$AGENTS/.$name.new" "$AGENTS/$name"
  done
  ((found)) || warn "壓縮檔內沒有主機代理，介面上將無法加入新的主機"
}

# pkg_for 把需要的功能對應到各發行版的套件名稱。
pkg_for() {
  case $1:$PM in
    nft:*) echo nftables ;;
    certs:*) echo ca-certificates ;;
    time:*) echo chrony ;;
    ppp:*) echo ppp ;;
    tc:dnf | tc:yum) echo iproute-tc ;;
    tc:*) echo iproute2 ;;
    xz:apt-get) echo xz-utils ;;
    xz:*) echo xz ;;
    pppoe:dnf | pppoe:yum) echo "kernel-modules-extra-$(uname -r)" ;;
    pppoe:apt-get) echo "linux-modules-extra-$(uname -r)" ;;
    module:dnf | module:yum) echo "kernel-modules-$(uname -r)" ;;
    module:apt-get) echo "linux-modules-$(uname -r)" ;;
  esac
}

# has_certs 判斷系統是否有根憑證；下載動態名單需要它。
has_certs() {
  local f
  for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem \
    /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do
    [[ -s $f ]] && return 0
  done
  return 1
}

# has_time 判斷是否有校時服務；登入用的動態碼需要正確時間。
has_time() {
  local s
  for s in chronyd chrony systemd-timesyncd ntpd ntp ntpsec; do
    systemctl is-active --quiet "$s" 2>/dev/null && return 0
  done
  return 1
}

# has_module 判斷核心是否有某個模組（已載入、內建或可載入）。
has_module() { [[ -d /sys/module/$1 ]] || modprobe -n -q "$1" 2>/dev/null; }

# kernel_ready 判斷核心是否具備 scrubd 需要的 nftables 功能。
kernel_ready() {
  local m
  for m in nf_tables nf_conntrack nft_ct nft_limit nft_log; do has_module "$m" || return 1; done
}

# missing_needs 列出目前缺少的功能，每行一個。
missing_needs() {
  [[ -x /usr/sbin/nft || -x /sbin/nft || -x /usr/bin/nft ]] || echo nft
  has_certs || echo certs
  has_time || echo time
  kernel_ready || echo module
}

# optional_needs 列出 PPPoE 撥號、QoS 與 RDP 缺少的功能；缺少時其他功能不受影響。
optional_needs() {
  have tc && have ip || echo tc
  have xz || echo xz
  have pppd || echo ppp
  has_module pppoe || echo pppoe
}

# pkg_install 安裝套件；已安裝時會更新到套件庫的最新版本。
pkg_install() {
  case $PM in
    apt-get)
      if ((!APT_READY)); then
        apt-get -qq -o DPkg::Lock::Timeout=120 update || warn "套件清單更新失敗，改用現有清單"
        APT_READY=1
      fi
      DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get -qq -y -o DPkg::Lock::Timeout=120 --no-install-recommends install "$@" >/dev/null ;;
    dnf | yum) "$PM" -q -y install "$@" ;;
    zypper) zypper --non-interactive install "$@" ;;
    # pacman 不支援只更新部分套件，因此只補裝缺少的，不更新套件清單。
    pacman) pacman -S --noconfirm --needed "$@" ;;
    *) return 1 ;;
  esac
}

# pkg_update 更新已安裝的相依套件；失敗不影響安裝。
pkg_update() {
  case $PM in
    apt-get) pkg_install "$@" ;;
    dnf | yum) "$PM" -q -y upgrade "$@" ;;
    zypper) zypper --non-interactive update "$@" ;;
    pacman) info "Arch 不支援只更新部分套件，請自行執行 pacman -Syu" ;;
  esac
}

# ensure_deps 補齊缺少的套件，並更新已安裝的相依套件。
ensure_deps() {
  local need pkgs=() need_list
  need_list=$(missing_needs)
  for need in $need_list; do pkgs+=("$(pkg_for "$need")"); done
  if ((${#pkgs[@]})); then
    [[ -n $PM ]] || die "找不到支援的套件管理程式，請自行安裝：${pkgs[*]}"
    info "補裝缺少的套件：${pkgs[*]}"
    pkg_install "${pkgs[@]}" || die "套件安裝失敗，請檢查網路與套件庫設定：${pkgs[*]}"
  else
    info "需要的套件都已安裝"
  fi
  if [[ $need_list == *time* ]]; then
    systemctl enable --now chronyd 2>/dev/null || systemctl enable --now chrony 2>/dev/null || warn "校時服務沒有啟動，動態碼可能無法登入"
  fi
  if ((UPDATE_DEPS)) && [[ -n $PM ]]; then
    info "檢查相依套件的更新"
    pkg_update nftables ca-certificates || warn "相依套件更新失敗，沿用已安裝的版本"
  fi
  need_list=$(missing_needs)
  [[ $need_list != *nft* ]] || die "安裝後仍找不到 nft"
  [[ $need_list != *module* ]] || die "目前的核心缺少 nftables 模組。若剛更新過核心，請重新開機後再執行一次"
}

# gpu_vendors 列出主機上的顯示卡廠商，每行一個；伺服器內建的管理用顯示晶片（ASPEED、Matrox）不算。
gpu_vendors() {
  local d class vendor
  for d in /sys/bus/pci/devices/*; do
    [[ -r $d/class && -r $d/vendor ]] || continue
    read -r class <"$d/class"
    read -r vendor <"$d/vendor"
    [[ $class == 0x03* ]] || continue
    case $vendor in
      0x10de) echo nvidia ;;
      0x1002) echo amd ;;
      0x8086) echo intel ;;
    esac
  done | sort -u
}

# gpu_packages 列出某廠商可用的 OpenCL 套件，依偏好順序；各發行版名稱不同，安裝時逐一嘗試。
gpu_packages() {
  case $1:$PM in
    amd:apt-get) echo rocm-opencl-icd mesa-opencl-icd ;;
    amd:dnf | amd:yum) echo rocm-opencl mesa-libOpenCL ;;
    amd:zypper) echo Mesa-libRusticlOpenCL ;;
    amd:pacman) echo rocm-opencl-runtime opencl-mesa ;;
    intel:apt-get) echo intel-opencl-icd ;;
    intel:dnf | intel:yum) echo intel-compute-runtime intel-opencl ;;
    intel:zypper) echo intel-opencl ;;
    intel:pacman) echo intel-compute-runtime ;;
  esac
}

# gpu_drivers 補裝 OpenCL 套件。NVIDIA 需要核心驅動，換錯版本可能讓主機無法正常開機，因此只提醒不代裝。
gpu_drivers() {
  local v p done_one
  # OpenCL 的共用程式庫，三家都需要。
  if ! ldconfig -p | grep -q 'libOpenCL\.so\.1'; then
    for p in ocl-icd-libopencl1 ocl-icd OpenCL-ICD-Loader libOpenCL1; do
      if pkg_install "$p" >/dev/null 2>&1; then break; fi
    done
  fi
  for v in "$@"; do
    if [[ $v == nvidia ]]; then
      [[ -e /proc/driver/nvidia/version ]] || warn "偵測到 NVIDIA 顯示卡，但沒有官方驅動。請依發行版說明安裝驅動後，再執行一次本腳本"
      continue
    fi
    done_one=0
    for p in $(gpu_packages "$v"); do
      if pkg_install "$p" >/dev/null 2>&1; then done_one=1; info "已安裝 $v 顯示卡的運算套件：$p"; break; fi
    done
    ((done_one)) || warn "無法從套件庫安裝 $v 顯示卡的 OpenCL 套件（沒有提供，或連不上套件庫），請依說明書自行安裝"
  done
}

# gpu_groups 列出系統中能使用顯示卡的群組；指定不存在的群組會讓服務無法啟動。
gpu_groups() {
  local g
  for g in render video; do
    if getent group "$g" >/dev/null; then printf '%s ' "$g"; fi
  done
}

# install_gpu 偵測到顯示卡時安裝獨立的 GPU 服務。任何一步失敗都不影響 scrubd，它會改用 CPU。
install_gpu() {
  ((USE_GPU)) || return 0
  local vendors dir=$HERE groups out
  vendors=$(gpu_vendors)
  # 沒有偵測到顯示卡時，只更新先前已安裝的服務。
  [[ -n $vendors || -f $GPU_UNIT.service ]] || return 0
  if [[ ! -f $GPU_PAYLOAD ]]; then warn "GPU 加速只支援 64 位元系統，已略過"; return 0; fi
  [[ -f $dir/scrubd-gpu.service ]] || dir=$HERE/deploy
  if [[ ! -f $dir/scrubd-gpu.service || ! -f $dir/scrubd-gpu.socket ]]; then warn "找不到 scrubd-gpu 的服務設定，已略過"; return 0; fi
  info "偵測到顯示卡：${vendors//$'\n'/、}，安裝 GPU 加速服務"
  # shellcheck disable=SC2086
  gpu_drivers $vendors
  groups=$(gpu_groups)
  systemctl stop scrubd-gpu.service scrubd-gpu.socket 2>/dev/null || true
  if ! { install -m 755 "$GPU_PAYLOAD" "$GPU_BIN.new" && mv -f "$GPU_BIN.new" "$GPU_BIN" &&
    install -m 644 "$dir/scrubd-gpu.service" "$GPU_UNIT.service" &&
    install -m 644 "$dir/scrubd-gpu.socket" "$GPU_UNIT.socket" &&
    install -d -m 755 "$GPU_UNIT.service.d" &&
    printf '[Service]\nSupplementaryGroups=%s\n' "$groups" >"$GPU_UNIT.service.d/groups.conf" &&
    chmod 644 "$GPU_UNIT.service.d/groups.conf"; }; then
    warn "GPU 加速服務安裝失敗，scrubd 會使用 CPU"
    return 0
  fi
  if have restorecon; then restorecon "$GPU_BIN" || true; fi
  systemctl daemon-reload
  if ! systemctl enable --quiet --now scrubd-gpu.socket; then warn "GPU 加速服務無法啟動，scrubd 會使用 CPU"; return 0; fi
  # 用臨時帳號測試，不以 root 載入驅動。
  out=$(timeout 120 systemd-run --quiet --wait --pipe --collect -p DynamicUser=yes -p "SupplementaryGroups=$groups" \
    -p PrivateNetwork=yes -p NoNewPrivileges=yes -p Environment=RUSTICL_ENABLE=radeonsi,iris "$GPU_BIN" -list 2>&1) || true
  if [[ $out == *：正常* ]]; then
    info "GPU 測試通過：$(grep '：正常' <<<"$out" | head -n1)"
  else
    warn "GPU 目前無法使用，scrubd 會使用 CPU。原因：${out##*$'\n'}"
  fi
}

# remove_gpu 移除 GPU 服務。
remove_gpu() {
  [[ -f $GPU_UNIT.socket || -f $GPU_BIN ]] || return 0
  systemctl disable --quiet --now scrubd-gpu.socket scrubd-gpu.service 2>/dev/null || true
  rm -f -- "$GPU_UNIT.service" "$GPU_UNIT.socket" "$GPU_UNIT.service.d/groups.conf" "$GPU_BIN"
  rmdir -- "$GPU_UNIT.service.d" 2>/dev/null || true
}

# set_conf 在設定檔填入一個值：set_conf <區段> <名稱> <原本的值> <新的值>。
# 只有內容仍是原本的值時才修改，不會蓋掉管理者的設定；沒有修改時傳回失敗。
set_conf() {
  local tmp
  tmp=$(mktemp "$CONF.XXXXXX")
  if awk -v sec="$1:" -v key="$2:" -v old="$3" -v new="$4" '
    /^[^ #]/ { inside = ($1 == sec) }
    inside && !done && $1 == key && $2 == old { sub(/:[ ]*[^ ]+/, ": " new); done = 1 }
    { print }
    END { exit !done }' "$CONF" >"$tmp" && "$BIN" check -config "$tmp" >/dev/null; then
    chmod 600 "$tmp"
    mv -f "$tmp" "$CONF"
    if have restorecon; then restorecon "$CONF" || true; fi
  else
    rm -f -- "$tmp"
    return 1
  fi
}

# ids_in_use 判斷管理者是否已自行設定 Suricata：設定檔改過、已下載規則，或調整過服務。
ids_in_use() {
  have suricata || return 1
  [[ ! -s /var/lib/suricata/rules/suricata.rules ]] || return 0
  [[ ! -d /etc/systemd/system/suricata.service.d && ! -f /etc/systemd/system/suricata.service ]] || return 0
  if have dpkg && dpkg --verify suricata 2>/dev/null | grep -q ' /etc/'; then return 0; fi
  if have rpm && rpm -V suricata 2>/dev/null | grep -q ' /etc/suricata/'; then return 0; fi
  return 1
}

# ids_backports 從官方 backports 安裝：Debian 12 已把 Suricata 移到那裡。
# backports 的優先序較低，啟用後不會影響其他套件。
ids_backports() {
  local name
  name=$(. /etc/os-release && [[ $ID == debian ]] && echo "$VERSION_CODENAME") || return 1
  if [[ $(apt-cache policy) != *"n=$name-backports"* ]]; then
    echo "deb http://deb.debian.org/debian $name-backports main" >/etc/apt/sources.list.d/scrubd-backports.list
    APT_READY=0
  fi
  pkg_install -t "$name-backports" suricata suricata-update
}

# ids_package 安裝 Suricata。RHEL 系列的套件在 EPEL，需要先啟用這個套件庫。
ids_package() {
  if have suricata && have suricata-update; then return 0; fi
  [[ -n $PM ]] || return 1
  info "安裝 Suricata"
  case $PM in
    apt-get) pkg_install suricata suricata-update || ids_backports ;;
    zypper) pkg_install suricata suricata-update || pkg_install suricata ;;
    dnf | yum) pkg_install epel-release && pkg_install suricata ;;
    *) return 1 ;;
  esac >/dev/null 2>&1 || true
  have suricata && have suricata-update
}

# point_ids 讓 scrubd 讀取告警檔；管理者填過其他位置時不更動。
point_ids() {
  if set_conf suricata eve_file '""' "\"$1\""; then CONF_CHANGED=1; fi
}

# install_ids 安裝封包規則偵測：獨立的 Suricata 服務、每日更新的 ET Open 規則，並接上 scrubd。
# 任何一步失敗都不影響其他防護。
install_ids() {
  ((USE_IDS)) || return 0
  local dir=$HERE mem u
  [[ -f $dir/scrubd-suricata ]] || dir=$HERE/deploy
  if [[ ! -f $IDS_BIN ]] && ids_in_use; then
    info "這台主機已有自行設定的 Suricata，保留原本的設定"
    if [[ -r /var/log/suricata/eve.json ]]; then point_ids /var/log/suricata/eve.json; fi
    return 0
  fi
  mem=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)
  if ((mem < IDS_MIN_KB)); then warn "記憶體不到 2 GB，不安裝封包規則偵測（Suricata）；其他功能不受影響"; return 0; fi
  if [[ ! -f $dir/scrubd-suricata ]] || ! ids_package; then
    warn "無法安裝 Suricata（套件庫沒有提供或連不上），暫時沒有封包規則偵測；其他功能不受影響"
    return 0
  fi
  # 發行版的服務只監看 eth0 且沒有規則，由本系統的服務取代。
  systemctl disable --quiet --now suricata.service 2>/dev/null || true
  install -d -m 755 /usr/local/sbin
  install -m 755 "$dir/scrubd-suricata" "$IDS_BIN"
  for u in "$dir"/scrubd-suricata*.service "$dir"/scrubd-suricata*.timer; do install -m 644 "$u" /etc/systemd/system/; done
  if have restorecon; then restorecon "$IDS_BIN" /etc/systemd/system/scrubd-suricata* || true; fi
  systemctl daemon-reload
  systemctl try-restart scrubd-suricata.service || true
  if ! systemctl enable --quiet scrubd-suricata-refresh.timer || ! systemctl restart scrubd-suricata-refresh.timer; then
    warn "封包規則偵測無法啟動，請執行 journalctl -u scrubd-suricata 檢查"
    return 0
  fi
  point_ids "$IDS_EVE"
  info "已安裝封包規則偵測（Suricata），正在背景下載規則，約幾分鐘後生效"
}

# remove_ids 移除本系統的 Suricata 服務；發行版的套件與設定不更動。
remove_ids() {
  [[ -f $IDS_BIN ]] || return 0
  systemctl disable --quiet --now scrubd-suricata-refresh.timer 2>/dev/null || true
  systemctl stop scrubd-suricata-refresh.service scrubd-suricata-rules.service scrubd-suricata.service 2>/dev/null || true
  rm -f -- "$IDS_BIN" /etc/systemd/system/scrubd-suricata{,-rules,-refresh}.service /etc/systemd/system/scrubd-suricata-refresh.timer
}

# install_rdp 安裝堡壘機 RDP 需要的 guacd。設定檔預設就指向 127.0.0.1:4822，不需要再填。
# 發行版套件太舊且有已知漏洞，因此使用隨附的官方版本；失敗不影響其他功能。
install_rdp() {
  local dir=$HERE dist=${PAYLOAD%/*} name sum
  [[ -f $dir/scrubd-guacd.service ]] || dir=$HERE/deploy
  name=guacd-${PAYLOAD##*/scrubd-}.tar.xz
  if [[ ! -f $dist/$name || ! -f $dir/scrubd-guacd.service ]]; then info "這個 CPU 沒有隨附 guacd，需要 RDP 時請自行安裝"; return 0; fi
  sum=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1 }' "$dist/SHA256SUMS")
  [[ $(sha256sum "$dist/$name" | cut -d' ' -f1) == "$sum" ]] || die "$name 的雜湊值不符，請重新下載"
  # 內容相同就不重新啟動，避免中斷使用中的遠端桌面。
  if [[ -f $RDP_UNIT && $(cat "$RDP_ROOT.sum" 2>/dev/null) == "$sum" ]] && cmp -s "$dir/scrubd-guacd.service" "$RDP_UNIT"; then return 0; fi
  if [[ ! -f $RDP_UNIT ]] && listening 127.0.0.1:4822; then info "4822 埠已有 guacd 在執行，沿用現有的"; return 0; fi
  if ! { install -d -m 755 "${RDP_ROOT%/*}" && rm -rf -- "$RDP_ROOT.new" && install -d -m 755 "$RDP_ROOT.new" &&
    tar -xJf "$dist/$name" -C "$RDP_ROOT.new" --no-same-owner && chmod -R u=rwX,go=rX "$RDP_ROOT.new"; }; then
    rm -rf -- "$RDP_ROOT.new"
    warn "無法解開 guacd，暫時不能使用堡壘機的 RDP；其他功能不受影響"
    return 0
  fi
  systemctl stop scrubd-guacd.service 2>/dev/null || true
  rm -rf -- "$RDP_ROOT"
  mv "$RDP_ROOT.new" "$RDP_ROOT"
  echo "$sum" >"$RDP_ROOT.sum"
  install -m 644 "$dir/scrubd-guacd.service" "$RDP_UNIT"
  # SELinux：讓 systemd 可以執行這個目錄內的程式。
  if have chcon && [[ -e /sys/fs/selinux/enforce ]]; then chcon -R -t bin_t "$RDP_ROOT" || true; fi
  systemctl daemon-reload
  if ! systemctl enable --quiet --now scrubd-guacd.service; then warn "guacd 無法啟動，暫時不能使用堡壘機的 RDP；請執行 journalctl -u scrubd-guacd 檢查"; fi
}

# remove_rdp 移除 guacd。
remove_rdp() {
  [[ -f $RDP_UNIT ]] || return 0
  systemctl disable --quiet --now scrubd-guacd.service 2>/dev/null || true
  rm -rf -- "$RDP_ROOT" "$RDP_ROOT.sum" "$RDP_UNIT"
  rmdir "${RDP_ROOT%/*}" 2>/dev/null || true
}

# ensure_ppp 補齊 PPPoE 撥號、QoS 與 RDP 需要的套件。並非每台主機都用得到，因此失敗時只提醒。
ensure_ppp() {
  local need pkg lost
  for need in $(optional_needs); do
    pkg=$(pkg_for "$need")
    if [[ -z $pkg || -z $PM ]] || ! pkg_install "$pkg"; then
      case $need in tc) lost="QoS 頻寬分配" ;; xz) lost="堡壘機的 RDP" ;; *) lost="PPPoE 撥號" ;; esac
      warn "無法安裝 ${pkg:-$need}，暫時不能使用 $lost；其他功能不受影響"
    fi
  done
}

# wan_sysctl 設定多線路需要的核心選項：線路標記要納入來源檢查，健康檢查要能使用 ping。
wan_sysctl() {
  local low
  read -r low _ </proc/sys/net/ipv4/ping_group_range || low=1
  {
    echo "# scrubd 多線路（SD-WAN）需要的核心設定，由安裝腳本產生。"
    echo "net.ipv4.conf.all.src_valid_mark = 1"
    # 多數發行版已允許所有群組；只在 root 不能使用時才更動。
    if ((low > 0)) || grep -qs '^net.ipv4.ping_group_range' "$WAN_SYSCTL"; then echo "net.ipv4.ping_group_range = 0 0"; fi
  } >"$WAN_SYSCTL.new"
  chmod 644 "$WAN_SYSCTL.new"
  mv -f "$WAN_SYSCTL.new" "$WAN_SYSCTL"
  sysctl -q -p "$WAN_SYSCTL" || warn "部分核心設定沒有生效，請檢查 $WAN_SYSCTL"
}

# guard_sysctl 設定抵擋 DoS 需要的核心選項。閘道與單機模式都適用，不影響轉送與路由。
guard_sysctl() {
  cat >"$GUARD_SYSCTL.new" <<'EOF'
# scrubd DoS 防護需要的核心設定，由安裝腳本產生，升級時會更新；要調整時請另外建立編號較大的檔案。
# SYN 洪水時不耗用連線佇列，並加大等待中的連線數。
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.core.somaxconn = 8192
net.ipv4.tcp_synack_retries = 3
# 途中設備不回報「封包過大」時，本機自己的連線會自動改用較小的封包。
net.ipv4.tcp_mtu_probing = 1
# 不回應廣播 ping，不接受由傳送端指定路徑的封包。
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.send_redirects = 0
# 未完成的連線儘快釋放。核心還沒載入連線追蹤時會略過。
net.netfilter.nf_conntrack_tcp_timeout_syn_recv = 30
net.netfilter.nf_conntrack_tcp_timeout_syn_sent = 60
EOF
  chmod 644 "$GUARD_SYSCTL.new"
  mv -f "$GUARD_SYSCTL.new" "$GUARD_SYSCTL"
  # 連線追蹤的選項要先載入模組才存在。
  modprobe nf_conntrack 2>/dev/null || true
  sysctl -e -q -p "$GUARD_SYSCTL" || warn "部分核心設定沒有生效，請檢查 $GUARD_SYSCTL"
}

# dialed 判斷目前是否有 PPPoE 連線由線路服務維持。
dialed() { compgen -G "$DATA/wan/pppoe-*.options" >/dev/null; }

# start_wan 啟動線路服務，或在換版後重新啟動。固定 IP 與 DHCP 的位址在重新啟動時會保留；
# PPPoE 會斷線重撥，管理者可能正透過它連線，因此交由管理者決定時間。
start_wan() {
  if systemctl is-active --quiet scrubd-wan && dialed; then
    warn "PPPoE 線路使用中，撥號服務仍是舊版。方便短暫斷線時請執行：sudo systemctl restart scrubd-wan"
    return
  fi
  systemctl restart scrubd-wan || warn "線路服務沒有正常啟動，請執行 journalctl -u scrubd-wan 檢查"
}

# start_host 啟動主機維護服務，升級時換成新版。失敗不影響防護，因此只提醒。
start_host() {
  [[ -f $HOST_UNIT ]] || return 0
  systemctl daemon-reload
  systemctl restart scrubd-host || { warn "主機維護服務沒有正常啟動，請執行 journalctl -u scrubd-host 檢查"; return 0; }
  # 已關閉登入的主機，操作畫面也要換成新版；沒有關閉登入時不會有執行中的畫面。
  systemctl try-restart 'scrubd-console@*.service' || true
}

# start_dns 啟動 DNS 服務，或在換版後重新啟動；AdGuard Home 會一起重新啟動，DNS 中斷約一兩秒。
start_dns() {
  systemctl restart scrubd-dns || warn "DNS 服務沒有正常啟動，請執行 journalctl -u scrubd-dns 檢查"
}

# installed_version 顯示指定執行檔的版本號；無法執行時顯示空白。
installed_version() { "$1" version 2>/dev/null | awk '{print $2}' || true; }

# older 判斷版本 $1 是否比 $2 舊。
older() { [[ $1 != "$2" && $(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1) == "$1" ]]; }

# stage_binary 把新執行檔放到目標旁邊並再次核對，換版時只需要改名，不會留下寫到一半的檔案。
stage_binary() {
  mkdir -p /usr/local/bin
  NEWBIN=$(mktemp "$BIN.new.XXXXXX")
  cat -- "$PAYLOAD" >"$NEWBIN"
  [[ $(sha256sum "$NEWBIN" | cut -d' ' -f1) == "$PAYLOAD_SUM" ]] || die "複製後的執行檔雜湊值不符"
  chmod 755 "$NEWBIN"
  if have restorecon; then restorecon "$NEWBIN" || true; fi
  NEW_VER=$(installed_version "$NEWBIN")
  [[ -n $NEW_VER ]] || die "新執行檔無法在這台主機執行"
}

# check_unit 確認既有服務使用預設設定檔；自訂位置的安裝不自動處理，避免改錯檔案。
check_unit() {
  [[ -f $UNIT ]] || return 0
  grep -q -- "$CONF" "$UNIT" || die "現有服務使用其他位置的設定檔，請依說明書手動升級"
}

# backup_current 保存目前的執行檔、設定與規則，並只保留最近幾份。
backup_current() {
  mkdir -p "$BACKUPS"
  chmod 700 "$BACKUPS"
  BACKUP=$(mktemp -d "$BACKUPS/$(date +%Y%m%d-%H%M%S)-${OLD_VER:-unknown}.XXXX")
  cp -a "$BIN" "$BACKUP/scrubd"
  if [[ -d /etc/scrubd ]]; then cp -a /etc/scrubd "$BACKUP/etc"; fi
  if [[ -f $UNIT ]]; then cp -a "$UNIT" "$BACKUP/scrubd.service"; fi
  if [[ -f $WAN_UNIT ]]; then cp -a "$WAN_UNIT" "$BACKUP/scrubd-wan.service"; fi
  if [[ -f $HOST_UNIT ]]; then cp -a "$HOST_UNIT" "$BACKUP/scrubd-host.service"; fi
  if [[ -f $DNS_UNIT ]]; then cp -a "$DNS_UNIT" "$BACKUP/scrubd-dns.service"; fi
  local f
  for f in policy.json web.json engine.json sdwan.json qos.json netguard.json; do
    if [[ -f $DATA/$f ]]; then cp -a "$DATA/$f" "$BACKUP/$f"; fi
  done
  # 代理的根憑證遺失時，所有主機都要重新註冊，因此一併備份。復原舊版時不還原這些資料，避免蓋掉新的案件與註冊。
  for f in edr cases notify.json notify-limits.json; do
    if [[ -e $DATA/$f ]]; then cp -a "$DATA/$f" "$BACKUP/$f"; fi
  done
  info "已備份到 $BACKUP"
  local old
  while read -r old; do rm -rf -- "${BACKUPS:?}/$old"; done < <(ls -1 "$BACKUPS" | sort -r | tail -n +$((KEEP_BACKUPS + 1)))
}

# rollback 換版失敗時恢復原本的執行檔、服務與規則。
rollback() {
  SWAPPED=0
  warn "新版無法正常執行，恢復成 ${OLD_VER:-原本的版本}"
  systemctl stop scrubd || true
  cp -a "$BACKUP/scrubd" "$BIN.old" && mv -f "$BIN.old" "$BIN"
  if [[ -f $BACKUP/scrubd.service ]]; then cp -a "$BACKUP/scrubd.service" "$UNIT"; fi
  if [[ -f $HOST_UNIT && ! -f $BACKUP/scrubd-host.service ]]; then # 原本的版本沒有主機維護服務
    systemctl disable --now scrubd-host 2>/dev/null || true
    rm -f -- "$HOST_UNIT" /etc/systemd/system/scrubd-update@.service /etc/systemd/system/scrubd-console@.service
  fi
  if [[ -f $BACKUP/scrubd-wan.service ]]; then
    cp -a "$BACKUP/scrubd-wan.service" "$WAN_UNIT"
  elif [[ -f $WAN_UNIT ]]; then # 原本的版本沒有線路服務
    systemctl disable --now scrubd-wan 2>/dev/null || true
    rm -f -- "$WAN_UNIT"
  fi
  if [[ -f $BACKUP/scrubd-dns.service ]]; then
    cp -a "$BACKUP/scrubd-dns.service" "$DNS_UNIT"
  elif [[ -f $DNS_UNIT ]]; then # 原本的版本沒有 DNS 服務
    systemctl disable --now scrubd-dns 2>/dev/null || true
    rm -f -- "$DNS_UNIT"
  fi
  local f
  for f in policy.json web.json engine.json sdwan.json qos.json netguard.json; do
    if [[ -f $BACKUP/$f ]]; then cp -a "$BACKUP/$f" "$DATA/$f"; fi
  done
  systemctl daemon-reload
  if ((WAS_ACTIVE)); then
    start_host
    if [[ -f $WAN_UNIT ]]; then start_wan; fi
    if [[ -f $DNS_UNIT ]]; then start_dns; fi
    systemctl restart scrubd || true
    if healthy; then warn "已恢復原本的版本並重新啟動"; else warn "原本的版本也無法啟動，請執行 journalctl -u scrubd 檢查"; fi
  fi
}

# on_exit 清理暫存檔；換版途中發生錯誤時自動復原。
on_exit() {
  local code=$?
  trap - EXIT
  set +e
  [[ -n $NEWBIN && -f $NEWBIN ]] && rm -f -- "$NEWBIN"
  ((SWAPPED)) && rollback
  exit "$code"
}

# admin_address 從設定檔讀出管理介面的位址；停用時顯示空白。
admin_address() {
  awk '/^[^ #]/ { in_admin = ($1 == "admin:") }
    in_admin && $1 == "enabled:" { on = $2 }
    in_admin && $1 == "listen:" { gsub(/"/, "", $2); addr = $2 }
    END { if (on == "true") print addr }' "$CONF"
}

# listening 判斷本機的某個位址能否連線。
listening() {
  local host=${1%:*} port=${1##*:}
  host=${host#[}; host=${host%]}
  [[ -n $host && $host != 0.0.0.0 && $host != "::" ]] || host=127.0.0.1
  timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$host" "$port" 2>/dev/null
}

# healthy 等待服務就緒：執行的是新程式、規則表存在、管理介面可連線，且持續執行。
# 啟動時會先載入國家與 ASN 資料，較慢的設備可能需要一兩分鐘，因此等待時間放寬；程式反覆結束時才會提早判定失敗。
healthy() {
  local i addr restarts before pid=""
  addr=$(admin_address)
  # 較舊的 systemd 在手動重新啟動後不會把重試次數歸零，因此只計算增加的次數。
  before=$(systemctl show -p NRestarts scrubd)
  for ((i = 0; i < 240; i++)); do
    sleep 1
    # systemd 會自動重試；連續失敗三次才判定無法執行。
    restarts=$(systemctl show -p NRestarts scrubd)
    ((${restarts#*=} - ${before#*=} < 3)) || return 1
    ! systemctl is-failed --quiet scrubd || return 1
    systemctl is-active --quiet scrubd || continue
    nft list table inet scrubd >/dev/null 2>&1 || continue
    if [[ -n $addr ]] && ! listening "$addr"; then continue; fi
    # 就緒後再觀察幾秒，確認不是啟動後馬上結束。
    pid=$(systemctl show -p MainPID scrubd)
    sleep 4
    [[ $(systemctl show -p MainPID scrubd) == "$pid" ]] || continue
    # 執行中的必須是目前安裝的執行檔，而不是換版前留下的程序。
    [[ $(readlink "/proc/${pid#*=}/exe" 2>/dev/null) == "$BIN" ]] && return 0
  done
  return 1
}

# ssh_client 找出目前 SSH 連線的來源 IP；sudo 會清掉環境變數，因此沿著父程序往上找。
ssh_client() {
  local pid=$$ v
  while ((pid > 1)); do
    v=$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=\([^ ]*\) .*/\1/p' | head -n1) || v=""
    if [[ -n $v ]]; then printf '%s' "$v"; return; fi
    pid=$(awk '/^PPid:/ { print $2 }' "/proc/$pid/status" 2>/dev/null) || return 0
    [[ -n $pid ]] || return 0
  done
}

# ask_allow 沒有指定允許名單時，加入目前連線的 IP。
# 閘道會拒絕外部主動連入，沒有加入時，管理者可能再也無法從外部登入；因此無法詢問時也會自動加入。
ask_allow() {
  ((${#ALLOW[@]} == 0)) || return 0
  local ip answer=""
  ip=$(ssh_client)
  if [[ -n $ip ]] && valid_ip "$ip"; then
    if [[ -t 0 ]]; then read -r -p "把你目前的連線來源 $ip 加入允許名單？[Y/n] " answer; fi
    if [[ ! $answer =~ ^[Nn] ]]; then
      ALLOW+=("$ip")
      info "已把目前的連線來源 $ip 加入允許名單，可以在管理介面的「系統設定」修改"
      return 0
    fi
  fi
  if ((HOST_ONLY)); then
    warn "允許名單是空的。關閉觀察模式前，請先在管理介面的「系統設定」加入管理用 IP"
  else
    warn "允許名單是空的。閘道會拒絕外部主動連入，之後只能從內部網路或主機的螢幕登入；要從外部管理請加上 --allow <你的 IP>"
  fi
}

# create_config 建立設定檔，並填入允許名單與執行模式。
create_config() {
  local list
  if ((PACKAGED)); then
    # apt 會把畫面內容寫進記錄檔，因此密碼與動態碼密鑰只存到 root 才能讀的檔案（umask 077）。
    mkdir -p "${LOGIN_FILE%/*}"
    "$BIN" init >"$LOGIN_FILE.new" || { rm -f -- "$LOGIN_FILE.new"; die "無法建立設定檔"; }
    mv -f "$LOGIN_FILE.new" "$LOGIN_FILE"
  else
    "$BIN" init
  fi
  if ((${#ALLOW[@]})); then
    # 允許名單的格式是網段，單一 IP 要補上長度。
    list=$(for ip in "${ALLOW[@]}"; do
      case $ip in */*) ;; *:*) ip+=/128 ;; *) ip+=/32 ;; esac
      printf '"%s", ' "$ip"
    done)
    sed -i "s|^  allowlist: \[\]|  allowlist: [${list%, }]|" "$CONF"
    grep -qF "allowlist: [${list%, }]" "$CONF" || die "無法寫入允許名單，請手動編輯 $CONF"
  fi
  if ((HOST_ONLY)); then
    sed -i 's/^  mode: gateway\b/  mode: host/' "$CONF"
    grep -q '^  mode: host' "$CONF" || die "無法改為只保護本機，請手動把 $CONF 的 scrub.mode 改為 host"
  fi
}

# enable_gateway 開啟封包轉送並改用閘道模式。
enable_gateway() {
  local src=$HERE/99-scrubd.conf
  [[ -f $src ]] || src=$HERE/deploy/99-scrubd.conf
  [[ -f $src ]] || die "找不到 99-scrubd.conf"
  info "開啟封包轉送"
  # 先載入連線追蹤模組，否則開機時無法設定連線數上限。
  echo nf_conntrack >"$MODULES"
  modprobe nf_conntrack || true
  # 已存在的檔案可能調整過，不覆蓋。
  if [[ ! -f $SYSCTL ]]; then cat -- "$src" >"$SYSCTL"; fi
  chmod 644 "$MODULES" "$SYSCTL"
  sysctl -q -p "$SYSCTL" || warn "部分核心設定沒有生效，請檢查 $SYSCTL"
  sed -i 's/^  mode: host\b/  mode: gateway/' "$CONF"
  grep -q '^  mode: gateway' "$CONF" || die "無法改為閘道模式，請手動把 $CONF 的 scrub.mode 改為 gateway"
}

# install_unit 重新產生服務設定；自訂內容請放在 scrubd.service.d，不會被覆蓋。
install_unit() {
  if [[ -f $UNIT ]]; then "$BIN" service uninstall >/dev/null; fi
  "$BIN" service install >/dev/null
  # 主程式的 uninstall 會一併移除線路服務，執行中的線路不受影響；install 會重新建立兩者。
}

# link_command 建立指令連結，讓 sudo scrubd 在所有發行版都能使用；不覆蓋別人的檔案。
link_command() {
  if [[ -L $LINK || ! -e $LINK ]]; then ln -sfn "$BIN" "$LINK"; else warn "$LINK 已存在且不是本程式建立的，已略過"; fi
}

# notes 依主機環境提醒需要自行確認的事項。
notes() {
  if systemctl is-active --quiet firewalld 2>/dev/null; then
    info "firewalld 正在執行。啟用的功能會自動放行所需的連接埠；當閘道時，內部網路上網的流量也會自動放行"
  fi
  if have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
    info "ufw 正在執行。啟用的功能會自動放行所需的連接埠；當閘道時，內部網路上網的流量也會自動放行"
  fi
  if ! timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q yes; then
    warn "系統時間尚未完成校時。誤差超過 30 秒時，動態碼會無法登入"
  fi
  has_module nft_queue || warn "核心沒有 nft_queue，無法使用應用程式控制；其他功能不受影響"
}

# do_check 只檢查環境，不做變更。
do_check() {
  local need_list ver
  ver=$([[ -x $BIN ]] && installed_version "$BIN" || true)
  need_list=$(missing_needs | while read -r n; do pkg_for "$n"; done)
  echo "系統：$OS_NAME，$(uname -m)，核心 $(uname -r)"
  echo "套件管理程式：${PM:-不支援}"
  echo "已安裝版本：${ver:-尚未安裝}"
  echo "缺少的套件：${need_list:-沒有}"
  ver=$(gpu_vendors)
  echo "顯示卡：${ver:-沒有偵測到可用於加速的顯示卡}"
  notes
}

# do_uninstall 移除程式與服務，保留設定與記錄。
do_uninstall() {
  [[ ! -f $HOST_LOCK ]] || die "主機已關閉登入。請先在主機螢幕的操作畫面選擇「恢復主機登入」，再移除本系統，否則將無法管理這台主機"
  if [[ -f $HOST_UNIT && -x $BIN ]]; then "$BIN" host remove; fi
  systemctl stop scrubd scrubd-wan scrubd-dns 2>/dev/null || true
  # 服務正常停止時已經收回放行；這裡處理異常結束的殘留。舊版沒有這個指令，失敗可以忽略。
  if [[ -x $BIN ]]; then "$BIN" ports-clear 2>/dev/null || true; fi
  if [[ -f $UNIT && -x $BIN ]]; then "$BIN" service uninstall >/dev/null; fi
  remove_gpu
  remove_ids
  remove_rdp
  rm -f -- "$UNIT" "$WAN_UNIT" "$DNS_UNIT" "$WAN_SYSCTL" "$GUARD_SYSCTL" "$BIN" "$AGENTS"/scrubd-agent-*
  rmdir "$AGENTS" "${AGENTS%/*}" 2>/dev/null || true
  if [[ $(readlink "$LINK" 2>/dev/null) == "$BIN" ]]; then rm -f -- "$LINK"; fi
  systemctl daemon-reload
  if have nft && nft list table inet scrubd >/dev/null 2>&1; then nft delete table inet scrubd; fi
  if have nft && nft list table inet scrubd_wan >/dev/null 2>&1; then nft delete table inet scrubd_wan; fi
  if have nft && nft list table inet scrubd_guard >/dev/null 2>&1; then nft delete table inet scrubd_guard; fi
  # 服務正常停止時會自行清除 QoS；這裡處理異常結束的殘留。先移除規則表，流量才不會送往已移除的介面。
  if have nft && nft list table inet scrubd_qos >/dev/null 2>&1; then nft delete table inet scrubd_qos; fi
  local dev
  for dev in scrubdqos scrubdqosup; do if [[ -d /sys/class/net/$dev ]]; then ip link del dev "$dev" || true; fi; done
  info "已移除 scrubd。設定、記錄與備份仍保留在 /etc/scrubd、$DATA 與 $BACKUPS"
  if [[ -f $SYSCTL ]]; then info "封包轉送設定仍保留；不再當作閘道時，請刪除 $SYSCTL 與 $MODULES 並重新開機"; fi
}

# up_to_date 判斷程式、服務與設定是否都已是這份版本，不需要再換。
up_to_date() {
  [[ -f $BIN && -f $UNIT && -f $WAN_UNIT && -f $DNS_UNIT && -f $HOST_UNIT && -f $CONF ]] || return 1
  [[ $(sha256sum "$BIN" | cut -d' ' -f1) == "$PAYLOAD_SUM" ]] || return 1
  if ((GATEWAY)); then [[ -f $SYSCTL ]] && grep -q '^  mode: gateway' "$CONF"; fi
}

# keep_current 已是最新版時只確認服務正常，不重新啟動，避免防護中斷。
keep_current() {
  info "scrubd $NEW_VER 已是最新版本，不需要更換"
  link_command
  if ((WAS_ACTIVE)) && ! nft list table inet scrubd >/dev/null 2>&1; then
    warn "防護規則不存在，重新啟動服務"
    systemctl restart scrubd
    healthy || die "服務沒有正常啟動，請執行 journalctl -u scrubd 檢查"
  fi
  ((WAS_ACTIVE)) || warn "服務目前沒有執行。啟動請執行：sudo systemctl start scrubd"
  install_gpu
  install_rdp
  install_ids
  if ((CONF_CHANGED && WAS_ACTIVE)); then
    info "重新啟動 scrubd，接上封包規則偵測"
    systemctl restart scrubd
    healthy || die "服務沒有正常啟動，請執行 journalctl -u scrubd 檢查"
  fi
  notes
}

# do_install 全新安裝或升級。
do_install() {
  info "系統：$OS_NAME，$(uname -m)"
  find_payload
  check_unit
  OLD_VER=""
  WAS_ACTIVE=0
  local had_unit=0
  # 安裝光碟已先放好程式與服務檔，但還沒有啟動過；第一次開機仍要走完整的全新安裝流程。
  if ((!FIRST_BOOT)); then
    if [[ -f $UNIT ]]; then had_unit=1; fi
    if [[ -x $BIN ]]; then OLD_VER=$(installed_version "$BIN"); fi
  fi
  if systemctl is-active --quiet scrubd; then WAS_ACTIVE=1; fi
  stage_binary
  if [[ -n $OLD_VER ]] && older "$NEW_VER" "$OLD_VER" && ((!FORCE)); then
    die "已安裝的 $OLD_VER 比這份 $NEW_VER 新。確定要換成舊版時請加上 --force"
  fi
  ensure_deps
  ensure_ppp
  # 先用新版檢查舊設定，沒有通過就完全不更動目前的服務。
  if [[ -f $CONF ]]; then
    "$NEWBIN" check >/dev/null || die "現有設定檔沒有通過 $NEW_VER 的檢查，目前的程式與服務沒有變更"
    if ((!FIRST_BOOT)) && up_to_date; then install_agents; keep_current; return; fi
  else
    ask_allow
  fi
  if ((!FIRST_BOOT)) && [[ -f $BIN ]]; then
    backup_current
    SWAPPED=1
  fi
  if [[ -n $OLD_VER ]]; then info "從 $OLD_VER 換成 $NEW_VER"; else info "安裝 scrubd $NEW_VER"; fi
  mv -f "$NEWBIN" "$BIN"
  install_agents
  local fresh=0
  if [[ ! -f $CONF ]]; then
    create_config
    fresh=1
    # 全新安裝預設取代路由器；升級時維持原本的模式。
    if ((!HOST_ONLY)); then GATEWAY=1; fi
  fi
  if ((GATEWAY)); then enable_gateway; fi
  link_command
  install_rdp
  install_ids
  "$BIN" check >/dev/null
  install_unit
  wan_sysctl
  guard_sysctl
  # 升級時維持原本的狀態：管理者刻意停用的服務不擅自啟動。
  if ((START)) && ((!had_unit || WAS_ACTIVE)); then
    info "啟動服務"
    start_wan
    start_dns
    systemctl restart scrubd
    if ! healthy; then
      journalctl -u scrubd -n 20 --no-pager >&2 || true
      die "服務沒有正常啟動，請看上方的記錄"
    fi
    info "scrubd $NEW_VER 已正常執行"
    start_host
  else
    info "已安裝 scrubd $NEW_VER，服務尚未啟動。啟動請執行：sudo systemctl start scrubd"
  fi
  SWAPPED=0
  install_gpu
  notes
  if [[ ! -f $HOST_LOCK ]]; then
    info "系統會在每天 03:30 自動更新套件與核心；換用新核心前會先請你確認。時間與開關在「系統 → 主機維護」"
    info "root 與其他帳號目前仍可登入。確認能直接開啟管理介面後，請到「系統 → 主機維護」關閉主機登入"
  fi
  if ((fresh)); then
    echo
    echo "接下來在自己的電腦執行下列指令，再用瀏覽器開啟 https://127.0.0.1:9443 ："
    echo "  ssh -L 9443:127.0.0.1:9443 你的帳號@這台主機"
    if ((PACKAGED)); then
      echo "帳號、密碼與驗證器資料請執行 sudo cat $LOGIN_FILE 查看，保存後請刪除該檔案。"
    else
      echo "帳號、密碼與驗證器資料在上方，只會顯示這一次。"
    fi
  fi
}

# main 是進入點。整份腳本讀取完才開始執行，避免檔案不完整時只跑一半。
main() {
  parse_args "$@"
  detect_system
  if [[ $ACTION == check ]]; then do_check; return; fi
  ((EUID == 0)) || die "請用 sudo 執行"
  exec 9>/run/scrubd-install.lock
  if have flock; then flock -n 9 || die "另一個安裝程序正在執行"; fi
  trap on_exit EXIT
  if [[ $ACTION == uninstall ]]; then do_uninstall; else do_install; fi
}

main "$@"
exit 0
