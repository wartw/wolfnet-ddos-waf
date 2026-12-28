#!/usr/bin/env bash
# 在測試用的虛擬機內執行：安裝、檢查各元件、移除。會更動系統，不要在正式主機執行。
# 用法：sudo test-guest.sh <scrubd 的 .tar.gz 或 .deb> [舊版 .tar.gz]；有舊版時先安裝舊版，再測試升級。
set -Eeuo pipefail
export PATH=$PATH:/usr/local/bin:/usr/sbin
trap 'echo "::error::第 $LINENO 行失敗"; journalctl --no-pager -n 80 -u "scrubd*"; command -v ausearch >/dev/null && ausearch -m avc -ts boot 2>/dev/null | tail -n 20' ERR

ok() { local what=$1; shift; "$@" || { echo "::error::$what"; return 1; }; echo "通過：$what"; }

old=${2:-}
if [[ -n $old ]]; then
  echo "== 安裝舊版"
  mkdir /tmp/old
  tar xzf "$old" -C /tmp/old
  /tmp/old/scrubd/install.sh </dev/null >/tmp/old.log 2>&1 || { tail -n 60 /tmp/old.log; exit 1; }
  ok "舊版執行中" systemctl is-active --quiet scrubd
  old_version=$(scrubd version)
  mode=$(grep -E '^ *mode:' /etc/scrubd/scrubd.yaml)
  sed -i 's/^  strikes: 3 /  strikes: 4 /' /etc/scrubd/scrubd.yaml
  hash=$(grep -E '^ *password_hash: ".+"' /etc/scrubd/scrubd.yaml)
fi
set -- "$1"

echo "== 安裝"
case $1 in
  *.deb) apt-get update -qq
    # Debian 12 的 Suricata 只在官方 backports
    if grep -q bookworm /etc/os-release; then set -- "$1" -t bookworm-backports; fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" >/tmp/install.log 2>&1 || { tail -n 60 /tmp/install.log; exit 1; } ;;
  *) mkdir /tmp/x; tar xzf "$1" -C /tmp/x; /tmp/x/scrubd/install.sh </dev/null >/tmp/install.log 2>&1 || { tail -n 60 /tmp/install.log; exit 1; } ;;
esac
grep -E '==>|警告' /tmp/install.log
ok "服務執行中" systemctl is-active --quiet scrubd scrubd-wan
if [[ -n $old ]]; then
  ok "已從 $old_version 換成 $(scrubd version)" test "$old_version" != "$(scrubd version)"
  ok "執行中的是新版" test "$(readlink "/proc/$(systemctl show -p MainPID --value scrubd)/exe")" = /usr/local/bin/scrubd
  ok "運作模式不變" test "$mode" = "$(grep -E '^ *mode:' /etc/scrubd/scrubd.yaml)"
  ok "修改過的設定仍保留" grep -q '^  strikes: 4 ' /etc/scrubd/scrubd.yaml
  ok "管理帳號不變" test "$hash" = "$(grep -E '^ *password_hash: ".+"' /etc/scrubd/scrubd.yaml)"
  ok "升級前有備份" test -n "$(ls /var/backups/scrubd)"
fi
ok "管理介面有回應" curl -ksSf -o /dev/null https://127.0.0.1:9443/
ok "guacd 執行中" systemctl is-active --quiet scrubd-guacd
ok "guacd 可載入 RDP 模組" python3 -c 'import socket
s = socket.create_connection(("127.0.0.1", 4822), 5); s.settimeout(10); s.sendall(b"6.select,3.rdp;"); assert s.recv(100).startswith(b"4.args,")'
ok "設定檔指向 Suricata" grep -q 'eve_file: "/var/log/scrubd-suricata/eve.json"' /etc/scrubd/scrubd.yaml

echo "== Suricata 規則與告警"
for _ in $(seq 120); do systemctl is-active --quiet scrubd-suricata && break; sleep 3; done
ok "Suricata 執行中" systemctl is-active --quiet scrubd-suricata
ok "不是以 root 執行" test "$(ps -o user= -p "$(systemctl show -p MainPID --value scrubd-suricata)")" != root
# 對外送出含有 root 身分字串的封包，會觸發公開規則 2100498；送到預設閘道，不影響外部網站。載入規則約需一分鐘，因此重試。
gw=$(ip -4 route show default | awk '{ print $3; exit }')
for _ in $(seq 60); do
  echo 'uid=0(root) gid=0(root) groups=0(root)' >"/dev/udp/$gw/9" || true
  sleep 3
  grep -qs '"signature_id":2100498' /var/log/scrubd-suricata/eve.json && break
done
ok "偵測到測試攻擊" grep -q '"signature_id":2100498' /var/log/scrubd-suricata/eve.json
ok "scrubd 正在讀取告警" bash -c 'ls -l /proc/$(systemctl show -p MainPID --value scrubd)/fd | grep -q scrubd-suricata/eve.json'

echo "== 移除"
case $1 in *.deb) apt-get remove -y scrubd >/dev/null ;; *) /tmp/x/scrubd/install.sh --uninstall ;; esac
ok "服務已移除" bash -c '! ls /etc/systemd/system/scrubd* 2>/dev/null | grep -q .'
ok "設定仍保留" test -s /etc/scrubd/scrubd.yaml
echo "全部通過"
