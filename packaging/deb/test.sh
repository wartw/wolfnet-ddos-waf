#!/usr/bin/env bash
# 在真正執行 systemd 的主機上測試 DEB：安裝、升級、移除。會更動系統，只在測試機執行。
# 用法：sudo packaging/deb/test.sh <舊版 DEB> <新版 DEB>
set -Eeuo pipefail

OLD=$(readlink -f -- "$1")
NEW=$(readlink -f -- "$2")
readonly CONF=/etc/scrubd/scrubd.yaml LOGIN=/etc/scrubd/initial-login.txt
trap 'echo "::error::第 $LINENO 行失敗"; journalctl --no-pager -n 60 -u "scrubd*" || true' ERR

# ok 執行檢查並顯示項目。
ok() { local what=$1; shift; "$@" || { echo "::error::$what"; return 1; }; echo "通過：$what"; }
version() { scrubd version | awk '{ print $2 }'; }
install_deb() { DEBIAN_FRONTEND=noninteractive apt-get install -y "$1" | tee /tmp/apt.txt; }

apt-get update -qq
echo "== 全新安裝"
install_deb "$OLD"
ok "版本正確" test "$(version)" = "$(dpkg-deb -f "$OLD" Version)"
ok "服務執行中" systemctl is-active --quiet scrubd scrubd-wan
ok "登入資料只有 root 能讀" test "$(stat -c '%a %U' "$LOGIN")" = "600 root"
password=$(sed -n 's/^ *密碼：//p' "$LOGIN")
ok "登入資料有密碼" test ${#password} -ge 12
for f in /tmp/apt.txt /var/log/apt/term.log /var/log/dpkg.log; do ok "$f 沒有密碼" bash -c '! grep -qF -- "$1" "$2"' _ "$password" "$f"; done
ok "管理介面有回應" curl -ksSf -o /dev/null https://127.0.0.1:9443/
ok "設定檔指向 Suricata" grep -q 'eve_file: "/var/log/scrubd-suricata/eve.json"' "$CONF"
ok "發行版的 Suricata 服務已停用" bash -c '! systemctl is-active --quiet suricata'

echo "== 堡壘機 RDP 元件"
ok "guacd 執行中" systemctl is-active --quiet scrubd-guacd
ok "guacd 可載入 RDP 模組" python3 -c 'import socket
s = socket.create_connection(("127.0.0.1", 4822), 5); s.settimeout(10); s.sendall(b"6.select,3.rdp;"); assert s.recv(100).startswith(b"4.args,")'
ok "guacd 只聽本機" bash -c '! ss -Hltn "sport = :4822" | grep -vq 127.0.0.1'

echo "== Suricata 規則與告警"
for _ in $(seq 120); do systemctl is-active --quiet scrubd-suricata && break; sleep 3; done
ok "Suricata 執行中" systemctl is-active --quiet scrubd-suricata
ok "不是以 root 執行" test "$(ps -o user= -p "$(systemctl show -p MainPID --value scrubd-suricata)")" != root
for _ in $(seq 60); do journalctl -u scrubd-suricata --no-pager | grep -qiE 'engine started|packet processing threads' && break; sleep 3; done
# 對外送出含有 root 身分字串的封包，會觸發公開規則 2100498；送到預設閘道，不影響外部網站。
gw=$(ip -4 route show default | awk '{ print $3; exit }')
for _ in $(seq 60); do
  echo 'uid=0(root) gid=0(root) groups=0(root)' >"/dev/udp/$gw/9" || true
  sleep 3
  grep -qs '"signature_id":2100498' /var/log/scrubd-suricata/eve.json && break
done
ok "偵測到測試攻擊" grep -q '"signature_id":2100498' /var/log/scrubd-suricata/eve.json
ok "scrubd 正在讀取告警" bash -c 'ls -l /proc/$(systemctl show -p MainPID --value scrubd)/fd | grep -q scrubd-suricata/eve.json'

v=$(suricata -V | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
for host in rules.emergingthreats.net rules.emergingthreatspro.com; do
  ok "規則來源 $host 可用" curl -fsSIL -m 60 -o /dev/null "https://$host/open/suricata-$v/emerging.rules.tar.gz"
done

echo "== 升級"
sed -i 's/^  strikes: 3 /  strikes: 4 /' "$CONF"
before=$(sha256sum "$CONF" "$LOGIN")
install_deb "$NEW"
ok "已換成新版" test "$(version)" = "$(dpkg-deb -f "$NEW" Version)"
ok "執行中的是新版" test "$(readlink "/proc/$(systemctl show -p MainPID --value scrubd)/exe")" = /usr/local/bin/scrubd
ok "設定與登入資料不變" test "$before" = "$(sha256sum "$CONF" "$LOGIN")"
ok "升級前有備份" test -n "$(ls /var/backups/scrubd)"
ok "Suricata 仍在執行" systemctl is-active --quiet scrubd-suricata

echo "== 移除"
apt-get remove -y scrubd
ok "服務已移除" test ! -e /etc/systemd/system/scrubd.service -a ! -e /etc/systemd/system/scrubd-suricata.service
ok "程式已移除" test ! -e /usr/local/bin/scrubd -a ! -e /usr/bin/scrubd
ok "防火牆規則已清除" bash -c '! nft list tables | grep -q scrubd'
ok "設定仍保留" test -s "$CONF"
echo "全部通過"
