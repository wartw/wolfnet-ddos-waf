### 安裝光碟（整台主機專用）

下載 `scrubd-@VERSION@-amd64.iso`（一般 PC 與伺服器）或 `scrubd-@VERSION@-arm64.iso`（ARM 伺服器），寫入隨身碟或掛載到虛擬機後開機。安裝畫面會請你選硬碟、RAID 或 ZFS、IP 與管理員密碼。**所選硬碟的資料會全部清除。**

### DEB（裝在既有的 Ubuntu 或 Debian）

```sh
sudo apt install ./scrubd_@VERSION@_amd64.deb
sudo cat /etc/scrubd/initial-login.txt   # 第一次登入的密碼與動態碼，保存後請刪除
```

全新安裝預設為清洗閘道，**外部主動連入會被拒絕**；透過 SSH 安裝時，會自動放行你目前的 IP。只想保護這台主機時，請改用 `sudo SCRUBD_MODE=host apt install ./scrubd_@VERSION@_amd64.deb`。

Debian 12 請先啟用官方 backports，並加上 `-t bookworm-backports`。升級時安裝新版 DEB 即可，設定會保留。

### 其他發行版（例如 Rocky Linux）

```sh
tar xzf scrubd-@VERSION@.tar.gz && cd scrubd && sudo ./install.sh --allow <你的管理 IP>
```

### 驗證下載的檔案

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify <檔案> --repo wartw/wolfnet-ddos-waf
```

### 原始碼與授權

- scrubd（AGPL-3.0，另有商業授權）：`scrubd-@VERSION@.tar.gz`，包含製作 DEB 與安裝光碟的腳本。
- 安裝光碟內的其他程式（Linux 核心、Suricata 等，各有自己的授權）：`scrubd-@VERSION@-sources*.tar`，版本與光碟內的執行檔相同。只在需要查看或修改原始碼時下載，安裝時不需要。

安裝光碟由 Ubuntu 24.04 套件庫的套件組成，清單與版本見 `*.packages.txt`；本專案與 Canonical 無關，也未獲其認可。
