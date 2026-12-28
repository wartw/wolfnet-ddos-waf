### 安裝光碟（整台主機專用）

下載 `scrubd-@VERSION@-amd64.iso`（一般 PC 與伺服器）或 `scrubd-@VERSION@-arm64.iso`（ARM 伺服器），寫入隨身碟或掛載到虛擬機後開機。安裝畫面會請你選硬碟、RAID 或 ZFS、IP 與管理員密碼。**所選硬碟的資料會全部清除。**

### DEB（裝在既有的 Ubuntu 或 Debian）

```sh
sudo apt install ./scrubd_@VERSION@_amd64.deb
sudo cat /etc/scrubd/initial-login.txt   # 第一次登入的密碼與動態碼，保存後請刪除
```

升級時安裝新版 DEB 即可，設定會保留。安裝後預設為觀察模式，不會阻擋流量。

### 其他發行版（例如 Rocky Linux）

```sh
tar xzf scrubd-@VERSION@.tar.gz && cd scrubd && sudo ./install.sh --allow <你的管理 IP>
```

### 驗證下載的檔案

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify <檔案> --repo wartw/wolfnet-ddos-waf
```

安裝光碟由 Ubuntu 24.04 套件庫的套件組成，清單與版本見 `*.packages.txt`；本專案與 Canonical 無關，也未獲其認可。
