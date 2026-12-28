#!/usr/bin/env python3
"""收集安裝光碟內所有套件的原始碼，與安裝光碟放在同一處供人下載（GPL 等授權的要求）。

用法：packaging/sources.py <版本> <ISO> [ISO ...]，輸出 out/scrubd-<版本>-sources.tar。
需要 Ubuntu 24.04、apt、xorriso 與 squashfs-tools，並可連到 Ubuntu 套件庫。
任何一個套件找不到相同版本的原始碼就會中止，避免發行不完整的內容。
scrubd 自己的原始碼在同一次發行的 scrubd-<版本>.tar.gz。
"""
import gzip
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
MIRROR = "http://archive.ubuntu.com/ubuntu"  # 原始碼不分 CPU，arm64 也在這裡
LAUNCHPAD = "https://launchpad.net/ubuntu/+archive/primary/+sourcefiles"
PART = 1900 << 20  # GitHub 單一檔案上限為 2 GiB
# 已簽章的開機程式由另一個原始碼套件編譯，版本寫在執行檔套件版本的 + 後面。
SIGNED = {"shim-signed": "shim", "grub2-signed": "grub2-unsigned"}
# guacd 內唯一需要提供原始碼的程式庫（LGPL／MPL），取自 Alpine Linux 3.18；其餘是 MIT、BSD、Apache 等授權。
APORTS = "https://raw.githubusercontent.com/alpinelinux/aports"
DISTFILES = "https://distfiles.alpinelinux.org/distfiles/v3.18"
CAIRO = ("1.17.8-r1", "3.18-stable")


def get(url):
    """下載網址；網路暫時失敗時重試。"""
    for i in range(4):
        try:
            return urllib.request.urlopen(url, timeout=300).read()
        except (urllib.error.URLError, TimeoutError) as e:
            if i == 3 or getattr(e, "code", 500) in (403, 404):
                raise SystemExit(f"無法下載 {url}：{e}")
            time.sleep(5 * (i + 1))


def packages(iso, tmp):
    """讀出光碟內的套件資料庫，回傳需要的（原始碼套件, 版本）。光碟環境包含安裝到硬碟的所有套件。"""
    layer, root = os.path.join(tmp, "live.squashfs"), os.path.join(tmp, "root")
    subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/casper/base.live.squashfs", layer],
                   check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["unsquashfs", "-q", "-n", "-d", root, layer, "var/lib/dpkg/status"], check=True, stdout=subprocess.DEVNULL)
    with open(os.path.join(root, "var/lib/dpkg/status"), encoding="utf-8") as f:
        status = f.read()
    os.chmod(layer, 0o600)
    os.remove(layer)
    shutil.rmtree(root)
    want = set()
    for block in status.strip().split("\n\n"):
        p = dict(re.findall(r"^([A-Za-z-]+): (.*)$", block, re.M))
        if not p["Status"].endswith(" installed") or p["Package"] == "scrubd":
            continue
        name, _, version = p.get("Source", p["Package"]).partition(" ")
        version = version.strip("()") or p["Version"]
        want.add((name, version))
        if name in SIGNED:
            want.add((SIGNED[name], p["Version"].split("+", 1)[1]))
        if name == "linux-signed":
            want.add(("linux", version))
        # 編譯時併入其他套件的內容。
        for field in ("Built-Using", "Static-Built-Using"):
            want.update(re.findall(r"(\S+) \(= ([^)]+)\)", p.get(field, "")))
    if len(want) < 100:
        sys.exit(f"{iso} 的套件清單不完整")
    return want


class Apt:
    """只用來下載原始碼的 apt 設定，不更動主機的設定。"""

    def __init__(self, tmp):
        for d in ("etc/sources.list.d", "etc/apt.conf.d", "etc/preferences.d", "etc/trusted.gpg.d", "state/lists/partial", "cache/archives/partial"):
            os.makedirs(os.path.join(tmp, d))
        with open(os.path.join(tmp, "etc/sources.list"), "w", encoding="utf-8") as f:
            for suite in ("noble", "noble-updates", "noble-security"):
                f.write(f"deb-src [signed-by={KEYRING}] {MIRROR} {suite} main universe\n")
        self.opts = ["-qq", "-o", "APT::Sandbox::User=root", "-o", "Acquire::Retries=4"]
        for k, d in (("Etc", "etc"), ("State", "state"), ("Cache", "cache")):
            self.opts += ["-o", f"Dir::{k}={tmp}/{d}"]
        subprocess.run(["apt-get", *self.opts, "update"], check=True)

    def source(self, items, *args, **kw):
        cmd = ["apt-get", *self.opts, "source", "--only-source", *args, *(f"{n}={v}" for n, v in items)]
        return subprocess.run(cmd, **kw)

    def fetch(self, items, out):
        """下載原始碼；套件庫已換成更新的版本時，改從 Launchpad 取得原本的版本。"""
        have = []
        for item in sorted(items):
            r = self.source([item], "--print-uris", capture_output=True, text=True)
            if r.returncode == 0 and "'" in r.stdout:
                have.append(item)
            else:
                print(f"從 Launchpad 取得 {item[0]} {item[1]}", flush=True)
                launchpad(*item, out)
        for i in range(0, len(have), 40):
            self.source(have[i:i + 40], "--download-only", check=True, cwd=out, stdout=subprocess.DEVNULL)


def launchpad(name, version, out):
    """依 .dsc 列出的檔案與雜湊值下載。"""
    bare = version.split(":", 1)[-1]
    base = f"{LAUNCHPAD}/{name}/{version}"
    dsc = get(f"{base}/{name}_{bare}.dsc")
    with open(os.path.join(out, f"{name}_{bare}.dsc"), "wb") as f:
        f.write(dsc)
    section = re.search(r"^Checksums-Sha256:\s*\n((?: .+\n)+)", dsc.decode(), re.M)[1]
    for digest, _, file in (line.split() for line in section.splitlines()):
        data = get(f"{base}/{file}")
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"雜湊不符：{file}")
        with open(os.path.join(out, file), "wb") as f:
            f.write(data)


def kernel_zfs(out):
    """核心內建的 ZFS 模組由 zfs-linux 編譯，版本記在核心的原始碼內，可能與工具的版本不同。"""
    found = set()
    for f in os.listdir(out):
        if re.fullmatch(r"linux_.+\.diff\.gz", f):
            with gzip.open(os.path.join(out, f), "rt", encoding="utf-8", errors="replace") as d:
                found.update(("zfs-linux", v) for v in re.findall(r"^\+zfs-linux (\S+) modulename=zfs", d.read(), re.M))
    if not found:
        sys.exit("找不到核心使用的 ZFS 版本")
    return found


def cairo(out):
    """guacd 使用的 cairo：上游原始碼，加上 Alpine 的編譯方式與修補檔。"""
    version, branch = CAIRO
    base = f"{APORTS}/{branch}/main/cairo"
    text = get(f"{base}/APKBUILD").decode()
    ver, rel = (re.search(rf"^{k}=(\S+)$", text, re.M)[1] for k in ("pkgver", "pkgrel"))
    if f"{ver}-r{rel}" != version:
        sys.exit(f"Alpine 的 cairo 是 {ver}-r{rel}，與 guacd 內的 {version} 不同")
    folder = os.path.join(out, "guacd-cairo")
    os.makedirs(folder)
    with open(os.path.join(folder, "APKBUILD"), "w", encoding="utf-8") as f:
        f.write(text)
    sums = re.findall(r"^([0-9a-f]{128})  (\S+)$", text, re.M)
    if not sums:
        sys.exit("cairo 的 APKBUILD 沒有雜湊值")
    for digest, name in sums:
        # 修補檔在 aports；上游的壓縮檔用 Alpine 保存的副本，內容以 APKBUILD 的雜湊值核對。
        data = get(f"{DISTFILES}/{name}" if ".tar." in name else f"{base}/{name}")
        if hashlib.sha512(data).hexdigest() != digest:
            sys.exit(f"雜湊不符：{name}")
        with open(os.path.join(folder, name), "wb") as f:
            f.write(data)


def main(version, isos):
    os.makedirs("out", exist_ok=True)
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        want = set()
        for iso in isos:
            want |= packages(iso, tmp)
        out = os.path.join(tmp, "src")
        os.mkdir(out)
        apt = Apt(tmp)
        apt.fetch(want, out)
        extra = kernel_zfs(out) - want
        apt.fetch(extra, out)
        want |= extra
        cairo(out)
        # 逐一確認每個套件都有 .dsc，不只依賴下載指令的結果。
        for name, v in want:
            if not os.path.exists(os.path.join(out, f"{name}_{v.split(':', 1)[-1]}.dsc")):
                sys.exit(f"缺少 {name} {v} 的原始碼")
        with open(os.path.join(out, "README.txt"), "w", encoding="utf-8") as f:
            f.write(f"scrubd {version} 安裝光碟內各套件的原始碼，版本與光碟內的執行檔相同。\n"
                    "解開套件：dpkg-source -x <名稱>.dsc。各套件的授權在其 debian/copyright。\n"
                    "guacd-cairo 是 guacd 內 cairo 程式庫的原始碼。\n"
                    f"scrubd 與製作光碟的腳本在 scrubd-{version}.tar.gz。\n\n")
            f.writelines(f"{n} {v}\n" for n, v in sorted(want))
        # 單一檔案太大時分成多個，各自都能獨立解開。
        parts, size = [[]], 0
        for f in sorted(os.listdir(out), key=lambda f: (f != "README.txt", f)):
            path = os.path.join(out, f)
            n = os.path.getsize(path) if os.path.isfile(path) else sum(e.stat().st_size for e in os.scandir(path))
            if size + n > PART:
                parts.append([])
                size = 0
            parts[-1].append(f)
            size += n + 1024
        for i, files in enumerate(parts, 1):
            name = f"out/scrubd-{version}-sources{f'-{i}' if len(parts) > 1 else ''}.tar"
            with tarfile.open(name, "w") as t:
                for f in files:
                    t.add(os.path.join(out, f), f"scrubd-{version}-sources/{f}")
            print(f"{name}：{len(files)} 個檔案，{os.path.getsize(name) >> 20} MB")
        print(f"共 {len(want)} 個原始碼套件")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
