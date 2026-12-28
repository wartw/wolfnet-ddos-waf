#!/usr/bin/env python3
"""從 Apache Guacamole 官方映像檔取出 guacd，只保留 RDP 需要的檔案，供堡壘機使用。

用法：packaging/guacd.py <amd64|arm64> <輸出的 .tar.xz>
不需要 Docker。版本以內容雜湊固定，下載內容不符就會中止；要換版時修改 MANIFESTS。
執行時由 systemd 以 RootDirectory 隔離，與主機的程式庫互不影響。
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

REPO = "guacamole/guacd"
VERSION = "1.6.0"
MANIFESTS = {
    "amd64": "sha256:f39258e35244b6bf79bc6ac4e60eee176aea6f6a5adb13e8c3090e48df8ae515",
    "arm64": "sha256:769987c20e99f59578305505ffa23418c24da73d579364f097cdf01d9866e5e5",
}
LIB_DIRS = ["opt/guacamole/lib", "lib", "usr/lib", "usr/lib/pulseaudio"]


class NoAuthRedirect(urllib.request.HTTPRedirectHandler):
    """轉到儲存空間下載時不帶登入憑證，該處會拒絕多餘的憑證。"""

    def redirect_request(self, *a):
        r = super().redirect_request(*a)
        if r:
            r.headers.pop("Authorization", None)
        return r


def fetch(path, digest, token):
    req = urllib.request.Request(f"https://registry-1.docker.io/v2/{REPO}/{path}/{digest}", headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"})
    data = urllib.request.build_opener(NoAuthRedirect).open(req, timeout=300).read()
    if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"雜湊不符：{digest}")
    return data


def main(arch, out):
    url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{REPO}:pull"
    token = json.load(urllib.request.urlopen(url, timeout=60))["token"]
    files = {}  # 路徑對應到 (資訊, 內容)；後面的層覆蓋前面的
    for layer in json.loads(fetch("manifests", MANIFESTS[arch], token))["layers"]:
        with tarfile.open(fileobj=io.BytesIO(fetch("blobs", layer["digest"], token))) as t:
            for m in t:
                name = m.name.lstrip("./")
                base = os.path.basename(name)
                if base.startswith(".wh."):
                    files.pop(os.path.join(os.path.dirname(name), base[4:]), None)
                elif m.isreg():
                    files[name] = (m, t.extractfile(m).read())
                elif m.issym():
                    files[name] = (m, None)
                elif m.islnk():
                    files[name] = files[m.linkname.lstrip("./")]

    keep = {}

    def add(path):
        """加入檔案；是連結時一併加入它指向的檔案，回傳實際檔案的路徑。"""
        m, data = files[path]
        keep[path] = (m, data)
        if data is not None:
            return path
        target = m.linkname.lstrip("/") if m.linkname.startswith("/") else os.path.normpath(os.path.join(os.path.dirname(path), m.linkname))
        return add(target)

    # 從主程式與 RDP 模組開始，逐一找出需要的程式庫。
    todo = ["opt/guacamole/sbin/guacd", "opt/guacamole/lib/libguac-client-rdp.so"]
    todo += [f for f in files if f.startswith("opt/guacamole/lib/freerdp2/") and f.endswith(".so")]
    seen = set()
    while todo:
        real = add(todo.pop())
        if real in seen:
            continue
        seen.add(real)
        with tempfile.NamedTemporaryFile() as f:
            f.write(files[real][1])
            f.flush()
            p = subprocess.run(["readelf", "-dlW", f.name], capture_output=True, check=True)
        text = p.stdout.decode()
        need = re.findall(r"\(NEEDED\).*\[(.+?)\]", text)
        need += [os.path.basename(x) for x in re.findall(r"interpreter: (.+?)\]", text)]
        for n in need:
            hit = next((f"{d}/{n}" for d in LIB_DIRS if f"{d}/{n}" in files), None)
            if not hit:
                sys.exit(f"{real} 需要 {n}，但映像檔裡沒有")
            todo.append(hit)
    for f in files:
        if f.startswith("etc/ssl/openssl.cnf") or f.startswith("usr/lib/ossl-modules/"):
            add(f)

    # 列出保留的檔案來自哪些套件與授權。
    notice = [f"guacd {VERSION}：Apache License 2.0，https://guacamole.apache.org/",
              f"取自官方映像檔 {REPO}:{VERSION}（{MANIFESTS[arch]}），未經修改，只移除不需要的檔案。", ""]
    if "opt/guacamole/DEPENDENCIES" in files:
        notice += ["以下程式庫另由映像檔建置：", files["opt/guacamole/DEPENDENCIES"][1].decode(), ""]
    notice += ["Alpine Linux 套件（原始碼：https://git.alpinelinux.org/aports/ 與各專案網站）："]
    for pkg in files["lib/apk/db/installed"][1].decode().split("\n\n"):
        meta, folder, owned = {}, "", False
        for line in pkg.splitlines():
            k, _, v = line.partition(":")
            if k == "F":
                folder = v
            elif k == "R":
                owned |= f"{folder}/{v}" in keep
            else:
                meta.setdefault(k, v)
        if owned:
            notice.append(f"- {meta['P']} {meta['V']}（{meta.get('L', '')}）{meta.get('U', '')}")

    with tarfile.open(out, "w:xz") as t:
        def put(name, kind, data=b"", mode=0o755, link=""):
            i = tarfile.TarInfo(name)
            i.type, i.mode, i.size, i.linkname = kind, mode, len(data), link
            t.addfile(i, io.BytesIO(data))
        dirs = {"dev", "proc", "sys", "run", "tmp", "etc", "var", "var/tmp"}
        for f in keep:
            while f := os.path.dirname(f):
                dirs.add(f)
        for d in sorted(dirs):
            put(d, tarfile.DIRTYPE)
        for f, (m, data) in sorted(keep.items()):
            if data is None:
                put(f, tarfile.SYMTYPE, link=m.linkname)
            else:
                put(f, tarfile.REGTYPE, data, 0o755 if m.mode & 0o111 else 0o644)
        put("etc/resolv.conf", tarfile.REGTYPE, mode=0o644)  # 執行時由 systemd 掛上主機的檔案
        put("NOTICE", tarfile.REGTYPE, "\n".join(notice).encode(), 0o644)
    print(f"{out}：{len(keep)} 個檔案，{os.path.getsize(out) >> 20} MB")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
