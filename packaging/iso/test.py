#!/usr/bin/env python3
"""在虛擬機實際操作安裝畫面，再從硬碟開機檢查；多顆硬碟時，另外測試少一顆硬碟仍能開機。

用法：test.py <ISO> --layout raid1 --disks 2 --firmware uefi --net static
需要 qemu-system-x86、ovmf、python3-pexpect、python3-pyte；有 /dev/kvm 時約 10 分鐘。
"""
import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pexpect
import pyte

OUT = pathlib.Path("test-output")
PASSWORD = "Test-Password-1234"
PORT = 19443
SLOW = 1 if os.access("/dev/kvm", os.W_OK) else 15  # 沒有硬體加速時放寬等待時間


class VM:
    """一台虛擬機，透過序列埠的終端畫面操作。"""

    def __init__(self, args, disks, iso=None, tag="vm"):
        self.tag = tag
        self.monitor = OUT / f"{tag}.monitor"
        cmd = ["qemu-system-x86_64", "-m", "4096", "-smp", "2", "-display", "none", "-vga", "std",
               "-serial", "stdio", "-monitor", f"unix:{self.monitor},server,nowait",
               # 使用者模式網路：10.0.2.0/24，主機為 10.0.2.2；靜態 IP 用 10.0.2.50。
               "-netdev", "user,id=n0" + ("" if args.net == "router" else f",hostfwd=tcp:127.0.0.1:{PORT}-{args.ip}:9443"),
               "-device", "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,addr=0x10"]
        if args.net == "router":  # 第二張網路卡當作內網 10.0.3.0/24，只能從這裡開啟管理介面
            cmd += ["-netdev", f"user,id=n1,net=10.0.3.0/24,hostfwd=tcp:127.0.0.1:{PORT}-{args.ip}:9443",
                    "-device", "virtio-net-pci,netdev=n1,mac=52:54:00:12:34:57,addr=0x11"]
        cmd += ["-enable-kvm", "-cpu", "host"] if SLOW == 1 else ["-cpu", "max"]
        if args.firmware == "uefi":
            # 使用內建微軟憑證並開啟安全開機的韌體，確認簽章有效。
            nvram = OUT / f"{tag}-vars.fd"
            shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.ms.fd", nvram)
            cmd += ["-machine", "q35,smm=on", "-global", "driver=cfi.pflash01,property=secure,value=on",
                    "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                    "-drive", f"if=pflash,format=raw,file={nvram}"]
        for i, d in disks:
            cmd += ["-drive", f"if=none,id=d{i},file={d},format=qcow2,cache=unsafe",
                    "-device", f"virtio-blk-pci,drive=d{i},serial=DISK{i}"]
        if iso:
            cmd += ["-drive", f"if=none,id=cd,file={iso},format=raw,readonly=on,media=cdrom", "-device", "ide-cd,drive=cd,bootindex=0"]
        self.screen = pyte.Screen(80, 24)
        self.stream = pyte.ByteStream(self.screen)
        self.log = open(OUT / f"{tag}.serial", "wb")
        self.p = pexpect.spawn(cmd[0], cmd[1:], timeout=5, dimensions=(24, 80))
        self.p.setecho(False)

    def pump(self, seconds=0.5):
        end = time.time() + seconds
        while time.time() < end:
            try:
                b = self.p.read_nonblocking(65536, timeout=0.2)
            except pexpect.TIMEOUT:
                continue
            except pexpect.EOF:
                return False
            self.log.write(b)
            self.log.flush()
            self.stream.feed(b)
        return True

    def text(self):
        # 寬字元佔兩格，第二格是空字串。
        return "\n".join("".join(self.screen.buffer[y][x].data for x in range(80)).rstrip() for y in range(24))

    def wait(self, pattern, timeout=60, fail=None):
        """等到畫面出現指定內容。"""
        end = time.time() + timeout * SLOW
        while time.time() < end:
            alive = self.pump()
            t = self.text()
            if re.search(pattern, t):
                self.pump(0.5)
                return self.text()
            if fail and re.search(fail, t):
                sys.exit(f"安裝失敗，畫面內容：\n{t}")
            if not alive:
                sys.exit(f"虛擬機意外結束，最後畫面：\n{t}")
        self.shot("timeout")
        sys.exit(f"等不到「{pattern}」，目前畫面：\n{self.text()}")

    def send(self, keys, pause=0.6):
        self.p.send(keys)
        self.pump(pause * min(SLOW, 4))

    def hmp(self, command):
        subprocess.run(["python3", "-c", "import socket,sys,time\ns=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);"
                        "s.sendall(sys.argv[2].encode()+b'\\n');time.sleep(1)", str(self.monitor), command], check=False)

    def shot(self, name):
        """擷取虛擬螢幕（不是序列埠）的畫面。"""
        ppm = OUT / f"{self.tag}-{name}.ppm"
        self.hmp(f"screendump {ppm}")

    def wait_sync(self, timeout=1500):
        """等磁碟陣列第一次同步完成：硬碟連續一分鐘幾乎沒有寫入。RAID 5 在這之前還沒有容錯能力。"""
        end, last, quiet = time.time() + timeout, None, 0
        while time.time() < end and quiet < 3:
            s = socket.socket(socket.AF_UNIX)
            s.connect(str(self.monitor))
            s.sendall(b"info blockstats\n")
            time.sleep(1)
            total = sum(map(int, re.findall(rb"wr_bytes=(\d+)", s.recv(1 << 20))))
            s.close()
            quiet = quiet + 1 if last is not None and total - last < 20 << 20 else 0
            last = total
            if not self.pump(20):
                sys.exit("虛擬機意外結束")
        print("== 陣列同步完成" if quiet >= 3 else "== 等不到陣列同步完成")

    def stop(self):
        self.hmp("quit")
        self.p.close(force=True)


def totp(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def install(vm, args):
    """依序操作安裝畫面，回傳動態碼密鑰。"""
    vm.wait("安裝到這台主機", 180)
    vm.pump(8 * min(SLOW, 3))
    vm.shot("menu")
    vm.send("\r")
    vm.wait("1/4 選擇硬碟")
    for i in range(args.disks):
        if args.disks > 1:
            vm.send(" ")
        if i < args.disks - 1:
            vm.send("\x1b[B")
    vm.send("\r")
    t = vm.wait("2/4 儲存方式")
    order = re.findall(r"(?m)\s((?:ext4|zfs|raid)[a-z0-9-]*)\s.*可用約", t)
    assert args.layout in order, f"選單沒有 {args.layout}：{order}\n{t}"
    for _ in range(order.index(args.layout)):
        vm.send("\x1b[B")
    vm.send("\r")
    if args.net == "router":
        vm.wait("3/4 外網網路卡")
        vm.send("\r")
        vm.wait("3/4 內網網路卡")
        vm.send("\r")
    vm.wait("3/4 網路設定")
    if args.net == "router":
        # 外網用 DHCP，內網填 IP；管理來源留空時只允許內網。
        vm.send("\x1b[B" * 4 + "10.0.3.1/24\r")
    elif args.net == "static":
        # 先填錯誤的閘道，確認會被擋下。
        vm.send("10.0.2.50/24\x1b[B192.0.2.1\x1b[B10.0.2.3\r")
        vm.wait("不在 10.0.2.0/24 網段")
        vm.send("\r")
        vm.wait("3/4 網路設定")
        vm.send("\x1b[B" + "\x1b[3~" * 20 + "\x7f" * 20 + "10.0.2.2\x1b[B\x1b[B10.0.2.0/24\r")
    else:
        vm.send("\r")
    vm.wait("4/4 主機名稱")
    vm.send("\x1b[Bshort\x1b[Bshort\r")
    vm.wait("至少要 12 個字元")
    vm.send("\r")
    vm.wait("4/4 主機名稱")
    vm.send(f"\x1b[B{PASSWORD}\x1b[B{PASSWORD}\r")
    t = vm.wait("確認安裝")
    print(t)
    assert args.layout in t
    # 預設停在「返回」，要移到另一個按鈕才會開始。
    vm.send("\t\r")
    vm.wait("安裝中", 30)
    t = vm.wait(r"掃描後按 Enter", 900, fail="安裝失敗")
    secret = re.search(r"(?m)^\s+([A-Z2-7]{16,})\s*$", t).group(1)
    vm.shot("qr")
    vm.send("\r")
    if "救援碼" in vm.wait("安裝完成|救援碼"):
        vm.send("\r")
        vm.wait("安裝完成")
    return secret


def request(path, body=None, opener=urllib.request.build_opener()):
    req = urllib.request.Request(f"https://127.0.0.1:{PORT}{path}", method="POST" if body is not None else "GET",
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Origin": f"https://127.0.0.1:{PORT}", "Host": f"127.0.0.1:{PORT}"})
    return opener.open(req, timeout=10 * min(SLOW, 3)).read()


def check_web(vm, secret):
    """從區網連到管理介面並用安裝時設定的密碼登入。"""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # 測試機使用自動產生的憑證
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    end = time.time() + 420 * SLOW
    while True:
        try:
            page = request("/", opener=opener)
            break
        except (OSError, urllib.error.URLError) as e:
            if time.time() > end:
                vm.shot("timeout")
                sys.exit(f"管理介面沒有回應：{e}\n{vm.text()}")
            if not vm.pump(3):
                sys.exit(f"虛擬機意外結束：\n{vm.text()}")
    assert b"<html" in page.lower(), page[:200]
    out = request("/api/login", {"user": "admin", "password": PASSWORD, "code": totp(secret)}, opener)
    print("已登入管理介面：", out[:120])


def main():
    a = argparse.ArgumentParser()
    a.add_argument("iso")
    a.add_argument("--layout", required=True)
    a.add_argument("--disks", type=int, default=1)
    a.add_argument("--firmware", choices=["bios", "uefi"], default="bios")
    a.add_argument("--net", choices=["dhcp", "static", "router"], default="dhcp")
    args = a.parse_args()
    args.ip = {"static": "10.0.2.50", "router": "10.0.3.1", "dhcp": "10.0.2.15"}[args.net]
    OUT.mkdir(exist_ok=True)
    work = pathlib.Path(os.environ.get("TMPDIR", "/var/tmp"))
    disks = []
    for i in range(args.disks):
        d = work / f"scrubd-test-{os.getpid()}-{i}.qcow2"
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", d, "20G"], check=True)
        disks.append((i, d))
    try:
        vm = VM(args, disks, args.iso, "install")
        secret = install(vm, args)
        vm.send("\t\r", 3)
        vm.pump(8 * min(SLOW, 4))
        vm.stop()

        print("== 從硬碟開機")
        vm = VM(args, disks, tag="boot")
        check_web(vm, secret)
        vm.pump(5)
        vm.shot("console")
        if args.disks > 1:
            vm.wait_sync()
        vm.hmp("system_powerdown")
        end = time.time() + 120 * SLOW
        while time.time() < end and vm.pump(2):
            pass
        vm.stop()
        if args.disks > 1:
            print("== 拔掉第一顆硬碟後開機")
            time.sleep(30)  # 動態碼不能重複使用，等下一組
            vm = VM(args, disks[1:], tag="degraded")
            check_web(vm, secret)
            vm.stop()
        print("全部通過")
    finally:
        for _, d in disks:
            d.unlink(missing_ok=True)
        subprocess.run("for f in *.ppm; do [ -e \"$f\" ] && pnmtopng \"$f\" >\"${f%.ppm}.png\" 2>/dev/null && rm \"$f\"; done; rm -f *.fd *.monitor", shell=True, cwd=OUT)


main()
