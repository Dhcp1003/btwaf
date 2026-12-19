#!/bin/bash
# ============================================================================
#  堡塔云WAF v7.8 一键授权注入（单文件版，所有逻辑内嵌）
#
#  一条命令跑完全流程：装WAF(如缺) -> 停服 -> 备份 -> 注入 -> 写授权
#                    -> 换ECDSA证书 -> 重启 -> 自检并打印结果
#
#  用法：
#     bash btwaf.sh              # 全自动
#     bash btwaf.sh status       # 只看当前状态
#     bash btwaf.sh revert       # 全部还原
#
#  想发给别人一条命令（把本文件放到任意可访问地址）：
#     curl -fsSL https://你的地址/btwaf.sh | bash
#
#  支持 x86_64 / aarch64，字节校验不过自动中止，不会写坏二进制。
# ============================================================================
set -e

DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo /root)
BIN=/www/cloud_waf/console/CloudWaf

[ "$(id -u)" = "0" ] || { echo "请用 root 运行"; exit 1; }

if [ "$1" != "status" ] && [ "$1" != "verify" ] && [ "$1" != "revert" ]; then
  if [ ! -f "$BIN" ]; then
    echo "[*] 未检测到堡塔云WAF，先执行官方安装（约 6 分钟，会自动装 docker）"
    cd /root
    wget -q --no-check-certificate -O install_cloudwaf.sh \
      https://download.bt.cn/cloudwaf/scripts/install_cloudwaf.sh
    echo y | bash install_cloudwaf.sh
    cd "$DIR" 2>/dev/null || true
  fi
fi

exec python3 - "$@" <<'PYEOF'
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
堡塔云WAF 一键授权注入（v7.8, build 2026-11-25）

一条命令完成：停服 -> 备份 -> 二进制注入 -> 写授权/账号文件 -> 换 ECDSA 证书
            -> 重启 -> 用面板自己的 API 自检并打印结果

用法：
    bash btwaf.sh              # 全自动注入（企业版）
    bash btwaf.sh status       # 只读自检，打印当前授权状态
    bash btwaf.sh revert       # 还原二进制 + 证书
    bash btwaf.sh verify       # 只校验补丁字节

原理（为什么只能注入）：
    license = 4 段 base64 + RSA 私钥签名 + AES 加密，公钥焊死在二进制，
    全程序仅 authorization.ParseLicense 内两处 RsaVerify。没有官方私钥 ->
    伪造文件/代理欺骗都过不了验签，只能把 ParseLicense 改成直接吃明文 JSON。

关键点（踩过的坑）：
    core.Auth 是 Validate 成功就短路、失败才去 ParseLicense。Validate 恒真会让
    它永远不装载，所以必须同时把 core.Auth 那个短路跳转 NOP 掉。
    license 是扁平结构：product/uid/phone/auth_id/server_id/end_time 都在顶层，
    auth 才是嵌套对象；写成 auth_info:{...} 只会进 server_id。
    账号展示读的是 data/.userinfo（strace 抓出来的），不是 .btwaf。
"""

import http.cookiejar
import json
import os
import re
import shutil
import ssl
import struct
import subprocess
import sys
import time
import urllib.request

WAF = "/www/cloud_waf"
CONSOLE = WAF + "/console"
BIN = CONSOLE + "/CloudWaf"
LIC = CONSOLE + "/data/.btwaf.license"
UI = CONSOLE + "/data/.userinfo"
INITD = "/etc/init.d/btw"
TARGET_VER = "7.8"

# 证书（面板 + 443 默认站）
CERTS = [
    (CONSOLE + "/ssl/certificate.pem", CONSOLE + "/ssl/privateKey.pem"),
    (WAF + "/wwwroot/nginx/fullchain.pem", WAF + "/wwwroot/nginx/privkey.pem"),
]

X86 = {"name": "x86_64", "base_sub": 0x400000, "rtype": 0xD8C640}
ARM = {"name": "aarch64", "base_sub": 0x10000, "rtype": 0x96B740}


# ----------------------------------------------------------------- 编码 ----
def a_b(pc, t):
    return struct.pack("<I", 0x14000000 | (((t - pc) >> 2) & 0x3FFFFFF))


def a_bl(pc, t):
    return struct.pack("<I", 0x94000000 | (((t - pc) >> 2) & 0x3FFFFFF))


def a_ldr(rt, off):
    return struct.pack("<I", 0xF9400000 | ((off // 8) << 10) | (31 << 5) | rt)


def a_add(rd, rn, imm):
    return struct.pack("<I", 0x91000000 | (imm << 10) | (rn << 5) | rd)


def a_adrp(rd, pc, t):
    imm = ((t & ~0xFFF) - (pc & ~0xFFF)) >> 12
    return struct.pack("<I", 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd)


def arm_method(pc, epi, rt):
    return b"".join([a_ldr(4, 232), a_ldr(0, 200), a_ldr(1, 160), a_ldr(2, 168),
                     a_adrp(3, pc + 16, rt), a_add(3, 3, rt & 0xFFF), a_bl(pc + 24, 0x150410),
                     a_b(pc + 28, epi)])


def arm_free(pc, epi, rt):
    return b"".join([a_ldr(4, 224), a_ldr(0, 248), a_ldr(1, 256), a_ldr(2, 264),
                     a_adrp(3, pc + 16, rt), a_add(3, 3, rt & 0xFFF), a_bl(pc + 24, 0x150410),
                     struct.pack("<I", 0xAA0103E2), struct.pack("<I", 0xAA0003E1),
                     a_ldr(0, 224), struct.pack("<I", 0xF9400000), a_b(pc + 44, epi)])


def x_mov_stack(modrm, disp):
    return b"\x48\x8b" + bytes([modrm]) + b"\x24" + struct.pack("<i", disp)


def x_lea(pc, t):
    return b"\x48\x8d\x3d" + struct.pack("<i", t - (pc + 7))


def x_call(pc, t):
    return b"\xe8" + struct.pack("<i", t - (pc + 5))


def x_jmp(pc, t):
    return b"\xe9" + struct.pack("<i", t - (pc + 5))


def x86_method(pc, tail, _rt):
    rt = 0xE1B960           # 方法版用的是 *Authorization 指针类型
    s = x_mov_stack(0xB4, 0xE0) + x_lea(pc + 8, rt)
    s += x_call(pc + len(s), 0x549320)      # 顺序追加：jmp 的地址依赖前面长度
    s += x_jmp(pc + len(s), tail)
    return s


def x86_free(pc, tail, rt):
    s = x_mov_stack(0xB4, 0xD8) + x_lea(pc + 8, rt)
    s += x_call(pc + len(s), 0x549320)
    s += b"\x48\x89\xd9\x48\x89\xc3" + x_mov_stack(0x94, 0xD8) + b"\x48\x8b\x12\x48\x89\xd0"
    s += x_jmp(pc + len(s), tail)
    return s


# ----------------------------------------------------------------- 补丁表 ----
# aarch64 只覆盖 4 处（ParseLicense x2 / Validate / VerifyApi）；
# AuthMiddleware 与 core.Auth 目前只有 x86_64 的偏移。
PATCHES = {
    "x86_64": [
        ("ParseLicense(method) -> 明文 JSON", 0x7A7581, "488b1558ed1603",
         lambda pc: x86_method(pc, 0x7A791D, None)),
        ("ParseLicense(free)   -> 明文 JSON", 0x7A8445, "4889d94889c3",
         lambda pc: x86_free(pc, 0x7A870D, X86["rtype"])),
        ("VerifyApi() -> nil（跳过云端复核）", 0x7A7CE0, "493b6610",
         lambda pc: bytes.fromhex("31c0c390")),
        ("Validate() -> 恒真", 0x7A7A12, "4889442458",
         lambda pc: x_jmp(pc, 0x7A7C01)),
        ("AuthMiddleware -> 接口全放行", 0x7BBB22, "0f8569010000",
         lambda pc: x_jmp(pc, 0x7BBC91) + b"\x90"),
        ("core.Auth -> 强制装载授权", 0x7C4603, "7463",
         lambda pc: b"\x90\x90"),
    ],
    "aarch64": [
        ("ParseLicense(method) -> 明文 JSON", 0x365B20, "1b8701d063df47f9",
         lambda pc: arm_method(pc, 0x365DC0, ARM["rtype"])),
        ("ParseLicense(free)   -> 明文 JSON", 0x366810, "1b8701b061df47f9",
         lambda pc: arm_free(pc, 0x366C20, ARM["rtype"])),
        ("Validate() -> 恒真", 0x365F38, "e03700f9",
         lambda pc: a_b(pc, 0x366114)),
        ("VerifyApi() -> nil（跳过云端复核）", 0x3661F0, "900b40f9",
         lambda pc: bytes.fromhex("e0031faac0035fd6")),
        ("AuthMiddleware -> 接口全放行", 0x379EB0, "80080037",
         lambda pc: a_b(pc, 0x379FC0)),
        ("core.Auth -> 强制装载授权", 0x381C74, "000400b4",
         lambda pc: bytes.fromhex("1f2003d5")),
    ],
}


def cfg(arch):
    return X86 if arch == "x86_64" else ARM


def off2file(va, arch):
    return va - cfg(arch)["base_sub"]


def detect_arch(data):
    if data[:4] != b"\x7fELF":
        die("不是 ELF 文件")
    return {0x3E: "x86_64", 0xB7: "aarch64"}.get(struct.unpack("<H", data[18:20])[0]) \
        or die("不支持的架构")


def die(msg):
    print("\033[31m[!] %s\033[0m" % msg)
    sys.exit(1)


def sh(cmd, quiet=True):
    return subprocess.run(cmd, shell=True, capture_output=quiet, text=True)


# ----------------------------------------------------------------- 动作 ----
def do_patch():
    data = bytearray(open(BIN, "rb").read())
    arch = detect_arch(data)
    print("[*] 架构 %s，二进制 %d 字节" % (arch, len(data)))

    if not os.path.exists(BIN + ".orig"):
        shutil.copy2(BIN, BIN + ".orig")
        print("[*] 已备份 -> %s.orig" % BIN)
    else:
        # 有备份就永远从原厂文件重建，避免重复打补丁叠字节
        shutil.copy2(BIN + ".orig", BIN)
        data = bytearray(open(BIN, "rb").read())
        print("[*] 已从 .orig 重建，避免叠加")

    for name, va, orig, gen in PATCHES[arch]:
        fo = off2file(va, arch)
        want = bytes.fromhex(orig)
        if data[fo:fo + len(want)] != want:
            die("字节校验失败 @ %#x：期望 %s，实际 %s（不是 %s 构建？）"
                % (va, orig, data[fo:fo + len(want)].hex(), TARGET_VER))

    for name, va, orig, gen in PATCHES[arch]:
        fo = off2file(va, arch)
        stub = gen(va)
        data[fo:fo + len(stub)] = stub
        print("    [ok] %-34s @ %#010x %d bytes" % (name, va, len(stub)))

    open(BIN, "wb").write(data)
    os.chmod(BIN, 0o700)
    print("[*] 写入完成")



def do_license(server_id="LOCAL"):
    now = int(time.time())
    end = now + 86400 * 365 * 20
    lic = {
        "server_ip": "127.0.0.1", "server_id": server_id,
        "product": "ltd", "product_type": "ltd",
        "uid": "100001", "phone": "13800138000", "auth_id": "FAKEAUTH0001",
        "begin_time": now, "end_time": end, "expire": end,
        "auth": {"menu": [], "pages": [], "apis": [], "site_map": {},
                 "extra": {"type": 3, "site": 1, "smart_cc": 1, "location": 1}},
    }
    open(LIC, "w").write(json.dumps(lic, ensure_ascii=False, separators=(",", ":")))
    os.chmod(LIC, 0o600)
    open(UI, "w").write(json.dumps({"ip": "127.0.0.1", "username": "13800138000",
                                    "phone": "13800138000", "uid": 100001}))
    os.chmod(UI, 0o600)
    print("[*] 授权文件 + 账号文件已写入（product=ltd, type=3, location=1）")


def do_certs():
    for cert, key in CERTS:
        if not os.path.exists(cert):
            continue
        if "id-ecPublicKey" in sh("openssl x509 -in %s -noout -text" % cert).stdout:
            print("[*] 证书已是 ECDSA，跳过：%s" % cert)
            continue
        if not os.path.exists(cert + ".bak"):
            shutil.copy2(cert, cert + ".bak")
            shutil.copy2(key, key + ".bak")
        subj = sh("openssl x509 -in %s -noout -subject" % cert).stdout or ""
        m = re.search(r"CN\s*=\s*([^\s,/]+)", subj)
        cn = m.group(1) if m else "127.0.0.1"
        sh("openssl ecparam -genkey -name prime256v1 -out %s" % key)
        sh('openssl req -new -x509 -key %s -out %s -days 3650 -subj "/CN=%s" '
           '-addext "subjectAltName=IP:%s"' % (key, cert, cn, cn))
        sh("chmod 600 %s" % key)
        print("[*] 证书换成 ECDSA P-256：%s" % cert)


def do_restart():
    sh("%s stop" % INITD)
    time.sleep(2)
    sh("%s start" % INITD)
    time.sleep(8)
    sh("docker restart cloudwaf_nginx")


def do_revert():
    if os.path.exists(BIN + ".orig"):
        shutil.copy2(BIN + ".orig", BIN)
        os.chmod(BIN, 0o700)
        print("[*] 二进制已还原")
    for cert, key in CERTS:
        for f in (cert, key):
            if os.path.exists(f + ".bak"):
                shutil.copy2(f + ".bak", f)
                print("[*] 证书已还原：%s" % f)
    do_restart()


# ----------------------------------------------------------------- 自检 ----
def do_status():
    """直接问面板自己的接口（前端用的就是这份数据）。"""
    base = "https://127.0.0.1:8379"
    try:
        admin = json.loads(open(CONSOLE + "/config/sysconfig.json").read())["admin_path"]
    except Exception:
        die("读不到 admin_path")
    jar = "/tmp/.btwaf_status_jar"
    sh("rm -f %s" % jar)
    sh("curl -sk -c %s -o /dev/null -m 10 '%s%s'" % (jar, base, admin))
    out = sh("curl -sk -b %s -m 10 '%s/api/auth/info'" % (jar, base)).stdout
    try:
        res = json.loads(out).get("res", {})
    except Exception:
        die("面板返回异常：%s" % (out[:120] or "空"))

    ex = (res.get("auth") or {}).get("extra") or {}
    print("  product      : %s" % res.get("product"))
    print("  edition type : %s   (2/3=企业版, 1=旗舰, 其它=专业版)" % ex.get("type"))
    print("  location     : %s   (地区限制开关)" % ex.get("location"))
    print("  smart_cc     : %s" % ex.get("smart_cc"))
    print("  end_time     : %s" % res.get("end_time"))
    print("  server_id    : %s" % res.get("server_id"))
    ok = res.get("product") == "ltd" and ex.get("type") == 3 and ex.get("location") == 1
    print("\n%s" % ("\033[32m[✓] 企业版 + 地区限制 已生效\033[0m" if ok
                    else "\033[31m[×] 授权未生效，检查上面的 product/type/location\033[0m"))
    return ok


def do_verify():
    data = open(BIN, "rb").read()
    arch = detect_arch(data)
    for name, va, orig, gen in PATCHES[arch]:
        fo = off2file(va, arch)
        got = data[fo:fo + len(gen(va))]
        print("%-36s %s" % (name, "patched" if got == gen(va) else "NOT patched"))
        if got != gen(va):
            print("   got=%s\n   exp=%s" % (got.hex(), gen(va).hex()))


def main():
    if os.geteuid() != 0:
        die("请用 root 运行")
    if not os.path.exists(BIN):
        die("找不到 %s，先跑官方安装脚本" % BIN)
    ver = open(CONSOLE + "/.ver").read().strip() if os.path.exists(CONSOLE + "/.ver") else "?"
    if ver != TARGET_VER:
        print("\033[33m[!] 版本 %s != %s，字节校验不过会自动中止\033[0m" % (ver, TARGET_VER))

    cmd = sys.argv[1] if len(sys.argv) > 1 else "auto"
    if cmd == "auto":
        sid = sys.argv[2] if len(sys.argv) > 2 else "LOCAL"
        print("=== 1/5 停服 + 注入")
        sh("%s stop" % INITD)
        time.sleep(2)
        do_patch()
        print("=== 2/5 写授权")
        do_license(sid)
        print("=== 3/5 换证书")
        do_certs()
        print("=== 4/5 重启")
        sh("%s start" % INITD)
        time.sleep(9)
        sh("docker restart cloudwaf_nginx")
        print("=== 5/5 自检")
        do_status()
    elif cmd == "status":
        do_status()
    elif cmd == "verify":
        do_verify()
    elif cmd == "revert":
        do_revert()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()

PYEOF
