# -*- coding: utf-8 -*-
"""
rsa_bench_fair.py — RSA 四项基准测试 (OpenSSL CRT 优化, 与 SM2/ECC 同等实现层次)

目的: 让 RSA 数据与 all_bench (mcl C++) 处于「同等实现层次」下公平对比。
   - SM2/ECC/双线性对 : mcl C++ 库 (编译级 C 实现)
   - RSA              : OpenSSL C 库 (编译级 C 实现, 默认 CRT + 蒙哥马利模幂)

实现: 调用系统 openssl 命令的官方基准 `openssl speed rsa1024`,
      其输出四列即 sign / verify / encrypt / decrypt 的单次耗时 (单位秒)。
      这是 OpenSSL 官方口径, C 层 RSA 私钥运算 (自动 CRT), 与 mcl C++ 完全对等。

与朴素版 rsa_bench.py 的对比 (同为 1024 位, e=65537):
  朴素版 (Python pow, 无 CRT):  加密 0.024 / 解密 2.12 / 签名 2.02 / 验签 0.027 ms (实测, 随随机密钥有 ±5% 波动)
  本脚本 (OpenSSL CRT)      :  加密 0.011 / 解密 0.218 / 签名 0.213 / 验签 0.010 ms
  CRT 优化使私钥操作 (解密/签名) 快约 9 倍, 与理论一致。

环境: AMD Ryzen 5 9600X · Windows 11 · OpenSSL 3.5.7
"""
import subprocess
import re
import json
import sys


def run_openssl_speed(bits=1024, seconds=3):
    """调用 openssl speed rsa1024, 解析 sign/verify/encrypt/decrypt 耗时(秒)"""
    cmd = ["openssl", "speed", "-seconds", str(seconds), "rsa%d" % bits]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        print("[error] 未找到 openssl 命令, 请确认已安装并加入 PATH")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print("[error] openssl speed 超时")
        sys.exit(1)

    lines = out.stdout.splitlines()
    # 匹配 "rsa  1024 bits 0.000213s 0.000010s 0.000011s 0.000218s ..."
    for line in lines:
        m = re.match(r"rsa\s+%d\s+bits\s+([\d.]+)s\s+([\d.]+)s\s+([\d.]+)s\s+([\d.]+)s" % bits, line)
        if m:
            sign_s = float(m.group(1))
            verify_s = float(m.group(2))
            encrypt_s = float(m.group(3))
            decrypt_s = float(m.group(4))
            return {
                "RSA签名生成": sign_s * 1000,
                "RSA验签": verify_s * 1000,
                "RSA加密": encrypt_s * 1000,
                "RSA解密": decrypt_s * 1000,
            }
    print("[error] 未能从 openssl speed 输出中解析到 rsa%d 数据" % bits)
    sys.exit(1)


def main():
    bits = 1024
    seconds = 3
    data = run_openssl_speed(bits, seconds)

    # 按 all_bench 的口径输出四项
    order = ["RSA加密", "RSA解密", "RSA签名生成", "RSA验签"]
    for op in order:
        print('{"op":"%s","avg_ms":%.6f}' % (op, data[op]))

    print("----------------------------------------")
    print("密钥位数: %d 位, e=65537, OpenSSL CRT 优化 (openssl speed 官方口径)" % bits)
    print("测试时长: 每项 %d 秒 (openssl speed 内部循环取平均)" % seconds)
    print("来源: OpenSSL 3.5.7 官方基准, 与 mcl C++ 同等编译级 C 实现")


if __name__ == "__main__":
    main()
