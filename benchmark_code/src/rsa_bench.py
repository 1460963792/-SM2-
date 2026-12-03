# -*- coding: utf-8 -*-
"""
rsa_bench.py — RSA 加密/解密/签名生成/验签 基准测试
实现方式: Python 内置 pow(a, b, m) 三参数模幂 (CPython C 层实现, 朴素平方-乘算法, 无 CRT 优化)
密钥: 1024 位, e = 65537
原语: 裸 RSA 模幂 (c = m^e mod n, m = c^d mod n), 无 PKCS#1 填充、无 CRT 优化
环境: AMD Ryzen 5 9600X · Windows 11 · Python 3.13.12
说明: RSA 无法用 mcl 库实现 (mcl 的 Vint 大整数乘法仅支持到 256 位),
      故 RSA 采用 CPython 内置大整数模幂 (C 实现), 数据真实可靠。
"""
import time
import random

N = 1000


def is_prime(n, k=30):
    """Miller-Rabin 素性测试"""
    if n < 2:
        return False
    for pr in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]:
        if n % pr == 0:
            return n == pr
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits):
    while True:
        p = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(p):
            return p


def bench(fn, N):
    for _ in range(10):
        fn()
    s = 0.0
    mn = 1e18
    mx = 0.0
    for _ in range(N):
        t0 = time.perf_counter()
        fn()
        t1 = time.perf_counter()
        dt = (t1 - t0) * 1000
        s += dt
        if dt < mn:
            mn = dt
        if dt > mx:
            mx = dt
    return s / N, mn, mx


def main():
    # ===== 密钥生成 (不计入四项) =====
    t0 = time.perf_counter()
    p = gen_prime(512)
    q = gen_prime(512)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = pow(e, -1, phi)  # d = e^{-1} mod phi
    t1 = time.perf_counter()
    kg_ms = (t1 - t0) * 1000

    # ===== 明文 (32 字节) =====
    m = int.from_bytes(bytes(range(1, 33)), "big")

    # ===== 正确性回环 =====
    c = pow(m, e, n)      # 加密
    m2 = pow(c, d, n)     # 解密
    enc_ok = (m2 == m)

    s = pow(m, d, n)      # 签名 (m^d mod n)
    m3 = pow(s, e, n)     # 验签 (s^e mod n)
    sig_ok = (m3 == m)

    print("[verify] 加解密回环: %s" % ("PASS" if enc_ok else "FAIL"))
    print("[verify] 签名验签回环: %s" % ("PASS" if sig_ok else "FAIL"))

    # ===== 四项计时 =====
    avg, mn, mx = bench(lambda: pow(m, e, n), N)
    print('{"op":"RSA加密","avg_ms":%.6f,"min_ms":%.6f,"max_ms":%.6f}' % (avg, mn, mx))

    avg, mn, mx = bench(lambda: pow(c, d, n), N)
    print('{"op":"RSA解密","avg_ms":%.6f,"min_ms":%.6f,"max_ms":%.6f}' % (avg, mn, mx))

    avg, mn, mx = bench(lambda: pow(m, d, n), N)
    print('{"op":"RSA签名生成","avg_ms":%.6f,"min_ms":%.6f,"max_ms":%.6f}' % (avg, mn, mx))

    avg, mn, mx = bench(lambda: pow(s, e, n), N)
    print('{"op":"RSA验签","avg_ms":%.6f,"min_ms":%.6f,"max_ms":%.6f}' % (avg, mn, mx))

    print("----------------------------------------")
    print("密钥位数: 1024 位, e=65537, 朴素模幂(无CRT), 测试次数 %d" % N)
    print("密钥生成耗时: %.2f ms (仅一次, 不计入四项)" % kg_ms)
    print("n 的位数: %d 位" % n.bit_length())


if __name__ == "__main__":
    main()
