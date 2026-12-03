// SM3 密码杂凑算法 (GB/T 32905-2016) —— 纯 C++ 手写实现
// 用于国密 SM2 签名/验签 与 SM3 哈希性能测试
// 输入: 任意长度字节串; 输出: 32 字节哈希
#ifndef SM3_HPP
#define SM3_HPP

#include <cstdint>
#include <cstring>
#include <vector>

namespace sm3 {

// 循环左移（n 按 32 取模，避免 n=0 时 x >> 32 的未定义行为）
static inline uint32_t rotl(uint32_t x, int n) {
    n &= 31;
    return (n == 0) ? x : ((x << n) | (x >> (32 - n)));
}

static inline uint32_t P0(uint32_t x) { return x ^ rotl(x, 9) ^ rotl(x, 17); }
static inline uint32_t P1(uint32_t x) { return x ^ rotl(x, 15) ^ rotl(x, 23); }

// 初始 IV
static const uint32_t IV[8] = {
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
};

// 常量 Tj
static inline uint32_t T(int j) { return (j >= 0 && j <= 15) ? 0x79cc4519u : 0x7a879d8au; }

// 布尔函数
static inline uint32_t FF(int j, uint32_t x, uint32_t y, uint32_t z) {
    return (j >= 0 && j <= 15) ? (x ^ y ^ z) : ((x & y) | (x & z) | (y & z));
}
static inline uint32_t GG(int j, uint32_t x, uint32_t y, uint32_t z) {
    return (j >= 0 && j <= 15) ? (x ^ y ^ z) : ((x & y) | (~x & z));
}

struct Ctx {
    uint32_t state[8];
    uint8_t  buf[64];
    size_t   bufLen;
    uint64_t totalBytes;
};

static void init(Ctx& ctx) {
    for (int i = 0; i < 8; i++) ctx.state[i] = IV[i];
    ctx.bufLen = 0;
    ctx.totalBytes = 0;
}

static void compress(Ctx& ctx, const uint8_t block[64]) {
    uint32_t W[68], W1[64];
    for (int i = 0; i < 16; i++) {
        W[i] = (uint32_t(block[i*4]) << 24) | (uint32_t(block[i*4+1]) << 16)
             | (uint32_t(block[i*4+2]) << 8)  | (uint32_t(block[i*4+3]));
    }
    for (int j = 16; j < 68; j++) {
        W[j] = P1(W[j-16] ^ W[j-9] ^ rotl(W[j-3], 15)) ^ rotl(W[j-13], 7) ^ W[j-6];
    }
    for (int j = 0; j < 64; j++) {
        W1[j] = W[j] ^ W[j+4];
    }

    uint32_t A = ctx.state[0], B = ctx.state[1], C = ctx.state[2], D = ctx.state[3];
    uint32_t E = ctx.state[4], F = ctx.state[5], G = ctx.state[6], H = ctx.state[7];

    for (int j = 0; j < 64; j++) {
        uint32_t SS1 = rotl((rotl(A, 12) + E + rotl(T(j), j % 32)), 7);
        uint32_t SS2 = SS1 ^ rotl(A, 12);
        uint32_t TT1 = FF(j, A, B, C) + D + SS2 + W1[j];
        uint32_t TT2 = GG(j, E, F, G) + H + SS1 + W[j];
        D = C; C = rotl(B, 9); B = A; A = TT1;
        H = G; G = rotl(F, 19); F = E; E = P0(TT2);
    }

    ctx.state[0] ^= A; ctx.state[1] ^= B; ctx.state[2] ^= C; ctx.state[3] ^= D;
    ctx.state[4] ^= E; ctx.state[5] ^= F; ctx.state[6] ^= G; ctx.state[7] ^= H;
}

static void update(Ctx& ctx, const uint8_t* data, size_t len) {
    ctx.totalBytes += len;
    while (len > 0) {
        size_t room = 64 - ctx.bufLen;
        size_t take = (len < room) ? len : room;
        memcpy(ctx.buf + ctx.bufLen, data, take);
        ctx.bufLen += take;
        data += take;
        len -= take;
        if (ctx.bufLen == 64) {
            compress(ctx, ctx.buf);
            ctx.bufLen = 0;
        }
    }
}

static void final(Ctx& ctx, uint8_t out[32]) {
    uint64_t bitLen = ctx.totalBytes * 8;
    // 填充
    uint8_t pad = 0x80;
    update(ctx, &pad, 1);
    uint8_t zero = 0x00;
    while (ctx.bufLen != 56) update(ctx, &zero, 1);
    // 追加长度(大端 64 位)
    uint8_t lenBytes[8];
    for (int i = 0; i < 8; i++) lenBytes[i] = uint8_t(bitLen >> (56 - 8*i));
    update(ctx, lenBytes, 8);
    // 输出
    for (int i = 0; i < 8; i++) {
        out[i*4]   = uint8_t(ctx.state[i] >> 24);
        out[i*4+1] = uint8_t(ctx.state[i] >> 16);
        out[i*4+2] = uint8_t(ctx.state[i] >> 8);
        out[i*4+3] = uint8_t(ctx.state[i]);
    }
}

// 一次性哈希
static std::vector<uint8_t> hash(const uint8_t* data, size_t len) {
    Ctx ctx;
    init(ctx);
    update(ctx, data, len);
    std::vector<uint8_t> out(32);
    final(ctx, out.data());
    return out;
}

// ---------- HMAC-SM3 (基于 SM3 的消息认证码, RFC 2104 / GB/T 0009-2018) ----------
// HMAC(K, M) = H((K ⊕ opad) || H((K ⊕ ipad) || M))
//   ipad = 0x36, opad = 0x5c (各 64 字节)
//   K 为密钥; 若 K 长于 64 字节, 先 H(K); 不足 64 字节右补 0
static std::vector<uint8_t> hmac(const uint8_t* key, size_t keyLen,
                                 const uint8_t* msg, size_t msgLen) {
    uint8_t k[64] = {0};
    if (keyLen > 64) {
        // 密钥过长时先用 SM3 压缩成 32 字节
        auto kh = hash(key, keyLen);
        for (size_t i = 0; i < kh.size(); i++) k[i] = kh[i];
    } else {
        for (size_t i = 0; i < keyLen; i++) k[i] = key[i];
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    // 内层哈希: H(ipad || msg)
    Ctx inner;
    init(inner);
    update(inner, ipad, 64);
    update(inner, msg, msgLen);
    uint8_t innerHash[32];
    final(inner, innerHash);

    // 外层哈希: H(opad || innerHash)
    Ctx outer;
    init(outer);
    update(outer, opad, 64);
    update(outer, innerHash, 32);
    uint8_t out[32];
    final(outer, out);

    return std::vector<uint8_t>(out, out + 32);
}

} // namespace sm3

#endif
