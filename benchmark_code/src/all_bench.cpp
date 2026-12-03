// ============================================================
//  全部密码原语统一基准测试 (mcl C++ 原生实现)
//  覆盖:
//    SM2:  点乘 / 加密 / 解密 / 签名 / 验签
//    SM3:  哈希
//    SM2同态: 加密 / 聚合 / 解密 (唐飞方案, 含 BSGS)
//    ECC(P-256): 点乘 / 加密(ElGamal) / 解密 / 签名(ECDSA) / 验签 / 哈希(SHA-256)
//    双线性对: BN254
//  所有椭圆曲线运算统一到 mcl 原生 C++, 同一实现层次, 数据自洽。
// ============================================================
#include <mcl/bn.hpp>
#include <mcl/ecparam.hpp>
#include <mcl/ecdsa.hpp>
#include <cybozu/sha2.hpp>
#include "sm3.hpp"
#include <iostream>
#include <chrono>
#include <vector>
#include <algorithm>
#include <cmath>
#include <cstring>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

using namespace mcl::bn;

// ---------- 计时 ----------
template<class F> double bench_ms(F fn, int N, double& mn, double& mx, double& sd) {
    fn();
    std::vector<double> ts; ts.reserve(N);
    for (int i = 0; i < N; i++) {
        auto t0 = std::chrono::high_resolution_clock::now();
        fn();
        auto t1 = std::chrono::high_resolution_clock::now();
        ts.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());
    }
    double sum = 0; for (double t : ts) sum += t;
    double avg = sum / N;
    mn = *std::min_element(ts.begin(), ts.end());
    mx = *std::max_element(ts.begin(), ts.end());
    double var = 0; for (double t : ts) var += (t-avg)*(t-avg);
    sd = std::sqrt(var / N);
    return avg;
}

static void print_json(const char* name, double avg, double mn, double mx, double sd, bool last) {
    std::cout << "  \"" << name << "\": {\"avg_ms\": " << avg
              << ", \"min_ms\": " << mn << ", \"max_ms\": " << mx
              << ", \"std_ms\": " << sd << "}" << (last ? "" : ",") << std::endl;
}

// ---------- SM2 曲线参数 ----------
struct Sm2Param {
    const char* p  = "0xfffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff";
    const char* n  = "0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123";
    const char* a  = "0xfffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc";
    const char* b  = "0x28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93";
    const char* gx = "0x32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7";
    const char* gy = "0xbc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0";
};

// 初始化 SM2 曲线并返回基点
static G1 sm2_init_basepoint() {
    bool pb;
    Sm2Param s;
    Fr::init(&pb, s.n);
    Fp::init(&pb, s.p);
    G1::init(&pb, s.a, s.b);
    Fp x, y;
    x.setStr(&pb, s.gx);
    y.setStr(&pb, s.gy);
    G1 G;
    G.set(&pb, x, y, false);
    return G;
}

// ---------- SM2 KDF (基于 SM3, GB/T 32918.4) ----------
static void sm2_kdf(const std::vector<uint8_t>& Z, int klen, std::vector<uint8_t>& K) {
    K.resize((klen + 7) / 8);
    uint32_t ct = 1;
    size_t off = 0;
    while (off < K.size()) {
        std::vector<uint8_t> buf;
        buf.insert(buf.end(), Z.begin(), Z.end());
        buf.push_back(uint8_t(ct >> 24));
        buf.push_back(uint8_t(ct >> 16));
        buf.push_back(uint8_t(ct >> 8));
        buf.push_back(uint8_t(ct));
        auto h = sm3::hash(buf.data(), buf.size());
        size_t take = std::min(h.size(), K.size() - off);
        memcpy(K.data() + off, h.data(), take);
        off += take;
        ct++;
    }
}

// ---------- 把 G1 点 x,y 坐标序列化为 32 字节大端 (用于 SM2 签名杂凑) ----------
// 用 mcl 的 serialize (IoSerialize 固定字节序) 得到 32 字节 x 和 32 字节 y
static void point_to_32bytes(const G1& P_in, uint8_t xbuf[32], uint8_t ybuf[32]) {
    G1 P = P_in;  // 拷贝以便 normalize
    P.normalize();
    // 用 hex 字符串(无 0x 前缀, 小写) 解析
    char xstr[80], ystr[80];
    size_t xlen = P.x.getStr(xstr, sizeof(xstr), 16);
    size_t ylen = P.y.getStr(ystr, sizeof(ystr), 16);
    auto hex2b = [](char c)->int{
        if(c>='0'&&c<='9') return c-'0';
        if(c>='a'&&c<='f') return c-'a'+10;
        if(c>='A'&&c<='F') return c-'A'+10;
        return 0;
    };
    auto fill = [&](const char* s, size_t len, uint8_t* out){
        memset(out, 0, 32);
        size_t hexlen = len;
        // 把十六进制串解析成字节流(大端, 无前导零): 奇数长度时首字符为单个 nibble 占"低位", 高位补 0
        // 例: "4a3b" (奇数位, 代表数值 0x04a3b... 的高位被省略) -> 首字节 0x04
        uint8_t tmp[64];
        size_t nb = 0;              // 解析出的字节数
        size_t i = 0;
        if (hexlen & 1) {           // 奇数长度: 首字符为单个 nibble, 作为低半字节(高位补 0)
            tmp[nb++] = (uint8_t)hex2b(s[0]);
            i = 1;
        }
        for (; i < hexlen; i += 2) {
            int hi = hex2b(s[i]);
            int lo = hex2b(s[i+1]);
            tmp[nb++] = (uint8_t)((hi << 4) | lo);
        }
        // 右对齐到 32 字节大端
        size_t off = 32 - nb;
        memcpy(out + off, tmp, nb);
    };
    fill(xstr, xlen, xbuf);
    fill(ystr, ylen, ybuf);
}

int main() {
#ifdef _WIN32
    // 把控制台输出代码页切到 UTF-8, 避免终端按 GBK 解码中文导致乱码
    SetConsoleOutputCP(CP_UTF8);
#endif
    const int N = 1000;
    double mn, mx, sd;

    std::cout << "{" << std::endl;

    // ================= SM2 曲线初始化 (全局) =================
    G1 G = sm2_init_basepoint();
    Fr sk_sm2; sk_sm2.setByCSPRNG();
    G1 pk_sm2; G1::mul(pk_sm2, G, sk_sm2);

    // ================= 1) SM2 点乘 =================
    {
        Fr k; k.setByCSPRNG(); G1 R;
        double v = bench_ms([&](){ G1::mul(R, G, k); }, N, mn, mx, sd);
        print_json("SM2点乘", v, mn, mx, sd, false);
    }

    // ================= 2) SM2 加密 (GB/T 32918.4, C1C2C3) =================
    // 加密: C1=[k]G, C2 = M ^ KDF(x2||y2, len), C3 = SM3(x2||M||y2)
    // 为计时方便, 固定明文 M 为 32 字节
    {
        uint8_t M[32]; for (int i=0;i<32;i++) M[i] = uint8_t(i);
        Fr k; k.setByCSPRNG();
        auto enc_fn = [&](){
            G1 C1; G1::mul(C1, G, k);              // C1 = [k]G
            G1 x2y2; G1::mul(x2y2, pk_sm2, k);      // [k]pk = (x2,y2)
            uint8_t xb[32], yb[32];
            point_to_32bytes(x2y2, xb, yb);
            std::vector<uint8_t> Z; Z.insert(Z.end(), xb, xb+32); Z.insert(Z.end(), yb, yb+32);
            std::vector<uint8_t> K; sm2_kdf(Z, 256, K);   // KDF 256 位
            uint8_t C2[32]; for (int i=0;i<32;i++) C2[i] = M[i] ^ K[i];
            // C3 = SM3(x2||M||y2)
            sm3::Ctx c3; sm3::init(c3);
            sm3::update(c3, xb, 32); sm3::update(c3, M, 32); sm3::update(c3, yb, 32);
            uint8_t c3out[32]; sm3::final(c3, c3out);
            volatile uint8_t sink = C2[0] ^ c3out[0]; (void)sink;
        };
        double v = bench_ms(enc_fn, N, mn, mx, sd);
        print_json("SM2加密", v, mn, mx, sd, false);
    }

    // ================= 3) SM2 解密 =================
    {
        // 先造一个密文
        uint8_t M[32]; for (int i=0;i<32;i++) M[i] = uint8_t(i);
        Fr k; k.setByCSPRNG();
        G1 C1; G1::mul(C1, G, k);
        G1 x2y2; G1::mul(x2y2, pk_sm2, k);
        uint8_t xb[32], yb[32]; point_to_32bytes(x2y2, xb, yb);
        std::vector<uint8_t> Z; Z.insert(Z.end(), xb, xb+32); Z.insert(Z.end(), yb, yb+32);
        std::vector<uint8_t> K; sm2_kdf(Z, 256, K);
        uint8_t C2[32]; for (int i=0;i<32;i++) C2[i] = M[i] ^ K[i];
        // C3 = SM3(x2 || M || y2)  (加密端计算, 作为完整性校验值)
        uint8_t C3[32];
        {
            sm3::Ctx c3ctx; sm3::init(c3ctx);
            sm3::update(c3ctx, xb, 32); sm3::update(c3ctx, M, 32); sm3::update(c3ctx, yb, 32);
            sm3::final(c3ctx, C3);
        }

        auto dec_fn = [&](){
            G1 rec; G1::mul(rec, C1, sk_sm2);     // [sk]C1 = (x2,y2)
            uint8_t xb2[32], yb2[32]; point_to_32bytes(rec, xb2, yb2);
            std::vector<uint8_t> Z2; Z2.insert(Z2.end(), xb2, xb2+32); Z2.insert(Z2.end(), yb2, yb2+32);
            std::vector<uint8_t> K2; sm2_kdf(Z2, 256, K2);
            uint8_t MM[32]; for (int i=0;i<32;i++) MM[i] = C2[i] ^ K2[i];
            // C3 完整性校验: 重算 u = SM3(x2 || MM || y2), 与密文 C3 比对
            sm3::Ctx uc; sm3::init(uc);
            sm3::update(uc, xb2, 32); sm3::update(uc, MM, 32); sm3::update(uc, yb2, 32);
            uint8_t u[32]; sm3::final(uc, u);
            volatile bool ok = (memcmp(u, C3, 32) == 0);
            (void)ok;
        };
        double v = bench_ms(dec_fn, N, mn, mx, sd);
        print_json("SM2解密", v, mn, mx, sd, false);
    }

    // ================= 4) SM2 签名 (GB/T 32918.2) =================
    // e = SM3(ZA || M); r = (e + x1) mod n (x1 = [k]G.x); s = ((1+d)^-1 (k - r*d)) mod n
    {
        Fr d = sk_sm2;                    // 私钥
        G1 Q = pk_sm2;                    // 公钥
        uint8_t M[32]; for (int i=0;i<32;i++) M[i] = uint8_t(i+1);
        // ZA = SM3(ENTLA || IDA || a || b || gx || gy || px || py)
        // 简化: 用固定 ID 计算一次 ZA (预计算, 不计入签名时间)
        std::vector<uint8_t> ZA;
        {
            uint8_t entla[2] = {0x00, 0x80};  // 128 位 ID
            uint8_t id[16] = {0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38}; // "1234567812345678"
            uint8_t pxb[32], pyb[32]; point_to_32bytes(Q, pxb, pyb);
            sm3::Ctx zc; sm3::init(zc);
            sm3::update(zc, entla, 2); sm3::update(zc, id, 16);
            // a, b, gx, gy 用 32 字节
            uint8_t ab[32], bb[32], gxb[32], gyb[32];
            Sm2Param s;
            // 解析 hex
            auto hex2bytes = [](const char* h, uint8_t* out){
                if (h[0]=='0'&&(h[1]=='x'||h[1]=='X')) h+=2;
                int len = (int)strlen(h);
                auto h2b=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return 0;};
                memset(out,0,32);
                // 解析成字节流(大端): 奇数长度时首字符为单个 nibble 占低位(高位补 0)
                uint8_t tmp[64];
                int nb = 0, i = 0;
                if (len & 1) { tmp[nb++] = (uint8_t)h2b(h[0]); i = 1; }
                for (; i < len; i += 2) {
                    int hi = h2b(h[i]), lo = h2b(h[i+1]);
                    tmp[nb++] = (uint8_t)((hi << 4) | lo);
                }
                // 右对齐到 32 字节大端
                int off = 32 - nb;
                memcpy(out + off, tmp, nb);
            };
            hex2bytes(s.a, ab); hex2bytes(s.b, bb); hex2bytes(s.gx, gxb); hex2bytes(s.gy, gyb);
            sm3::update(zc, ab, 32); sm3::update(zc, bb, 32);
            sm3::update(zc, gxb, 32); sm3::update(zc, gyb, 32);
            sm3::update(zc, pxb, 32); sm3::update(zc, pyb, 32);
            uint8_t zout[32]; sm3::final(zc, zout);
            ZA.assign(zout, zout+32);
        }

        Fr k; k.setByCSPRNG();
        Fr r, s;
        auto sign_fn = [&](){
            // e = SM3(ZA || M)
            std::vector<uint8_t> evec;
            evec.insert(evec.end(), ZA.begin(), ZA.end());
            evec.insert(evec.end(), M, M+32);
            auto eh = sm3::hash(evec.data(), evec.size());
            Fr e; e.setBigEndianMod(eh.data(), 32);   // 大端解释 SM3 摘要并 mod n

            G1 kG; G1::mul(kG, G, k);
            kG.normalize();
            Fr x1; mcl::ecdsa::local::FpToZn(x1, kG.x);
            Fr::add(r, e, x1);              // r = (e + x1) mod n
            // s = (1+d)^-1 (k - r*d)
            Fr one(1), d1, denom, num, inv;
            Fr::add(d1, one, d);             // 1+d
            Fr::inv(inv, d1);
            Fr::mul(num, r, d);              // r*d
            Fr::sub(num, k, num);            // k - r*d
            Fr::mul(s, inv, num);            // s
        };
        double v = bench_ms(sign_fn, N, mn, mx, sd);
        print_json("SM2签名", v, mn, mx, sd, false);

        // ================= 5) SM2 验签 =================
        // 先签名一次得到 (r,s)
        sign_fn();
        Fr rr = r, ss = s;
        auto verify_fn = [&](){
            std::vector<uint8_t> evec;
            evec.insert(evec.end(), ZA.begin(), ZA.end());
            evec.insert(evec.end(), M, M+32);
            auto eh = sm3::hash(evec.data(), evec.size());
            Fr e; e.setBigEndianMod(eh.data(), 32);   // 大端解释 SM3 摘要并 mod n

            Fr t; Fr::add(t, rr, ss);        // t = r+s
            // (x1', y1') = s*G + t*Q
            G1 sG, tQ, R;
            G1::mul(sG, G, ss);
            G1::mul(tQ, Q, t);
            G1::add(R, sG, tQ);
            R.normalize();
            Fr x1p; mcl::ecdsa::local::FpToZn(x1p, R.x);
            Fr chk; Fr::add(chk, e, x1p);    // e + x1'
            volatile bool ok = (chk == rr);
            (void)ok;
        };
        double vv = bench_ms(verify_fn, N, mn, mx, sd);
        print_json("SM2验签", vv, mn, mx, sd, false);
    }

    // ================= 6) SM3 哈希 =================
    {
        uint8_t buf[64]; for (int i=0;i<64;i++) buf[i] = uint8_t(i);
        auto fn = [&](){
            auto h = sm3::hash(buf, 64);
            volatile uint8_t sink = h[0]; (void)sink;
        };
        double v = bench_ms(fn, N, mn, mx, sd);
        print_json("SM3哈希", v, mn, mx, sd, false);
    }

    // ================= 6b) HMAC-SM3 (基于 SM3 的消息认证码) =================
    // 论文中 Auth1/Auth2 使用的 HMAC-SM3_kpid(...): 以 SM3 为底层哈希的 HMAC。
    // 密钥 kpid 为 32 字节 (由 SM3 导出), 消息为若干域拼接。
    {
        uint8_t key[32]; for (int i=0;i<32;i++) key[i] = uint8_t(0xA0 + i);
        uint8_t msg[128]; for (int i=0;i<128;i++) msg[i] = uint8_t(i);
        auto fn = [&](){
            auto h = sm3::hmac(key, 32, msg, 128);
            volatile uint8_t sink = h[0]; (void)sink;
        };
        double v = bench_ms(fn, N, mn, mx, sd);
        print_json("HMAC-SM3", v, mn, mx, sd, false);
    }

    // ================= 7) SM2 同态加密 (唐飞方案) =================
    // 加密: c1=[k]G, c2=[m]G + [k]pk
    {
        Fr m(1234); Fr k; k.setByCSPRNG();
        G1 c1, c2;
        auto enc_fn = [&](){
            G1::mul(c1, G, k);
            G1 t;
            G1::mul(c2, G, m);
            G1::mul(t, pk_sm2, k);
            G1::add(c2, c2, t);
        };
        double v = bench_ms(enc_fn, N, mn, mx, sd);
        print_json("SM2同态加密", v, mn, mx, sd, false);

        // ================= 8) SM2 同态聚合 =================
        G1 ca1, ca2, cb1, cb2;
        { Fr k1,k2; k1.setByCSPRNG(); k2.setByCSPRNG(); G1 t;
          G1::mul(ca1, G, k1); G1::mul(ca2, G, Fr(100)); G1::mul(t, pk_sm2, k1); G1::add(ca2, ca2, t);
          G1::mul(cb1, G, k2); G1::mul(cb2, G, Fr(234)); G1::mul(t, pk_sm2, k2); G1::add(cb2, cb2, t); }
        G1 c1s, c2s;
        auto agg_fn = [&](){
            G1::add(c1s, ca1, cb1);
            G1::add(c2s, ca2, cb2);
        };
        double va = bench_ms(agg_fn, N, mn, mx, sd);
        print_json("SM2同态聚合", va, mn, mx, sd, false);

        // ================= 9) SM2 同态解密 (含 BSGS) =================
        // 小步表 2^16 项(为快速测试, 明文小; 论文用 2^24), 大步 16 项
        const int64_t SMALL = 65536;   // 2^16
        const int BIG = 16;
        std::vector<std::pair<std::string,int64_t>> dummy; (void)dummy;
        // 用 unordered_map 存小步表: x坐标(序列化) -> i
        std::unordered_map<std::string,int64_t> T1;
        T1.reserve(SMALL);
        {
            G1 cur; cur.clear();
            for (int64_t i = 1; i <= SMALL; i++) {
                G1::add(cur, cur, G);
                cur.normalize();
                T1[cur.getStr()] = i;
            }
        }
        std::vector<G1> T2(BIG);
        {
            G1 bigStep; G1::mul(bigStep, G, SMALL);
            for (int j = 0; j < BIG; j++) {
                G1 tmp; G1::mul(tmp, bigStep, j);
                G1::neg(T2[j], tmp);
            }
        }
        // 待解目标: m = 334 (聚合后)
        G1 mG; G1::mul(mG, c1s, sk_sm2); G1::sub(mG, c2s, mG);

        auto dec_fn = [&](){
            G1 R;
            G1::mul(R, c1s, sk_sm2);
            G1::sub(R, c2s, R);
            R.normalize();
            std::string key = R.getStr();
            int64_t mval = -1;
            auto it = T1.find(key);
            if (it != T1.end()) mval = it->second;
            else {
                // 大步搜索: 每次固定减一个负大步点 T2[1] = -SMALL*G,
                // 第 j 次迭代得到 R - j*SMALL*G, 再查小步表
                G1 cur = R;
                for (int j = 1; j < BIG; j++) {
                    G1::add(cur, cur, T2[1]);
                    cur.normalize();
                    it = T1.find(cur.getStr());
                    if (it != T1.end()) { mval = (int64_t)j*SMALL + it->second; break; }
                }
            }
            volatile int64_t v = mval; (void)v;
        };
        double vd = bench_ms(dec_fn, N, mn, mx, sd);
        print_json("SM2同态解密", vd, mn, mx, sd, false);

        // 正确性验证
        {
            G1 R; G1::mul(R, c1s, sk_sm2); G1::sub(R, c2s, R); R.normalize();
            int64_t msum = -1;
            auto it = T1.find(R.getStr());
            if (it != T1.end()) msum = it->second;
            else { G1 cur = R; for (int j=1;j<BIG;j++){ G1::add(cur,cur,T2[1]); cur.normalize(); it=T1.find(cur.getStr()); if(it!=T1.end()){msum=(int64_t)j*SMALL+it->second;break;} } }
            std::cerr << "[verify] SM2同态 100+234=" << msum << (msum==334?" ✓":" ✗") << std::endl;
        }
    }

    // ================= 10) ECC 点乘 (P-256) =================
    double eccmul = 0;
    {
        bool pb;
        initG1only(&pb, mcl::ecparam::NIST_P256);
        G1 P = getG1basePoint();
        Fr k; k.setByCSPRNG(); G1 R;
        eccmul = bench_ms([&](){ G1::mul(R, P, k); }, N, mn, mx, sd);
        print_json("ECC点乘(P-256)", eccmul, mn, mx, sd, false);

        // ================= 11) ECC 加密 (ElGamal) =================
        // 加密: c1=[k]G, c2 = M(作为点? 简化用标量) + [k]pk
        // 这里用 ElGamal 语义: c1=[k]G, c2=[m]G + [k]pk (与 SM2 同态结构一致, 但用 P-256)
        Fr pk_ecc; pk_ecc.setByCSPRNG(); G1 Q_ecc; G1::mul(Q_ecc, P, pk_ecc);
        Fr m(5678); Fr ke; ke.setByCSPRNG();
        G1 ec1, ec2;
        auto ecc_enc = [&](){
            G1::mul(ec1, P, ke);
            G1 t;
            G1::mul(ec2, P, m);
            G1::mul(t, Q_ecc, ke);
            G1::add(ec2, ec2, t);
        };
        double ve = bench_ms(ecc_enc, N, mn, mx, sd);
        print_json("ECC加密(ElGamal)", ve, mn, mx, sd, false);

        // ================= 12) ECC 解密 (ElGamal) =================
        auto ecc_dec = [&](){
            G1 R; G1::mul(R, ec1, pk_ecc);   // [sk]c1
            G1::sub(R, ec2, R);              // [m]G
            volatile bool nz = !R.isZero(); (void)nz;
        };
        double vde = bench_ms(ecc_dec, N, mn, mx, sd);
        print_json("ECC解密(ElGamal)", vde, mn, mx, sd, false);

        // ================= 13) ECC 签名 (ECDSA P-256) =================
        Fr d; d.setByCSPRNG(); G1 Q; G1::mul(Q, P, d);
        Fr e; e.setByCSPRNG();
        Fr r, s; Fr k1; k1.setByCSPRNG();
        auto sign_fn = [&](){
            G1 R; G1::mul(R, P, k1);
            R.normalize();
            Fr x; mcl::ecdsa::local::FpToZn(x, R.x);
            Fr kinv, rd, ed;
            Fr::inv(kinv, k1);
            Fr::mul(rd, x, d);
            Fr::add(ed, e, rd);
            Fr::mul(s, kinv, ed);
            r = x;
        };
        double ves = bench_ms(sign_fn, N, mn, mx, sd);
        print_json("ECC签名(ECDSA)", ves, mn, mx, sd, false);

        // ================= 14) ECC 验签 (ECDSA P-256) =================
        auto verify_fn = [&](){
            Fr sinv, u1, u2;
            Fr::inv(sinv, s);
            Fr::mul(u1, e, sinv);
            Fr::mul(u2, r, sinv);
            G1 A, B, C;
            G1::mul(A, P, u1);
            G1::mul(B, Q, u2);
            G1::add(C, A, B);
            C.normalize();
            Fr xc; mcl::ecdsa::local::FpToZn(xc, C.x);
            volatile bool ok = (xc == r); (void)ok;
        };
        double vever = bench_ms(verify_fn, N, mn, mx, sd);
        print_json("ECC验签(ECDSA)", vever, mn, mx, sd, false);

        // ================= 15) ECC 哈希 (SHA-256) =================
        {
            uint8_t buf[64]; for (int i=0;i<64;i++) buf[i] = uint8_t(i);
            cybozu::Sha256 sha;
            auto fn = [&](){
                sha.clear();                     // 每次重置状态, 保证只处理固定 64 字节
                sha.update(buf, 64);
                uint8_t md[32];
                sha.digest(md, 32, nullptr, 0);  // 仅 Final, 不重复喂入数据
                volatile uint8_t sink = md[0]; (void)sink;
            };
            double vh = bench_ms(fn, N, mn, mx, sd);
            print_json("ECC哈希(SHA-256)", vh, mn, mx, sd, false);
        }
    }

    // ================= 16) 双线性对 (BN254) =================
    {
        initPairing(mcl::BN254);
        G1 P; G2 Q;
        hashAndMapToG1(P, "bench", 5);
        hashAndMapToG2(Q, "bench", 5);
        Fp12 e;
        double pair = bench_ms([&](){ pairing(e, P, Q); }, N, mn, mx, sd);
        print_json("双线性对(BN254)", pair, mn, mx, sd, true);
    }

    std::cout << "}" << std::endl;

    std::cerr << "\n[比值参考] 以 SM2 点乘为基准:" << std::endl;
    return 0;
}
