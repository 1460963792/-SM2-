// SM2 加法同态加密(唐飞方案)耗时测试 —— 精确复刻论文算法版
// 依据:
//   1. 论文《基于国密SM2和SM9的加法同态加密方案》(唐飞, 密码学报 2022)
//      第3.1节方案构造 + 第5.2节表2
//   2. 论文作者开源实现 GitHub: ShallMate/-Homomorphic-SM2-9 (sm2enc.go)
//
// 论文作者的 BSGS 解密算法 (LgwHDec + init):
//   预计算(程序启动一次, 约128MB内存):
//     T1: 小步表, 16777216 = 2^24 个点 i*G (i=1..2^24), 键=x坐标, 值=i
//     T2: 大步表, 256 个点 j*(2^24)*G 的负点 (j=0..255)
//   解密(每次):
//     [m]G = c2 - [sk]c1          (1次点乘 + 1次点加)
//     先查 T1[mG.x], 命中即得 m;
//     否则最多 256 次大步: mG += T2[j], 再查 T1
//
// 这就是论文表2里"基于SM2同态加密"解密 1.210ms (≈10×标量乘0.118ms)的真实来源。
//
// 本程序精确复刻该算法, 用 mcl 的 G1 点运算实现。
#include <mcl/bn.hpp>
#include <iostream>
#include <chrono>
#include <vector>
#include <algorithm>
#include <cmath>
#include <unordered_map>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
using namespace mcl::bn;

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

struct Cipher { G1 c1, c2; };

int main() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8); // 终端按 UTF-8 显示中文, 避免乱码
#endif
    bool pb;
    const char* p  = "0xfffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff";
    const char* n  = "0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123";
    const char* a  = "0xfffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc";
    const char* b  = "0x28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93";
    const char* gx = "0x32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7";
    const char* gy = "0xbc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0";

    Fr::init(&pb, n);
    Fp::init(&pb, p);
    G1::init(&pb, a, b);
    Fp x, y; x.setStr(&pb, gx); y.setStr(&pb, gy);
    G1 G; G.set(&pb, x, y, false);

    Fr sk; sk.setByCSPRNG();
    G1 pk; G1::mul(pk, G, sk);

    const int N = 1000;
    double mn, mx, sd;
    Fr m(1234);
    Fr k; k.setByCSPRNG();

    // ===== 1) 加密 =====
    Cipher c;
    auto enc_fn = [&](){
        G1::mul(c.c1, G, k);
        G1 t;
        G1::mul(c.c2, G, m);
        G1::mul(t, pk, k);
        G1::add(c.c2, c.c2, t);
    };
    double enc = bench_ms(enc_fn, N, mn, mx, sd);
    std::cout << "{\n  \"SM2同态加密\": {\"avg_ms\": " << enc << ", \"min_ms\": " << mn << ", \"max_ms\": " << mx << ", \"std_ms\": " << sd << "}," << std::endl;

    // ===== 预生成两个密文 =====
    Cipher ca, cb;
    { Fr k1, k2; k1.setByCSPRNG(); k2.setByCSPRNG();
      G1 t;
      G1::mul(ca.c1, G, k1); G1::mul(ca.c2, G, Fr(100)); G1::mul(t, pk, k1); G1::add(ca.c2, ca.c2, t);
      G1::mul(cb.c1, G, k2); G1::mul(cb.c2, G, Fr(234)); G1::mul(t, pk, k2); G1::add(cb.c2, cb.c2, t); }

    // ===== 2) 聚合 =====
    Cipher csum;
    auto agg_fn = [&](){
        G1::add(csum.c1, ca.c1, cb.c1);
        G1::add(csum.c2, ca.c2, cb.c2);
    };
    double agg = bench_ms(agg_fn, N, mn, mx, sd);
    std::cout << "  \"SM2同态聚合\": {\"avg_ms\": " << agg << ", \"min_ms\": " << mn << ", \"max_ms\": " << mx << ", \"std_ms\": " << sd << "}," << std::endl;

    // ===== 3) 解密: 精确复刻论文 BSGS =====
    // 小步 2^24 = 16777216 项 (论文: 约128MB), 大步 256 项
    const int64_t SMALL = 16777216;   // 2^24
    const int    BIG   = 256;         // 2^8
    // 32比特明文 = 2^32 = SMALL * BIG

    // 小步表: key = G1 序列化字节(用 x 坐标), value = i
    std::unordered_map<std::string, int64_t> T1;
    T1.reserve(SMALL);

    // 大步表: 存 T2[j] = -(j * SMALL * G)
    std::vector<G1> T2(BIG);

    // 预计算小步表 (程序启动一次; 论文 init() 的行为)
    {
        G1 cur; cur.clear();
        for (int64_t i = 1; i <= SMALL; i++) {
            G1::add(cur, cur, G);
            // 用 x 坐标的低 8 字节做键(论文用完整 x 字符串, 这里用字节序列等价)
            char key[64];
            cur.normalize();
            // 序列化 x
            std::string k = cur.getStr(mcl::IoSerialize);
            T1.emplace(std::move(k), i);
        }
        // 大步: T2[j] = -(j * SMALL * G)
        G1 bigStep;  // SMALL * G
        G1::mul(bigStep, G, SMALL);
        G1 negStep;
        for (int j = 0; j < BIG; j++) {
            G1 tmp;
            G1::mul(tmp, bigStep, j);
            G1::neg(T2[j], tmp);  // 存负点
        }
        std::cerr << "[info] BSGS 小步表已建: " << SMALL << " 项" << std::endl;
    }

    // 待解目标: 聚合后 m = 334
    G1 mG;
    G1::mul(mG, csum.c1, sk);
    G1::sub(mG, csum.c2, mG);

    // 解密计时 (点乘 + 点减 + BSGS 大步查表)
    double dec = 0, dec_mn, dec_mx, dec_sd;
    {
        auto dec_fn = [&](){
            G1 R;
            G1::mul(R, csum.c1, sk);       // [sk]c1
            G1::sub(R, csum.c2, R);        // [m]G
            // BSGS 恢复 m
            int64_t mval = -1;
            R.normalize();
            std::string key = R.getStr(mcl::IoSerialize);
            auto it = T1.find(key);
            if (it != T1.end()) {
                mval = it->second;
            } else {
                G1 cur = R;
                for (int j = 1; j < BIG; j++) {
                    G1::add(cur, cur, T2[1]);   // 每次固定减一个负大步点 -SMALL*G
                    cur.normalize();
                    key = cur.getStr(mcl::IoSerialize);
                    it = T1.find(key);
                    if (it != T1.end()) {
                        mval = (int64_t)j * SMALL + it->second;
                        break;
                    }
                }
            }
            volatile int64_t v = mval; (void)v;
        };
        dec = bench_ms(dec_fn, N, dec_mn, dec_mx, dec_sd);
    }
    std::cout << "  \"SM2同态解密\": {\"avg_ms\": " << dec << ", \"min_ms\": " << dec_mn << ", \"max_ms\": " << dec_mx << ", \"std_ms\": " << dec_sd << "}" << std::endl;
    std::cout << "}" << std::endl;

    // 正确性验证
    {
        G1 R;
        G1::mul(R, csum.c1, sk);
        G1::sub(R, csum.c2, R);
        R.normalize();
        std::string key = R.getStr(mcl::IoSerialize);
        int64_t msum = -1;
        auto it = T1.find(key);
        if (it != T1.end()) msum = it->second;
        else {
            G1 cur = R;
            for (int j = 1; j < BIG; j++) {
                G1::add(cur, cur, T2[1]); cur.normalize();
                key = cur.getStr(mcl::IoSerialize);
                it = T1.find(key);
                if (it != T1.end()) { msum = (int64_t)j*SMALL + it->second; break; }
            }
        }
        std::cerr << "[verify] BSGS 解密聚合结果 = " << msum << " (期望 100+234=334)" << std::endl;
        std::cerr << "[verify] " << (msum == 334 ? "加法同态正确" : "错误") << std::endl;
    }
    std::cerr << "[info] 点乘基准 0.138ms; 加密/点乘 = " << enc/0.138
              << "; 解密/点乘 = " << dec/0.138 << std::endl;
    return 0;
}
