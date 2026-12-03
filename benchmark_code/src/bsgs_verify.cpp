// ============================================================
//  BSGS 大步搜索正确性验证 (针对审稿意见「测试样本不足, 固定 334 无法检验大步搜索」)
//
//  目的: 用落在「大步区间」的明文, 实测验证修复后的 BSGS 大步逻辑:
//        第 j 次迭代固定加一个负大步点 T2[1] = -SMALL*G, 得 R - j*SMALL*G,
//        当落在小步表命中区间 [1, SMALL] 时恢复 m = j*SMALL + i。
//
//  本程序不参与基准计时, 只做正确性断言, 输出 PASS/FAIL。
// ============================================================
#include <mcl/bn.hpp>
#include <iostream>
#include <unordered_map>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
using namespace mcl::bn;

int main() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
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

    // 小步表参数: 与 all_bench.cpp 一致 (SMALL=2^16, BIG=16)
    const int64_t SMALL = 65536;   // 2^16
    const int    BIG   = 16;

    // 构建小步表 T1: 键 = 点序列化字符串(十进制 getStr), 值 = i (i=1..SMALL)
    std::unordered_map<std::string, int64_t> T1;
    T1.reserve(SMALL);
    {
        G1 cur; cur.clear();
        for (int64_t i = 1; i <= SMALL; i++) {
            G1::add(cur, cur, G);
            cur.normalize();
            T1[cur.getStr()] = i;
        }
    }
    // 大步表 T2[j] = -(j*SMALL*G), j=0..BIG-1
    std::vector<G1> T2(BIG);
    {
        G1 bigStep; G1::mul(bigStep, G, SMALL);
        for (int j = 0; j < BIG; j++) {
            G1 tmp; G1::mul(tmp, bigStep, j);
            G1::neg(T2[j], tmp);
        }
    }
    std::cerr << "[info] BSGS 小步表已建: " << SMALL << " 项, 大步 " << BIG << " 项" << std::endl;

    // 加密: c1=[k]G, c2=[m]G+[k]pk
    auto encrypt = [&](int64_t m) -> std::pair<G1,G1> {
        Fr k; k.setByCSPRNG();
        G1 c1, c2, t;
        G1::mul(c1, G, k);
        G1::mul(c2, G, Fr(m));
        G1::mul(t, pk, k);
        G1::add(c2, c2, t);
        return {c1, c2};
    };

    // BSGS 解密: [m]G = c2 - [sk]c1, 再大步搜索恢复 m
    auto bsgs_recover = [&](const G1& c1, const G1& c2) -> int64_t {
        G1 R;
        G1::mul(R, c1, sk);
        G1::sub(R, c2, R);
        R.normalize();
        std::string key = R.getStr();
        auto it = T1.find(key);
        if (it != T1.end()) return it->second;          // 直接命中小步表
        // 大步搜索: 每次固定加 T2[1] = -SMALL*G
        G1 cur = R;
        for (int j = 1; j < BIG; j++) {
            G1::add(cur, cur, T2[1]);
            cur.normalize();
            it = T1.find(cur.getStr());
            if (it != T1.end()) return (int64_t)j*SMALL + it->second;
        }
        return -1;  // 未恢复
    };

    // 测试用例: 覆盖「直接命中」「走 1~3 次大步」「大步边界」
    struct Case { int64_t m; const char* desc; };
    std::vector<Case> cases = {
        {334,      "直接命中小步表 (回归)"},
        {70000,    "1×65536+4464, 走 1 次大步"},
        {131072,   "2×65536, 大步边界整数倍"},
        {200000,   "3×65536+3392, 走 3 次大步"},
        {500000,   "7×65536+41136, 走 7 次大步"},
    };

    int pass = 0, fail = 0;
    for (auto& c : cases) {
        auto [c1, c2] = encrypt(c.m);
        int64_t rec = bsgs_recover(c1, c2);
        bool ok = (rec == c.m);
        if (ok) pass++; else fail++;
        std::cout << "[case] m=" << c.m << " (" << c.desc << ") -> 恢复=" << rec
                  << (ok ? "  PASS" : "  FAIL") << std::endl;
    }

    std::cout << "==============================" << std::endl;
    std::cout << "结果: " << pass << " 通过, " << fail << " 失败"
              << (fail == 0 ? "  [全部正确]" : "  [存在错误]") << std::endl;
    return (fail == 0) ? 0 : 1;
}
