# 性能基准测试代码（自包含可运行）

本目录包含论文《基于SM2的动态无线充电认证与信誉管理方案》第 7 节性能分析所依赖的全部基准测试代码，克隆后即可编译运行。

> 📄 **针对审稿意见的逐条回应说明见 [`审稿意见回应说明.md`](审稿意见回应说明.md)**——该文档交代了逐实体逐步骤运算计数、SM2/SM3/HMAC 实现路径、mcl 版本与编译选项、输入长度、测试波动、Asokraj 方案近似误差、安全参数统一与「已计开销」限定等可复现性依据。

## 目录结构

```
benchmark_code/
├── README.md               # 快速开始与编译运行说明
├── 审稿意见回应说明.md      # 逐条回应审稿意见（可复现性依据）
├── build_and_run.bat       # Windows 一键编译运行脚本（命令行）
├── run_all_bench.ps1       # VSCode 任务：编译并运行 SM2/ECC 基准
├── run_sm2_homo.ps1        # VSCode 任务：编译并运行 SM2 同态
├── .vscode/tasks.json      # VSCode 一键运行任务（Ctrl+Shift+B）
├── src/                    # 论文用到的源码
│   ├── all_bench.cpp       # 表3 主体：SM2/SM3/HMAC-SM3/ECC/双线性对 17 项
│   ├── sm3.hpp             # 手写 SM3 + HMAC-SM3（被 all_bench 依赖）
│   ├── sm2_homo_bench.cpp  # SM2 加法同态（2^24 BSGS 精确复刻）
│   ├── bsgs_verify.cpp     # BSGS 大步搜索正确性验证（大步区间用例）
│   ├── rsa_bench.py        # RSA 四项（朴素模幂）
│   └── rsa_bench_fair.py   # RSA 四项（openssl speed CRT 公平版）
├── mcl/                    # mcl v3.04 库（自包含，无需另装）
│   ├── include/            # 头文件
│   └── lib256/libmcl.a     # 256 位预编译静态库
└── results/                # 运行结果 JSON
```

## 快速开始（Windows）

### 方式一：VSCode 一键运行（推荐）

用 VSCode 打开本目录后，按 `Ctrl+Shift+B` 运行默认任务（编译并运行 `all_bench.cpp` 的 17 项基准）；或按 `Ctrl+Shift+P` → 「Tasks: Run Task」选择其他任务：

| 任务 | 作用 |
|---|---|
| 运行 SM2/ECC 基准 (all_bench) | 编译并运行 SM2/SM3/HMAC-SM3/ECC/双线性对 17 项 |
| 运行 SM2 同态基准 (2^24 BSGS) | 编译并运行 SM2 加法同态 |
| 运行 BSGS 大步正确性验证 | 编译并运行大步区间解密用例（m=70000 等） |
| 运行 RSA 基准 (朴素版) | RSA 四项（朴素模幂） |
| 运行 RSA 基准 (OpenSSL CRT 公平版) | RSA 四项（openssl speed CRT） |

### 方式二：命令行脚本

```bat
cd benchmark_code
build_and_run.bat            # 编译并运行全部（SM2/ECC/双线性对 + 同态 + RSA）
build_and_run.bat sm2        # 仅 SM2/SM3/ECC/双线性对
build_and_run.bat homo       # 仅 SM2 同态
build_and_run.bat rsa        # 仅 RSA
```

## 手动编译（跨平台）

需要：g++（支持 C++17）、Python 3（仅 RSA 用）。

```bash
# 编译 all_bench（SM2/SM3/ECC/双线性对，17 项）
g++ -std=c++17 -O2 \
  -DMCL_SIZEOF_UNIT=8 -DMCL_FP_BIT=256 -DMCL_FR_BIT=256 \
  -DMCL_DONT_USE_XBYAK -DMCL_BINT_ASM=0 -DMCL_MSM=0 \
  -I mcl/include src/all_bench.cpp mcl/lib256/libmcl.a \
  -o all_bench

# 运行
./all_bench

# 编译 SM2 同态
g++ -std=c++17 -O2 \
  -DMCL_SIZEOF_UNIT=8 -DMCL_FP_BIT=256 -DMCL_FR_BIT=256 \
  -DMCL_DONT_USE_XBYAK -DMCL_BINT_ASM=0 -DMCL_MSM=0 \
  -I mcl/include src/sm2_homo_bench.cpp mcl/lib256/libmcl.a \
  -o sm2_homo_bench

# RSA（Python，密钥 1024 位，e=65537，明文 32 字节）
python src/rsa_bench.py
python src/rsa_bench_fair.py   # OpenSSL CRT 官方口径
```

> 注意：Windows 下运行编译出的 `.exe` 需保证 MinGW 运行时 DLL 在 PATH 中（若用 MSYS2/MinGW-w64 安装的 g++，其 `bin` 目录通常已在 PATH）。

## 环境与版本

| 项目 | 取值 |
|---|---|
| CPU | AMD Ryzen 5 9600X |
| 编译器 | MinGW-w64 GCC 16.2.0（`-O2`，C++17） |
| mcl 库 | herumi/mcl v3.04（自包含于 `mcl/`） |
| RSA | Python 3.13 + OpenSSL 3.5.7；**密钥 1024 位、e=65537、明文 32 字节**（朴素版裸模幂，公平版 OpenSSL CRT） |
