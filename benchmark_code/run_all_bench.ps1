# 编译并运行 all_bench.cpp（SM2/SM3/HMAC-SM3/ECC/双线性对 17 项基准）
# 兼容 Windows PowerShell 5.1
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$gxx = "C:\Users\zhang\WorkBuddy\2026-09-25-11-17-02\mingw64\bin\g++.exe"
$mclInc = Join-Path $root "mcl\include"
$mclLib = Join-Path $root "mcl\lib256\libmcl.a"
$src = Join-Path $root "src\all_bench.cpp"
$out = Join-Path $root "all_bench.exe"

# 把 mingw64 的 DLL 加进 PATH（运行时需要）
$env:PATH = "C:\Users\zhang\WorkBuddy\2026-09-25-11-17-02\mingw64\bin;" + $env:PATH
# 让控制台按 UTF-8 显示中文
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "== Compiling all_bench.cpp ==" -ForegroundColor Cyan
& $gxx -std=c++17 -O2 `
  -DMCL_SIZEOF_UNIT=8 -DMCL_FP_BIT=256 -DMCL_FR_BIT=256 `
  -DMCL_DONT_USE_XBYAK -DMCL_BINT_ASM=0 -DMCL_MSM=0 `
  -I $mclInc $src $mclLib -o $out

if ($LASTEXITCODE -ne 0) {
    Write-Host "[Error] compile failed (exit=$LASTEXITCODE)" -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "== Running all_bench.exe ==" -ForegroundColor Cyan
& $out
exit $LASTEXITCODE
