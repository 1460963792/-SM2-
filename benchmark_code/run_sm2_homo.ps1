# 编译并运行 sm2_homo_bench.cpp（SM2 加法同态，2^24 BSGS 精确复刻）
# 兼容 Windows PowerShell 5.1
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$gxx = "C:\Users\zhang\WorkBuddy\2026-09-25-11-17-02\mingw64\bin\g++.exe"
$mclInc = Join-Path $root "mcl\include"
$mclLib = Join-Path $root "mcl\lib256\libmcl.a"
$src = Join-Path $root "src\sm2_homo_bench.cpp"
$out = Join-Path $root "sm2_homo_bench.exe"

$env:PATH = "C:\Users\zhang\WorkBuddy\2026-09-25-11-17-02\mingw64\bin;" + $env:PATH
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "== Compiling sm2_homo_bench.cpp ==" -ForegroundColor Cyan
& $gxx -std=c++17 -O2 `
  -DMCL_SIZEOF_UNIT=8 -DMCL_FP_BIT=256 -DMCL_FR_BIT=256 `
  -DMCL_DONT_USE_XBYAK -DMCL_BINT_ASM=0 -DMCL_MSM=0 `
  -I $mclInc $src $mclLib -o $out

if ($LASTEXITCODE -ne 0) {
    Write-Host "[Error] compile failed (exit=$LASTEXITCODE)" -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "== Running sm2_homo_bench.exe (2^24 baby-step table, ~128MB) ==" -ForegroundColor Cyan
& $out
exit $LASTEXITCODE
