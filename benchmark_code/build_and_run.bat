@echo off
chcp 65001 >nul
REM ============================================================
REM  论文《基于SM2的动态无线充电认证与信誉管理方案》
REM  性能基准测试 —— 一键编译并运行
REM  用法: build_and_run.bat [all|sm2|homo|rsa]
REM    all  : 编译并运行全部 (默认)
REM    sm2  : 仅 SM2/SM3/ECC/双线性对 (all_bench.cpp)
REM    homo : 仅 SM2 同态 (sm2_homo_bench.cpp)
REM    rsa  : 仅 RSA (Python)
REM ============================================================

setlocal
set "ROOT=%~dp0"
REM 优先使用父目录的 mingw64 (本地开发环境), 不存在则回退到系统 PATH 的 g++
set "GXX=%ROOT%..\mingw64\bin\g++.exe"
if not exist "%GXX%" set "GXX=g++"
set "PY=python"

set "MCL_INC=%ROOT%mcl\include"
set "MCL_LIB=%ROOT%mcl\lib256\libmcl.a"
set "MCL_FLAGS=-std=c++17 -O2 -DMCL_SIZEOF_UNIT=8 -DMCL_FP_BIT=256 -DMCL_FR_BIT=256 -DMCL_DONT_USE_XBYAK -DMCL_BINT_ASM=0 -DMCL_MSM=0"

set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=all"

if "%TARGET%"=="all" goto :all
if "%TARGET%"=="sm2" goto :sm2
if "%TARGET%"=="homo" goto :homo
if "%TARGET%"=="rsa" goto :rsa
echo 未知参数: %TARGET%
goto :eof

:all
call :sm2
call :homo
call :rsa
goto :eof

:sm2
echo.
echo ============ [1/3] 编译并运行 all_bench (SM2/SM3/ECC/双线性对) ============
"%GXX%" %MCL_FLAGS% -I"%MCL_INC%" "%ROOT%src\all_bench.cpp" "%MCL_LIB%" -o "%ROOT%all_bench.exe"
if errorlevel 1 ( echo [错误] all_bench 编译失败 & goto :eof )
"%ROOT%all_bench.exe" > "%ROOT%results\all_bench_result.json" 2>"%ROOT%results\all_bench_result.log"
echo [完成] 结果已写入 results\all_bench_result.json
goto :eof

:homo
echo.
echo ============ [2/3] 编译并运行 sm2_homo_bench (SM2 同态) ============
"%GXX%" %MCL_FLAGS% -I"%MCL_INC%" "%ROOT%src\sm2_homo_bench.cpp" "%MCL_LIB%" -o "%ROOT%sm2_homo_bench.exe"
if errorlevel 1 ( echo [错误] sm2_homo_bench 编译失败 & goto :eof )
"%ROOT%sm2_homo_bench.exe" > "%ROOT%results\sm2_homo_result.json" 2>"%ROOT%results\sm2_homo_result.log"
echo [完成] 结果已写入 results\sm2_homo_result.json
goto :eof

:rsa
echo.
echo ============ [3/3] 运行 rsa_bench (RSA, Python) ============
"%PY%" "%ROOT%src\rsa_bench.py" > "%ROOT%results\rsa_bench_result.json"
if errorlevel 1 ( echo [错误] rsa_bench 运行失败 & goto :eof )
echo [完成] 结果已写入 results\rsa_bench_result.json
echo.
echo ============ [可选] RSA 公平版 (openssl speed CRT) ============
"%PY%" "%ROOT%src\rsa_bench_fair.py"
goto :eof
