@echo off
rem ---------------------------------------------------------------------------
rem 2PLAYERS  entrada UNICA de build (userland).
rem   deps  : Snappy + LevelDB + grabber_res.o (so na primeira vez)
rem   agente: agent_stage.bin -> payload.bin -> FINALIZAD0.exe + STAGE1.exe
rem   copia os artefatos para PAINEL 2PLAYERS\data
rem ---------------------------------------------------------------------------
setlocal EnableExtensions
cd /d "%~dp0"
set "SRC=%~dp0SOURCE 2PLAYERS"

set "PRECISA_DEPS="
if not exist "%SRC%\build\leveldb\libleveldb.a" set "PRECISA_DEPS=1"
if not exist "%SRC%\build\snappy\libsnappy.a" set "PRECISA_DEPS=1"
if not exist "%SRC%\grabber_res.o" set "PRECISA_DEPS=1"
if defined PRECISA_DEPS (
    call "%SRC%\build_deps.bat"
    if errorlevel 1 (
        echo [ERRO] dependencias falharam.
        exit /b 1
    )
)

call "%SRC%\build_final.bat"
if errorlevel 1 (
    echo [ERRO] build do agente falhou.
    exit /b 1
)
echo [OK] build completo: FINALIZAD0.exe, STAGE1.exe, payload.bin e data\ do painel atualizados.
exit /b 0
