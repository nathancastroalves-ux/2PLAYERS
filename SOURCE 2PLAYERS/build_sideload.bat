@echo off
rem Gera SIDELOAD.dll (agente com DllMain proprio + rodape de config) para
rem entrega por host Microsoft assinado. Rode depois do BUILD.cmd normal.
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
if defined MINGW_BIN if exist "%MINGW_BIN%\g++.exe" goto :mingw_ok
set "MINGW_BIN="
for %%D in (
    "C:\mingw\bin"
    "%~dp0mingw64\bin"
    "%~dp0..\mingw\bin"
) do (
    if not defined MINGW_BIN if exist "%%~D\g++.exe" set "MINGW_BIN=%%~D"
)
if not defined MINGW_BIN (
    echo [ERRO] MinGW nao encontrado.
    exit /b 1
)
:mingw_ok
set "SRC="
for /F "usebackq delims=" %%L in ("%~dp0sources.txt") do set "SRC=!SRC! %%L"
set "OBFNODE=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
if not exist "%OBFNODE%" set "OBFNODE=C:\Program Files\nodejs\node.exe"
if not exist "%OBFNODE%" ( echo [ERRO] node ausente para obfuscate-literals & exit /b 1 )
if exist "%~dp0..\_tools\obfuscate-literals.mjs" (
    "%OBFNODE%" "%~dp0..\_tools\obfuscate-literals.mjs"
    if errorlevel 1 ( echo [ERRO] obfuscate-literals falhou & exit /b 1 )
) else (
    echo [ERRO] obfuscate-literals.mjs ausente & exit /b 1
)
set "BOF_DIR=%~dp0third_party\coffloader"
set "BOF_OBJ=%~dp0build\coffloader"
if not exist "%BOF_OBJ%" mkdir "%BOF_OBJ%"
if not exist "%BOF_OBJ%\COFFLoader.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%BOF_DIR%" "%BOF_DIR%\COFFLoader.c" -o "%BOF_OBJ%\COFFLoader.o"
    if errorlevel 1 ( echo [ERRO] COFFLoader.c falhou & exit /b 1 )
)
if not exist "%BOF_OBJ%\beacon_compatibility.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%BOF_DIR%" "%BOF_DIR%\beacon_compatibility.c" -o "%BOF_OBJ%\beacon_compatibility.o"
    if errorlevel 1 ( echo [ERRO] beacon_compatibility.c falhou & exit /b 1 )
)
set "MONO_DIR=%~dp0third_party\monocypher"
set "MONO_OBJ=%~dp0build\monocypher"
if not exist "%MONO_OBJ%" mkdir "%MONO_OBJ%"
if not exist "%MONO_OBJ%\monocypher.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%MONO_DIR%" "%MONO_DIR%\monocypher.c" -o "%MONO_OBJ%\monocypher.o"
    if errorlevel 1 ( echo [ERRO] monocypher.c falhou & exit /b 1 )
)
if not exist "%MONO_OBJ%\monocypher-ed25519.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%MONO_DIR%" "%MONO_DIR%\monocypher-ed25519.c" -o "%MONO_OBJ%\monocypher-ed25519.o"
    if errorlevel 1 ( echo [ERRO] monocypher-ed25519.c falhou & exit /b 1 )
)
set "DLLFLAGS=-std=c++20 -O2 -s -shared -DAGENT_DLL -DUNICODE -D_UNICODE -fno-omit-frame-pointer -mcrtdll=msvcrt -Wall -Wextra -Wno-cast-function-type -Wno-unused-parameter -Wno-unused-function -Wno-missing-field-initializers -fno-exceptions -fno-ident -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -include "%~dp0obf_literal.h""
"%MINGW_BIN%\g++.exe" %DLLFLAGS% ^
    -I"%~dp0third_party\leveldb\include" ^
    -I"%~dp0third_party\coffloader" ^
    %SRC% "%~dp0sideload\sideload_entry.cpp" ^
    "%BOF_OBJ%\COFFLoader.o" "%BOF_OBJ%\beacon_compatibility.o" ^
    "%MONO_OBJ%\monocypher.o" "%MONO_OBJ%\monocypher-ed25519.o" ^
    "%~dp0build\leveldb\libleveldb.a" "%~dp0build\snappy\libsnappy.a" ^
    -o "%~dp0SIDELOAD.dll" ^
    -lbcrypt -lncrypt -lcrypt32 -lshell32 -lwinhttp -lws2_32 -lsecur32 -liphlpapi -lshlwapi ^
    -lnetapi32 -ladvapi32 -lole32 -loleaut32 -lwbemuuid -luuid -lwindowscodecs -lgdi32 -luser32 ^
    -lmfuuid -lmmdevapi -lntdll -ld3d11 -ldxgi -ltaskschd -lwinmm -lpowrprof ^
    -Wl,--gc-sections -static -static-libgcc -static-libstdc++
if errorlevel 1 (
    echo [ERRO] SIDELOAD.dll falhou.
    exit /b 1
)
"%MINGW_BIN%\gcc.exe" -O2 -s -shared -static-libgcc -o "%~dp0..\PAINEL 2PLAYERS\tools\hold.dll" "%~dp0sideload\hold.c"
if errorlevel 1 exit /b 1
echo [OK] SIDELOAD.dll e tools\hold.dll gerados.
exit /b 0
