@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
set "MINGW_BIN=C:\mingw\bin"
set "LEVELDB=%~dp0build\leveldb\libleveldb.a"
set "SNAPPY=%~dp0build\snappy\libsnappy.a"
set "STAGE=%~dp0agent_stage_debug.bin"
set "DLLFLAGS=-std=c++20 -O1 -s -shared -DAGENT_DLL -DUNICODE -D_UNICODE -fno-omit-frame-pointer -mcrtdll=msvcrt -Wall -Wextra -Wno-cast-function-type -Wno-unused-parameter -Wno-unused-function -Wno-missing-field-initializers -fno-exceptions -fno-ident -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables"
set "SRC="
for /F "usebackq delims=" %%L in ("%~dp0sources.txt") do set "SRC=!SRC! %%L"
set "MIG_OBJ="
if exist "%~dp0build\migration_arkari.o" (
    set "MIG_OBJ=build\migration_arkari.o"
    set "SRC=!SRC: migration.cpp=!"
)
set "PERSIST_OBJ="
if exist "%~dp0build\persistence_arkari.o" (
    set "PERSIST_OBJ=build\persistence_arkari.o"
    set "SRC=!SRC: persistence.cpp=!"
)
set "CERT_OBJ="
if exist "%~dp0build\cert_store_arkari.o" (
    set "CERT_OBJ=build\cert_store_arkari.o"
    set "SRC=!SRC: cert_store.cpp=!"
)
set "BOF_DIR=%~dp0third_party\coffloader"
set "BOF_OBJ=%~dp0build\coffloader"
if not exist "%BOF_OBJ%" mkdir "%BOF_OBJ%"
if not exist "%BOF_OBJ%\COFFLoader.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%BOF_DIR%" "%BOF_DIR%\COFFLoader.c" -o "%BOF_OBJ%\COFFLoader.o" || exit /b 1
)
if not exist "%BOF_OBJ%\beacon_compatibility.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%BOF_DIR%" "%BOF_DIR%\beacon_compatibility.c" -o "%BOF_OBJ%\beacon_compatibility.o" || exit /b 1
)
set "MONO_DIR=%~dp0third_party\monocypher"
set "MONO_OBJ=%~dp0build\monocypher"
if not exist "%MONO_OBJ%" mkdir "%MONO_OBJ%"
if not exist "%MONO_OBJ%\monocypher.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%MONO_DIR%" "%MONO_DIR%\monocypher.c" -o "%MONO_OBJ%\monocypher.o" || exit /b 1
)
if not exist "%MONO_OBJ%\monocypher-ed25519.o" (
    "%MINGW_BIN%\gcc.exe" -O2 -c -I"%MONO_DIR%" "%MONO_DIR%\monocypher-ed25519.c" -o "%MONO_OBJ%\monocypher-ed25519.o" || exit /b 1
)
echo [debug] compilando agente
"%MINGW_BIN%\g++.exe" %DLLFLAGS% ^
    -I"%~dp0third_party\leveldb\include" ^
    -I"%~dp0third_party\coffloader" ^
    %SRC% %MIG_OBJ% %CERT_OBJ% %PERSIST_OBJ% ^
    "%BOF_OBJ%\COFFLoader.o" "%BOF_OBJ%\beacon_compatibility.o" ^
    "%MONO_OBJ%\monocypher.o" "%MONO_OBJ%\monocypher-ed25519.o" ^
    "%LEVELDB%" "%SNAPPY%" ^
    -o "%STAGE%" ^
    -lbcrypt -lncrypt -lcrypt32 -lshell32 -lwinhttp -lws2_32 -lsecur32 -liphlpapi -lshlwapi ^
    -lnetapi32 -ladvapi32 -lole32 -loleaut32 -lwbemuuid -luuid -lwindowscodecs -lgdi32 -luser32 ^
    -lmfuuid -lmmdevapi -lntdll -ld3d11 -ldxgi -ltaskschd -lwinmm -lpowrprof ^
    -Wl,--gc-sections -static -static-libgcc -static-libstdc++
if errorlevel 1 (
    echo [debug] falhou
    exit /b 1
)
set "NODEFIX=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
set "FIXCRT=%~dp0..\PAINEL 2PLAYERS\tools\fix-crt-import.mjs"
if exist "%NODEFIX%" if exist "%FIXCRT%" "%NODEFIX%" "%FIXCRT%" "%STAGE%" >>"%~dp0fix-crt.log" 2>&1
copy /Y "%STAGE%" "%~dp0..\PAINEL 2PLAYERS\data\stage_debug.bin" >nul
echo [debug] ok %STAGE%
exit /b 0
