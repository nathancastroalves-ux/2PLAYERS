@echo off
rem ---------------------------------------------------------------------------
rem Dependencias do agente: Snappy, LevelDB e grabber_res.o.
rem Entrada unica de build: ..\BUILD.cmd (chama isto quando falta a lib e
rem depois build_final.bat).
rem ---------------------------------------------------------------------------
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

if defined MINGW_BIN if exist "%MINGW_BIN%\g++.exe" goto :mingw_ok
set "MINGW_BIN="
for %%D in (
    "C:\mingw\bin"
    "%~dp0mingw64\bin"
    "%~dp0..\mingw\bin"
    "%~dp0..\grabber\winlibs-x86_64-posix-seh-gcc-16.2.0-mingw-w64ucrt-14.0.0-r3\mingw64\bin"
) do (
    if not defined MINGW_BIN if exist "%%~D\g++.exe" set "MINGW_BIN=%%~D"
)
if not defined MINGW_BIN (
    echo [ERRO] MinGW nao encontrado. Defina MINGW_BIN.
    exit /b 1
)
:mingw_ok

if not exist "%MINGW_BIN%\cmake.exe" (
    echo [ERRO] CMake do toolchain nao encontrado em %MINGW_BIN%.
    exit /b 1
)

set "MINGW_FWD=%MINGW_BIN:\=/%"
set "SNAPPY_SRC=%~dp0third_party\snappy"
set "SNAPPY_BUILD=%~dp0build\snappy"
set "LEVELDB_SRC=%~dp0third_party\leveldb"
set "LEVELDB_BUILD=%~dp0build\leveldb"
set "SNAPPY_SRC_FWD=%SNAPPY_SRC:\=/%"
set "SNAPPY_BUILD_FWD=%SNAPPY_BUILD:\=/%"

echo [deps 1/3] Snappy
"%MINGW_BIN%\cmake.exe" --fresh -S "%SNAPPY_SRC%" -B "%SNAPPY_BUILD%" -G Ninja ^
    "-DCMAKE_C_COMPILER=%MINGW_FWD%/gcc.exe" ^
    "-DCMAKE_CXX_COMPILER=%MINGW_FWD%/g++.exe" ^
    "-DCMAKE_MAKE_PROGRAM=%MINGW_FWD%/ninja.exe" ^
    -DCMAKE_BUILD_TYPE=Release -DSNAPPY_BUILD_TESTS=OFF ^
    -DSNAPPY_BUILD_BENCHMARKS=OFF
if errorlevel 1 exit /b 1
"%MINGW_BIN%\cmake.exe" --build "%SNAPPY_BUILD%" --target snappy --parallel
if errorlevel 1 exit /b 1

echo [deps 2/3] LevelDB
"%MINGW_BIN%\cmake.exe" --fresh -S "%LEVELDB_SRC%" -B "%LEVELDB_BUILD%" -G Ninja ^
    "-DCMAKE_C_COMPILER=%MINGW_FWD%/gcc.exe" ^
    "-DCMAKE_CXX_COMPILER=%MINGW_FWD%/g++.exe" ^
    "-DCMAKE_MAKE_PROGRAM=%MINGW_FWD%/ninja.exe" ^
    "-DCMAKE_CXX_FLAGS=-DHAVE_SNAPPY=1 -I%SNAPPY_SRC_FWD% -I%SNAPPY_BUILD_FWD%" ^
    -DCMAKE_BUILD_TYPE=Release -DLEVELDB_BUILD_TESTS=OFF ^
    -DLEVELDB_BUILD_BENCHMARKS=OFF -DLEVELDB_INSTALL=OFF
if errorlevel 1 exit /b 1
"%MINGW_BIN%\cmake.exe" --build "%LEVELDB_BUILD%" --target leveldb --parallel
if errorlevel 1 exit /b 1

echo [deps 3/3] recurso grabber_res.o
"%MINGW_BIN%\windres.exe" -c 65001 grabber.rc -O coff -o grabber_res.o
if errorlevel 1 exit /b 1

echo [OK] dependencias prontas
exit /b 0
