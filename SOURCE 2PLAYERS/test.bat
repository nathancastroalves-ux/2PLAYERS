@echo off
setlocal

cd /d "%~dp0"
title Test - ChromeUpdater

rem O gcc entrega ao ld o caminho do default-manifest.o sem aspas: caminho do
rem compilador com espaco quebra o link. C:\mingw\bin e o primeiro candidato.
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

if not exist "build\improved" mkdir "build\improved"

set "TEST_FLAGS=-std=c++17 -O2 -s -Wall -Wextra -Wpedantic -Wno-cast-function-type -static -static-libgcc -static-libstdc++"

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\crypto_gcm_test.cpp crypto.cpp ^
    -o "build\improved\crypto_gcm_test.exe" -lbcrypt -lcrypt32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\tls_pin_test.cpp tls_pin.cpp ^
    -o "build\improved\tls_pin_test.exe" -lwinhttp -lcrypt32 -ladvapi32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\capabilities_test.cpp capabilities.cpp ^
    -o "build\improved\capabilities_test.exe" -lwinhttp -ladvapi32 -lole32 -loleaut32 -lwbemuuid -luuid
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\file_utils_test.cpp file_utils.cpp ^
    -o "build\improved\file_utils_test.exe" -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\browser_report_test.cpp ^
    browser_report.cpp file_utils.cpp ^
    -o "build\improved\browser_report_test.exe" -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\chromium_extract_test.cpp ^
    chromium_extract.cpp browser_inventory.cpp report_writer.cpp ^
    sqlite_util.cpp crypto.cpp file_utils.cpp ^
    -o "build\improved\chromium_extract_test.exe" ^
    -lbcrypt -lcrypt32 -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\firefox_extract_test.cpp ^
    firefox_extract.cpp browser_inventory.cpp report_writer.cpp ^
    sqlite_util.cpp file_utils.cpp ^
    -o "build\improved\firefox_extract_test.exe" -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\system_info_test.cpp ^
    system_info.cpp file_utils.cpp ^
    -o "build\improved\system_info_test.exe" -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\additions_test.cpp ^
    application_sessions.cpp developer_secrets.cpp machine_identity.cpp ^
    screenshots.cpp software_inventory.cpp windows_vault.cpp ^
    crypto.cpp sqlite_util.cpp file_utils.cpp ^
    -o "build\improved\additions_test.exe" ^
    -lwindowscodecs -lole32 -lgdi32 -luser32 -ladvapi32 -lbcrypt -lcrypt32 -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\recent_files_test.cpp ^
    recent_files.cpp file_utils.cpp ^
    -o "build\improved\recent_files_test.exe" -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\folder_bundle_test.cpp ^
    folder_bundle.cpp zipmem.cpp crypto.cpp file_utils.cpp ^
    -o "build\improved\folder_bundle_test.exe" ^
    -lbcrypt -lcrypt32 -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\browser_extensions_test.cpp ^
    browser_extensions.cpp report_writer.cpp file_utils.cpp ^
    -o "build\improved\browser_extensions_test.exe" -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\incremental_state_test.cpp ^
    incremental_state.cpp crypto.cpp file_utils.cpp ^
    -o "build\improved\incremental_state_test.exe" ^
    -lbcrypt -lcrypt32 -lshell32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\discord_token_test.cpp ^
    discord.cpp crypto.cpp file_utils.cpp ^
    build\leveldb\libleveldb.a build\snappy\libsnappy.a ^
    -Ithird_party\leveldb\include ^
    -o "build\improved\discord_token_test.exe" ^
    -lbcrypt -lcrypt32 -lshell32 -ladvapi32
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\discord_scan_test.cpp ^
    discord.cpp crypto.cpp file_utils.cpp ^
    build\leveldb\libleveldb.a build\snappy\libsnappy.a ^
    -Ithird_party\leveldb\include ^
    -o "build\improved\discord_scan_test.exe" ^
    -lbcrypt -lcrypt32 -lshell32 -ladvapi32
if errorlevel 1 exit /b 1
"%MINGW_BIN%\g++.exe" %TEST_FLAGS% tests\collectors_test.cpp ^
    clipboard_capture.cpp email_clients.cpp keylogger.cpp ^
    media_capture.cpp network_secrets.cpp terminal_history.cpp ^
    file_utils.cpp agent_naming.cpp ^
    -o "build\improved\collectors_test.exe" ^
    -lole32 -luser32 -lgdi32 -lmf -lmfplat -lmfreadwrite -lmfuuid ^
    -lmmdevapi -lwlanapi -ladvapi32 -luuid -lshell32
if errorlevel 1 exit /b 1

"build\improved\crypto_gcm_test.exe"
if errorlevel 1 exit /b 1
"build\improved\tls_pin_test.exe"
if errorlevel 1 exit /b 1
"build\improved\capabilities_test.exe"
if errorlevel 1 exit /b 1
"build\improved\file_utils_test.exe"
if errorlevel 1 exit /b 1
"build\improved\browser_report_test.exe"
if errorlevel 1 exit /b 1
"build\improved\chromium_extract_test.exe"
if errorlevel 1 exit /b 1
"build\improved\firefox_extract_test.exe"
if errorlevel 1 exit /b 1
"build\improved\system_info_test.exe"
if errorlevel 1 exit /b 1
"build\improved\additions_test.exe"
if errorlevel 1 exit /b 1
"build\improved\recent_files_test.exe"
if errorlevel 1 exit /b 1
"build\improved\folder_bundle_test.exe"
if errorlevel 1 exit /b 1
"build\improved\browser_extensions_test.exe"
if errorlevel 1 exit /b 1
"build\improved\incremental_state_test.exe"
if errorlevel 1 exit /b 1
"build\improved\discord_token_test.exe"
if errorlevel 1 exit /b 1
"build\improved\discord_scan_test.exe"
if errorlevel 1 exit /b 1
"build\improved\collectors_test.exe"
if errorlevel 1 exit /b 1

"%MINGW_BIN%\g++.exe" %TEST_FLAGS% -std=c++20 -fno-omit-frame-pointer ^
    test_stack_spoof.cpp stack_spoof.cpp stack_spoof_asm.S ^
    -o "build\improved\test_stack_spoof.exe"
if errorlevel 1 exit /b 1
"build\improved\test_stack_spoof.exe"
if errorlevel 1 exit /b 1

echo [OK] All tests passed.
endlocal
