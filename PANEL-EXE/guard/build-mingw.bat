@echo off
rem Build do guard nativo com MinGW (usado no pacote atual).
setlocal
set PATH=C:\mingw\bin;%PATH%
g++ -O2 -s -municode -static -static-libgcc -static-libstdc++ -o "%~dp0guard.exe" "%~dp0guard.cpp" -lbcrypt
if errorlevel 1 exit /b 1
echo guard.exe gerado
