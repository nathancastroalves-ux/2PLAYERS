@echo off
rem Template de build Arkari/LLVM (NAO usado no pacote atual).
rem Requer clang-cl do Arkari (LLVM com -mllvm -irobf-*) e Windows SDK.
rem Nao existe asset Win64 funcional no release atual; compile o toolchain
rem a partir do fonte do Arkari antes de rodar este .bat.
rem Flags Arkari (branch llvm-20.x): -irobf-indbr -irobf-icall -irobf-indgv
rem -irobf-cse -irobf-cff -irobf-cie -irobf-cfe -irobf-rtti
setlocal
set "CLANG=clang-cl.exe"
if not exist "%CLANG%" (
  echo clang-cl do Arkari nao encontrado no PATH
  exit /b 1
)
"%CLANG%" /nologo /O2 /MT /GS- /DUNICODE /D_UNICODE ^
  -mllvm -irobf-indbr -mllvm -irobf-icall -mllvm -irobf-indgv ^
  -mllvm -irobf-cse -mllvm -irobf-cff -mllvm -irobf-cie -mllvm -irobf-cfe ^
  "%~dp0guard.cpp" /Fe:"%~dp0guard-arkari.exe" /link bcrypt.lib
if errorlevel 1 exit /b 1
echo guard-arkari.exe gerado
