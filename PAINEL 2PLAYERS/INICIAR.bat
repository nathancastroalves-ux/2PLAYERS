@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
title 2Players

set "PORT=8787"
if not "%~1"=="" set "PORT=%~1"
set "NEXUS_PORT=%PORT%"
set "RUN=%~dp0"

echo.
echo   2Players - subindo painel na porta %PORT%
echo.

call :find_node
if errorlevel 1 (
    echo.
    echo [ERRO] Nao consegui obter o Node.js.
    echo        Instale de https://nodejs.org e rode de novo.
    pause
    exit /b 1
)

if not exist "data" mkdir "data"
if exist "data\access.txt" del /f /q "data\access.txt" >nul 2>&1

start "2Players server" /min "%NODE_EXE%" "%~dp0server.mjs"

set /a tries=0
:wait
set /a tries+=1
if !tries! gtr 90 goto giveup
if not exist "data\access.txt" (
    >nul timeout /t 1 /nobreak
    goto wait
)

set "URL="
for /f "usebackq tokens=1,* delims==" %%A in ("data\access.txt") do (
    if /i "%%A"=="local_url" set "URL=%%B"
)

echo   Painel local : !URL!
echo   Dados        : %~dp0data\nexus.db
echo.

rem ---------------------------------------------------------------- tunel
if not exist "%~dp0cloudflared.exe" goto notunnel
if exist "tunnel.log" del /f /q "tunnel.log" >nul 2>&1

echo   Abrindo tunel publico...
start "2Players tunnel" /min "%~dp0cloudflared.exe" tunnel --url "http://127.0.0.1:%PORT%" --no-autoupdate --logfile "%~dp0tunnel.log" --loglevel info
set "LAST="
goto tunnelwatch

:tunnelwatch
>nul timeout /t 3 /nobreak
if not exist "tunnel.log" goto tunnelalive
set "PUB="
for /f "usebackq delims=" %%U in (`powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\get_url.ps1" -Log "%~dp0tunnel.log"`) do set "PUB=%%U"
if not defined PUB goto tunnelalive
if /i "!PUB!"=="!LAST!" (
    rem tunel vivo e mesma URL: reescreve o arquivo mesmo assim. O carimbo
    rem de tempo dele e como o painel sabe que a URL ainda esta de pe; se
    rem parar de ser reescrito, o painel para de republicar em vez de
    rem mandar os alvos para um endereco morto.
    > "data\public_url.txt" echo !PUB!
    goto tunnelalive
)
set "LAST=!PUB!"
> "data\public_url.txt" echo !PUB!
echo.
echo   ============================================================
echo    URL PUBLICA: !PUB!
echo   ============================================================
echo    os alvos (antigos e novos) migram para ca em ate 10 segundos
echo.

:tunnelalive
tasklist /fi "imagename eq cloudflared.exe" 2>nul | find /i "cloudflared.exe" >nul
if errorlevel 1 (
    echo   tunel caiu, reabrindo...
    >nul timeout /t 3 /nobreak
    start "2Players tunnel" /min "%~dp0cloudflared.exe" tunnel --url "http://127.0.0.1:%PORT%" --no-autoupdate --logfile "%~dp0tunnel.log" --loglevel info
    set "LAST="
)
goto tunnelwatch

:notunnel
echo   [aviso] cloudflared.exe nao esta nesta pasta: painel so na rede local.

rem ---------------------------------------------------------------- abrir
if defined URL start "" "!URL!"
echo.
echo   Deixe esta janela aberta. Fechar aqui derruba o painel e o tunel.
echo.
:hold
>nul timeout /t 30 /nobreak
goto hold

:giveup
echo [ERRO] o painel nao respondeu na porta %PORT%.
echo        Veja se outra coisa usa essa porta:  INICIAR.bat 8788
pause
exit /b 1

rem ---------------------------------------------------------------- node
:find_node
set "NODE_EXE="
if exist "%~dp0runtime\node.exe" (
    set "NODE_EXE=%~dp0runtime\node.exe"
    goto :node_ok
)
where node >nul 2>&1
if not errorlevel 1 (
    for /f "delims=" %%N in ('where node') do if not defined NODE_EXE set "NODE_EXE=%%N"
    goto :node_ok
)
if exist "%LOCALAPPDATA%\Programs\DeepSeek Harness\resources\runtime\primary-runtime\dependencies\node\bin\node.exe" (
    set "NODE_EXE=%LOCALAPPDATA%\Programs\DeepSeek Harness\resources\runtime\primary-runtime\dependencies\node\bin\node.exe"
    goto :node_ok
)

echo   Baixando Node.js portatil (~30 MB)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $base='https://nodejs.org/dist/latest-v24.x/'; $sums=(Invoke-WebRequest -UseBasicParsing ($base+'SHASUMS256.txt')).Content -split \"`n\"; $line=$sums | Where-Object { $_ -match 'node-v[0-9.]+-win-x64\.zip$' } | Select-Object -First 1; if(-not $line){throw 'zip nao encontrado'}; $name=($line.Trim() -split '\s+')[-1]; New-Item -ItemType Directory -Force -Path 'runtime' | Out-Null; $zip=Join-Path 'runtime' 'node.zip'; Invoke-WebRequest -UseBasicParsing ($base+$name) -OutFile $zip; Expand-Archive -Force $zip 'runtime\tmp'; $exe=Get-ChildItem 'runtime\tmp' -Recurse -Filter node.exe | Select-Object -First 1; Copy-Item $exe.FullName 'runtime\node.exe' -Force; Remove-Item -Recurse -Force 'runtime\tmp',$zip" >nul 2>&1

if not exist "%~dp0runtime\node.exe" exit /b 1
set "NODE_EXE=%~dp0runtime\node.exe"

:node_ok
"%NODE_EXE%" -e "require('node:sqlite')" >nul 2>&1
if errorlevel 1 exit /b 1
exit /b 0
