# language: PowerShell, file: _lab/setup-edr.ps1
# Roda DENTRO da VM 2p-lab (Win+R -> powershell -ExecutionPolicy Bypass -File Z:\edr.ps1
# ou copie para C:\). Deixa a VM com EDR de verdade, de graca:
#
#   1. Defender com protecao em nuvem, PUA e ASR agressivo (bloqueio real)
#   2. Sysmon com config de processo/rede/imagem (visibilidade do que o RAT faz)
#   3. Logs dos dois em %ProgramData%\_edr\ para voce comparar antes/depois
#
# Objetivo do teste: rodar o agente e ver se ele (a) e detectado, (b) sobrevive,
# (c) consegue carregar o driver BYOVD.

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path "$env:ProgramData\_edr" | Out-Null

Write-Host "== Defender: nuvem + PUA + ASR ==" -ForegroundColor Cyan
try {
    Set-MpPreference -MAPSReporting 2 -SubmitSamplesConsent 1 -CloudBlockLevel High -ErrorAction SilentlyContinue
    Set-MpPreference -PUAProtection Enabled -ErrorAction SilentlyContinue
    Set-MpPreference -EnableControlledFolderAccess Disabled -ErrorAction SilentlyContinue
    # ASR: bloquear execucao de binario nao assinado, injecao, ofuscacao
    $rules = @(
        'D3E037E1-3EB8-44C8-A917-57927947596D',  # block obfuscated scripts
        '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC',  # block executable content from email
        'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550',  # block executable content from Office
        '01443614-CD74-433A-B99E-2ECDC07BFC25',  # block unsigned executables
        '3B576869-A4EC-4529-8536-B80A7769E899',  # block Office child processes
        '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B'   # block Win32 API calls from Office macros
    )
    Add-MpPreference -AttackSurfaceReductionRules_Ids $rules -AttackSurfaceReductionRules_Actions Enabled -ErrorAction SilentlyContinue
    Write-Host "  ASR: $($rules.Count) regras ligadas"
} catch { Write-Host "  Defender recusou: $_" -ForegroundColor Yellow }

Write-Host "== Sysmon ==" -ForegroundColor Cyan
$sysmon = Get-ChildItem "$PSScriptRoot" -Recurse -Filter Sysmon64.exe -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $sysmon) { $sysmon = Get-ChildItem "C:\lab" -Recurse -Filter Sysmon64.exe -ErrorAction SilentlyContinue | Select-Object -First 1 }
if ($sysmon) {
    $config = @'
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="tudo relevante" groupRelation="or">
      <ProcessCreate onmatch="exclude"/>
      <FileCreateTime onmatch="exclude"/>
      <NetworkConnect onmatch="exclude"/>
      <ImageLoad onmatch="exclude"/>
      <ProcessAccess onmatch="exclude"/>
      <CreateRemoteThread onmatch="exclude"/>
      <RawAccessRead onmatch="exclude"/>
      <FileCreate onmatch="exclude"/>
      <RegistryEvent onmatch="exclude"/>
      <DnsQuery onmatch="exclude"/>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
'@
    $config_path = "$env:ProgramData\_edr\sysmon.xml"
    Set-Content -Path $config_path -Value $config -Encoding UTF8
    & $sysmon.FullName -accepteula -i $config_path 2>&1 | Select-Object -First 2
    Start-Sleep -Seconds 2
    $state = (& sc.exe query Sysmon64 2>&1) -join ' '
    if ($state -match 'RUNNING') { Write-Host "  Sysmon rodando" -ForegroundColor Green }
    else { Write-Host "  Sysmon nao subiu: $state" -ForegroundColor Yellow }
} else {
    Write-Host "  Sysmon64.exe nao encontrado - copie a pasta sysmon para a VM" -ForegroundColor Yellow
}

Write-Host "== estado final ==" -ForegroundColor Cyan
try {
    $s = Get-MpComputerStatus
    Write-Host "  Defender: AV=$($s.AntivirusEnabled) RTP=$($s.RealTimeProtectionEnabled) cloud=$($s.MAPSReporting) sig=$($s.AntivirusSignatureVersion)"
} catch { Write-Host "  Get-MpComputerStatus falhou" }
Get-Service Sysmon64,WinDefend -ErrorAction SilentlyContinue |
    Select-Object Name, Status | Format-Table -AutoSize

Write-Host ""
Write-Host "Agora rode o agente e compare:" -ForegroundColor Cyan
Write-Host "  Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 40 |"
Write-Host "    Where-Object { `$_.Message -match 'STAGE1|FINALIZAD0|powershell|cmd' } | ft TimeCreated,Id,Message -Wrap"
Write-Host "  Get-MpThreatDetection | ft InitialDetectionTime,ThreatName,Resources"
