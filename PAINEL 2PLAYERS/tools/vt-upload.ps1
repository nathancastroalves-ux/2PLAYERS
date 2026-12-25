# language: PowerShell, file: painel/tools/vt-upload.ps1
# Sobe os artefatos no VirusTotal e imprime o veredito.
# A chave e gratuita: virustotal.com -> perfil -> API key.
#
#   .\vt-upload.ps1 -Key SUA_CHAVE
#
# Sem chave nao da: o endpoint de upload responde 401
# {"code":"AuthenticationRequiredError"} - testado em 08/12/2026.

param(
    [Parameter(Mandatory = $true)][string]$Key,
    [string[]]$Files,
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'

if (-not $Files -or $Files.Count -eq 0) {
    $root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $candidates = @(
        (Join-Path $root 'SOURCE 2PLAYERS\STAGE1.exe'),
        (Join-Path $root 'SOURCE 2PLAYERS\FINALIZAD0.exe')
    )
    $Files = @($candidates | Where-Object { Test-Path $_ })
}

if ($Files.Count -eq 0) { throw 'nenhum arquivo para subir' }

$headers = @{ 'x-apikey' = $Key }

foreach ($file in $Files) {
    $item = Get-Item $file
    $hash = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    Write-Host ''
    Write-Host ($item.Name + '  ' + [math]::Round($item.Length / 1KB) + ' KB') -ForegroundColor Cyan
    Write-Host ('  sha256 ' + $hash)

    $known = $null
    try {
        $known = Invoke-RestMethod -Uri ('https://www.virustotal.com/api/v3/files/' + $hash) -Headers $headers -TimeoutSec 30
        Write-Host '  ja estava la (enviado antes)' -ForegroundColor Yellow
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -ne 404) { throw }
    }

    if (-not $known) {
        # Windows PowerShell 5.1 nao tem -Form: multipart pelo curl que ja vem no Windows
        $raw = & curl.exe -s -X POST --form ("file=@" + $item.FullName) -H ("x-apikey: " + $Key) 'https://www.virustotal.com/api/v3/files'
        if (-not $raw) { throw 'curl nao respondeu' }
        $upload = $raw | ConvertFrom-Json
        if ($upload.error) { throw ($upload.error.message) }
        $analysisId = $upload.data.id
        Write-Host ('  enviado, id ' + $analysisId + ' - aguardando analise...')

        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        do {
            Start-Sleep -Seconds 5
            $analysis = Invoke-RestMethod -Uri ('https://www.virustotal.com/api/v3/analyses/' + $analysisId) -Headers $headers -TimeoutSec 30
        } while ($analysis.data.attributes.status -ne 'completed' -and (Get-Date) -lt $deadline)

        $known = Invoke-RestMethod -Uri ('https://www.virustotal.com/api/v3/files/' + $hash) -Headers $headers -TimeoutSec 30
    }

    $stats = $known.data.attributes.last_analysis_stats
    $total = $stats.malicious + $stats.suspicious + $stats.undetected + $stats.harmless
    $line = '  maliciosos ' + $stats.malicious + ' | suspeitos ' + $stats.suspicious + ' | indetectados ' + $stats.undetected + ' / ' + $total + ' engines'
    Write-Host $line

    $names = $known.data.attributes.last_analysis_results.PSObject.Properties |
        Where-Object { $_.Value.category -eq 'malicious' } |
        ForEach-Object { $_.Name + ': ' + $_.Value.result }
    if ($names) {
        $names | ForEach-Object { Write-Host ('    ' + $_) -ForegroundColor Red }
    } else {
        Write-Host '    nenhum engine detectou' -ForegroundColor Green
    }
}
