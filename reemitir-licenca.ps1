# language: PowerShell, file: reemitir-licenca.ps1
# Roda DEPOIS de _tools\sign-loader.ps1 no EXE do tenant. Assinar muda o hash;
# esta etapa reemite a licenca de build (X-2p-Ed25519 forte e X-2p-Sig legado)
# para o EXE ja assinado, grava o .license.json ao lado e atualiza o estado do
# tenant (tenant_id, loader_signed_sha256, assinaturas).
param(
  [Parameter(Mandatory = $true)][string]$Path,
  [string]$OtaKey = '',
  [string]$State = 'C:\Users\Nz\Desktop\2PLAYERS\_lab\bench-host\e2-state.json',
  [string]$Out = ''
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not (Test-Path -LiteralPath $Path)) { throw "EXE nao encontrado: $Path" }
$sig = Get-AuthenticodeSignature -LiteralPath $Path
if ($sig.Status -ne 'Valid') { throw "assine o EXE primeiro; Authenticode status=$($sig.Status)" }
$nodeCandidates = @(
  'C:\Program Files\nodejs\node.exe',
  (Join-Path $root 'PAINEL 2PLAYERS\runtime\node.exe'),
  'C:\Program Files (x86)\nodejs\node.exe'
)
$node = $nodeCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $node) { throw 'node.exe nao encontrado para Ed25519' }
$keyCandidates = @()
if ($OtaKey) { $keyCandidates += $OtaKey }
$keyCandidates += @(
  (Join-Path $root '_lab\ota-ed25519.key'),
  (Join-Path $root 'PAINEL 2PLAYERS\data\ota-ed25519.key'),
  'C:\Users\Nz\Desktop\2PLAYERS\_lab\ota-ed25519.key'
)
$key = $keyCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
if (-not $key) { throw 'ota-ed25519.key nao encontrado (chave Ed25519 do painel)' }
$helper = Join-Path $root '_tools\reemitir-licenca.mjs'
if (-not (Test-Path -LiteralPath $helper)) { throw "helper ausente: $helper" }
$argv = @($helper, '--exe', $Path, '--ota-key', $key)
if ($State) { $argv += @('--state', $State) }
if ($Out) { $argv += @('--out', $Out) }
& $node @argv
if ($LASTEXITCODE -ne 0) { throw "reemissao falhou (exit $LASTEXITCODE)" }
$licensePath = if ($Out) { $Out } else { $Path + '.license.json' }
if (Test-Path -LiteralPath $licensePath) {
  $lic = Get-Content -LiteralPath $licensePath -Raw | ConvertFrom-Json
  [pscustomobject]@{
    exe = $Path
    sha256 = $lic.sha256
    implant_id = $lic.implant_id
    tenant_id = $lic.tenant_id
    x2p_ed25519 = $lic.x2p_ed25519
    x2p_sig = $lic.x2p_sig
    license = $licensePath
    state = $State
  } | Format-List
}
