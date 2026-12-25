# language: PowerShell, file: tools/sign-selfsigned.ps1
# Assina artefatos com certificado self-signed (rota R$ 0 para frota controlada).
# Em maquina de terceiro nao vale; no Trusted Root da frota, vale.
param(
    [Parameter(Mandatory = $true)][string[]]$Paths,
    [string]$Subject = 'CN=2PLAYERS Lab Code Signing',
    [string]$CerOut = ''
)
$ErrorActionPreference = 'Stop'
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date) } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
        -CertStoreLocation Cert:\CurrentUser\My -KeyUsage DigitalSignature `
        -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(3)
    Write-Output ("cert criado: " + $cert.Thumbprint)
} else {
    Write-Output ("cert existente: " + $cert.Thumbprint)
}
if ($CerOut) {
    Export-Certificate -Cert $cert -FilePath $CerOut -Force | Out-Null
    Write-Output ("cer publico: " + $CerOut)
}
foreach ($p in $Paths) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Output ("ausente: " + $p); continue }
    $sig = Set-AuthenticodeSignature -FilePath $p -Certificate $cert -HashAlgorithm SHA256
    Write-Output ("{0} => {1}" -f $p, $sig.Status)
}
