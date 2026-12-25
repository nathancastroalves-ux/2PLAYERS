param([string]$Log = 'tunnel.log')
# Extrai a URL trycloudflare do log do cloudflared. Usado por TUNEL.bat.
$ErrorActionPreference = 'SilentlyContinue'
$text = Get-Content -Raw -LiteralPath $Log
if (-not $text) { exit 0 }
$matches = [regex]::Matches($text, 'https://[a-z0-9][a-z0-9-]*\.trycloudflare\.com')
if ($matches.Count -eq 0) { exit 0 }
Write-Output $matches[$matches.Count - 1].Value
