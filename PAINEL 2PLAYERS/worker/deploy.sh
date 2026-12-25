#!/usr/bin/env bash
# Deploy do relay 2PLAYERS no Cloudflare Workers.
# Requer: CLOUDFLARE_API_TOKEN (Workers Scripts:Edit) e CLOUDFLARE_ACCOUNT_ID.
set -euo pipefail
cd "$(dirname "$0")"
if [ -z "${CLOUDFLARE_API_TOKEN:-}" ] || [ -z "${CLOUDFLARE_ACCOUNT_ID:-}" ]; then
  echo "Defina CLOUDFLARE_API_TOKEN e CLOUDFLARE_ACCOUNT_ID antes do deploy." >&2
  exit 1
fi
if command -v wrangler >/dev/null 2>&1; then
  exec wrangler deploy --config wrangler.toml
fi
if command -v npx >/dev/null 2>&1; then
  exec npx --yes wrangler deploy --config wrangler.toml
fi
echo "wrangler/npx nao encontrado." >&2
exit 1
