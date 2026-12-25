// language: JavaScript (ESM), file: tools/test-mtls-gate.mjs
// Gate padrao do C2: sem X-2P-Mtls=1 a rota responde 403; com o header, o
// tenant ainda precisa do fingerprint do proprio certificado de cliente.
// Roda com o servidor em modo padrao (NEXUS_LEGACY_C2 ausente).
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.MTLS_PORT || 8979);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-mtls-'));
const TOKEN = 'mtls-admin-token';
let ok = 0;
let falhas = 0;
function check(nome, cond, detalhe = '') {
  if (cond) { ++ok; console.log(`  ok   ${nome}`); }
  else { ++falhas; console.log(`  FAIL ${nome}${detalhe ? ' - ' + detalhe : ''}`); }
}

function openssl_bin() {
  const candidatos = [
    process.env.OPENSSL_BIN,
    '/usr/bin/openssl',
    'C:\\Program Files\\Git\\usr\\bin\\openssl.exe',
    'C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe',
    'C:\\msys64\\usr\\bin\\openssl.exe',
  ];
  for (const c of candidatos) {
    if (c && fs.existsSync(c)) return c;
  }
  return process.platform === 'win32' ? 'openssl.exe' : 'openssl';
}

for (const f of ['payload.bin', 'payload_key.h', 'base.exe']) {
  const src = path.join(ROOT, 'data', f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(DATA, f));
}

// CA de cliente efemera do teste: o build do tenant exige data/c2-ca.crt/.key.
let caOk = false;
try {
  execFileSync(openssl_bin(), [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', path.join(DATA, 'c2-ca.key'),
    '-out', path.join(DATA, 'c2-ca.crt'),
    '-days', '2', '-subj', '/CN=2PLAYERS Test C2 CA',
  ], { stdio: 'ignore' });
  caOk = true;
} catch (error) {
  console.log(`  --   openssl ausente, build do tenant sera pulado (${String(error.message).slice(0, 60)})`);
}

const env = { ...process.env, NEXUS_PORT: String(PORTA), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN,
              NEXUS_PUBLIC_URL: 'https://painel.exemplo.test', NEXUS_SYNC_URL: '',
              NEXUS_VAULT: '0' };
delete env.NEXUS_LEGACY_C2;
const filho = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
  cwd: ROOT, env, stdio: ['ignore', 'ignore', 'pipe'],
});
filho.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
for (let i = 0; i < 80; i += 1) {
  try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) break; } catch { /* sobe */ }
  await new Promise((r) => setTimeout(r, 200));
}

async function post(caminho, corpo, headers = {}) {
  return fetch(`${BASE}${caminho}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(corpo),
  });
}

const tenant = await (await post(`/api/admin/tenant?token=${TOKEN}`, { action: 'create', name: 'mtls', days: 1 })).json();
check('tenant criado', typeof tenant.id === 'string' && typeof tenant.token === 'string');

const heartbeat = (token, headers = {}) => post(
  `/api/agent/heartbeat?token=${encodeURIComponent(token)}`,
  { id: 'mtls-target-0001', name: 'mtls', computer: 'LAB', user: 'u' },
  headers,
);

check('sem X-2P-Mtls o C2 responde 403', (await heartbeat(TOKEN)).status === 403);
check('com X-2P-Mtls o root entra', (await heartbeat(TOKEN, { 'X-2P-Mtls': '1' })).status === 200);

let fp = '';
if (caOk && fs.existsSync(path.join(DATA, 'base.exe'))) {
  const build = await post(`/api/build?token=${TOKEN}`, { tenant: tenant.id });
  check('build do tenant gera certificado de cliente', build.status === 200, String(build.status));
  const lista = await (await fetch(`${BASE}/api/admin/tenants?token=${TOKEN}`)).json();
  fp = String(((lista.tenants || []).find((t) => t.id === tenant.id) || {}).c2_cert_fp || '');
  check('tenant expoe fingerprint de 64 hex', /^[0-9a-f]{64}$/.test(fp), fp.slice(0, 12));
} else {
  console.log('  --   build/tenant fingerprint pulado (sem CA ou base.exe)');
}

check('tenant com header pero sem fingerprint e barrado (403)',
  (await heartbeat(tenant.token, { 'X-2P-Mtls': '1' })).status === 403);
if (fp) {
  check('fingerprint errado e barrado (403)',
    (await heartbeat(tenant.token, { 'X-2P-Mtls': '1', 'X-2P-Client-Fingerprint': 'f'.repeat(64) })).status === 403);
  check('fingerprint correto entra (200)',
    (await heartbeat(tenant.token, { 'X-2P-Mtls': '1', 'X-2P-Client-Fingerprint': fp })).status === 200);
}

filho.kill('SIGKILL');
console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
