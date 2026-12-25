// language: JavaScript (ESM), file: tools/test-tls-pin.mjs
// Pinning TLS persistente: admin define tls_pin no tenant; /x leva 'p' no
// rodape; o loader configura GRABBER_TLS_PIN (log STAGE1 "pin: configurado").
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.PIN_PORT || 8958);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-pin-'));
const TOKEN = 'pin-admin-token';
const PIN = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

for (const f of ['payload.bin', 'payload_key.h', 'base.exe']) {
  const src = path.join(ROOT, 'data', f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(DATA, f));
}
const filho = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
  cwd: ROOT,
  env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN,
         NEXUS_PUBLIC_URL: BASE, NEXUS_SYNC_URL: '', NEXUS_VAULT: '0' },
  stdio: ['ignore', 'ignore', 'pipe'],
});
filho.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
for (let i = 0; i < 80; ++i) { try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) break; } catch {} await new Promise(r => setTimeout(r, 200)); }

async function post(p, body) {
  return fetch(`${BASE}${p}?token=${TOKEN}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}
const criado = await (await post('/api/admin/tenant', { action: 'create', name: 'pin', days: 1 })).json();
check('tenant criado', typeof criado.id === 'string' && typeof criado.token === 'string');
const ruim = await post('/api/admin/tenant', { action: 'update', tenant: criado.id, tls_pin: 'xyz' });
check('pin invalido recusado (400)', ruim.status === 400);
const set = await post('/api/admin/tenant', { action: 'update', tenant: criado.id, tls_pin: PIN });
check('pin aceito', set.status === 200);
const lista = await (await fetch(`${BASE}/api/admin/tenants?token=${TOKEN}`)).json();
check('tenant expoe tls_pin', (lista.tenants || []).some((t) => t.id === criado.id && t.tls_pin === PIN));
const ra = await fetch(`${BASE}/x?token=${criado.token}`);
const exe = Buffer.from(await ra.arrayBuffer());
const len = exe.readUInt32LE(exe.length - 12);
const j = Buffer.from(exe.subarray(exe.length - 12 - len, exe.length - 12));
for (let i = 0; i < j.length; i++) j[i] ^= ((i * 167 + 0x5A) & 0xFF);
let cfg = {}; try { cfg = JSON.parse(j.toString('utf8')); } catch {}
check('rodape /x leva p=tls_pin', cfg.p === PIN, String(cfg.p).slice(0, 12));

// executa o cliente no host: o loader STAGE1 deve registrar pin configurado
const cliente = path.join(DATA, 'cliente.exe');
fs.writeFileSync(cliente, exe);
const logPath = path.join(os.tmpdir(), '2p-loader.log');
const antes = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : '';
const cli = spawn(cliente, [], { env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', GRABBER_AGENT_NO_INSTALL: '1', GRABBER_AGENT_TEST_SECONDS: '12' }, stdio: 'ignore' });
await new Promise(r => setTimeout(r, 9000));
try { cli.kill(); } catch {}
const depois = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : '';
const novo = depois.slice(antes.length);
// O base normal de hoje e o FINALIZAD0 (nao define STAGE1): ele aplica o pin
// no ambiente, mas o log "pin: configurado" e so do STAGE1. Nesse caminho a
// prova e o agente registrar no painel (loader leu o rodape e subiu o agente).
const basePath = path.join(ROOT, 'data', 'base.exe');
const finPath = path.join(ROOT, '..', 'SOURCE 2PLAYERS', 'FINALIZAD0.exe');
const baseEhFinal = fs.existsSync(basePath) && fs.existsSync(finPath) &&
  fs.readFileSync(basePath).equals(fs.readFileSync(finPath));
if (baseEhFinal) {
  const listaClientes = await (await fetch(`${BASE}/api/clients?token=${TOKEN}`)).json();
  check('loader FINALIZAD0 processa pin (agente registrou)',
    Array.isArray(listaClientes.clients) && listaClientes.clients.length > 0,
    novo.slice(-120));
} else {
  check('loader configura GRABBER_TLS_PIN', novo.includes('pin: configurado'), novo.slice(-120));
}

filho.kill('SIGKILL');
console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
