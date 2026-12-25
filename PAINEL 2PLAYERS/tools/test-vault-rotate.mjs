// language: JavaScript (ESM), file: tools/test-vault-rotate.mjs
// Teste focado da rotacao de chave do vault em data_dir novo (porta propria).
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = 8811;
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-rot-'));
const TOKEN = 'rot-admin-token';
let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

async function sobe() {
  const f = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN,
           NEXUS_VAULT: '1', NEXUS_PUBLIC_URL: '', NEXUS_SYNC_URL: '' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  f.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
  for (let i = 0; i < 80; ++i) { try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) return f; } catch {} await new Promise(r => setTimeout(r, 200)); }
  throw new Error('servidor nao subiu');
}
async function para(f) {
  f.kill('SIGTERM');
  await new Promise((r) => { const t = setTimeout(() => { f.kill('SIGKILL'); setTimeout(r, 300); }, 1500); f.on('exit', () => { clearTimeout(t); r(); }); });
}

const s1 = await sobe();
const criado = await (await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ name: 'rot', days: 1 }),
})).json();
const token = criado.token || '';
check('tenant criado', token.length >= 32);
await new Promise((r) => setTimeout(r, 1500));  // espera o flush de 250 ms
await para(s1);

const rot = spawnSync(process.execPath, [path.join(HERE, 'vault-rotate.mjs'), DATA], { encoding: 'utf8' });
check('rotacao rodou', rot.status === 0, (rot.stdout || '') + (rot.stderr || ''));
if (rot.status !== 0) console.log(rot.stdout, rot.stderr);

const s2 = await sobe();
const lista = await (await fetch(`${BASE}/api/admin/tenants?token=${TOKEN}`)).json();
const voltou = (lista.tenants || []).find((t) => t.name === 'rot')?.token || '';
check('token decifra apos rotacao', voltou === token, String(voltou).slice(0, 24));
const bk = fs.readFileSync(path.join(DATA, 'backup.key'));
const mk = fs.readFileSync(path.join(DATA, 'atrest.key'));
check('backup.key != atrest.key', !bk.equals(mk));
await para(s2);

console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
