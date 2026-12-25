// language: JavaScript (ESM), file: tools/test-restore-drill.mjs
// Ensaio de restore: painel em vault -> backup manual (.enc) -> rotacao de
// chave -> restore-backup.mjs -> painel sobe do banco restaurado e o token
// do tenant original continua valendo.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.REST_PORT || 8959);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-rest-'));
const REST = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-rest2-'));
const TOKEN = 'rest-admin-token';
let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

async function sobe(dir = DATA, vault = '1') {
  const f = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: dir, NEXUS_TOKEN: TOKEN,
           NEXUS_VAULT: vault, NEXUS_PUBLIC_URL: '', NEXUS_SYNC_URL: '' },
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
  body: JSON.stringify({ action: 'create', name: 'rest', days: 1 }),
})).json();
check('tenant criado', typeof criado.token === 'string');
const dl = await fetch(`${BASE}/api/backup?token=${TOKEN}`);
check('backup manual gerado', dl.status === 200 && Buffer.from(await dl.arrayBuffer()).subarray(0, 15).toString() === 'SQLite format 3');
await new Promise((r) => setTimeout(r, 900));  // deixa o flush de 250 ms gravar o .enc
await para(s1);
const backups = fs.readdirSync(path.join(DATA, 'backups')).filter((n) => n.endsWith('.enc'));
check('backup .enc no disco', backups.length > 0);

const rot = spawnSync(process.execPath, [path.join(HERE, 'vault-rotate.mjs'), DATA], { encoding: 'utf8' });
check('rotacao com backups', rot.status === 0, (rot.stdout || '') + (rot.stderr || ''));

const maisNovo = backups.map((n) => ({ n, m: fs.statSync(path.join(DATA, 'backups', n)).mtimeMs }))
  .sort((a, b) => b.m - a.m)[0].n;
const restoredDb = path.join(REST, 'nexus.db');
const rest = spawnSync(process.execPath, [path.join(HERE, 'restore-backup.mjs'),
  path.join(DATA, 'backups', maisNovo), restoredDb, DATA], { encoding: 'utf8' });
check('restore-backup rodou', rest.status === 0, (rest.stdout || '') + (rest.stderr || ''));
check('banco restaurado e SQLite', fs.existsSync(restoredDb) &&
      fs.readFileSync(restoredDb).subarray(0, 15).toString() === 'SQLite format 3');
fs.copyFileSync(path.join(DATA, 'atrest.key'), path.join(REST, 'atrest.key'));
if (fs.existsSync(path.join(DATA, 'backup.key'))) {
  fs.copyFileSync(path.join(DATA, 'backup.key'), path.join(REST, 'backup.key'));
}

const s2 = await sobe(REST, '0');
const lista = await (await fetch(`${BASE}/api/admin/tenants?token=${TOKEN}`)).json();
const t = (lista.tenants || []).find((x) => x.name === 'rest');
check('painel sobe do banco restaurado', !!t);
check('token original preservado', t && t.token === criado.token);
await para(s2);

console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
