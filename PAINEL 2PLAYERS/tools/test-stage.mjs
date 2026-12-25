// language: JavaScript (ESM), file: tools/test-stage.mjs
// Prova do /api/stage: payload.bin ([nonce 16][AES-256-CTR], sem MZ) e entregue
// como esta, sem chave no fio; sem payload.bin, responde 503 com erro claro.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.STAGE_PORT || 8797);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-stage-'));
const TOKEN = 'stage-admin-token';
let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

function preparar(dir) {
  const src = path.join(ROOT, 'data');
  for (const f of ['payload.bin', 'payload_key.h', 'base.exe']) {
    if (fs.existsSync(path.join(src, f))) fs.copyFileSync(path.join(src, f), path.join(dir, f));
  }
}
async function sobe() {
  const f = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN,
           NEXUS_PUBLIC_URL: '', NEXUS_SYNC_URL: '' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  f.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
  for (let i = 0; i < 80; ++i) { try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) return f; } catch {} await new Promise(r => setTimeout(r, 200)); }
  throw new Error('servidor nao subiu');
}
async function para(f) { f.kill('SIGTERM'); await new Promise(r => { f.on('exit', r); setTimeout(r, 3000); }); }

preparar(DATA);
const original = fs.readFileSync(path.join(DATA, 'payload.bin'));
const s1 = await sobe();
const r1 = await fetch(`${BASE}/api/stage?token=${TOKEN}`);
const corpo = Buffer.from(await r1.arrayBuffer());
check('/api/stage com payload.bin da 200', r1.status === 200, String(r1.status));
check('blob entregue e o payload.bin inteiro', corpo.equals(original), `${corpo.length} vs ${original.length}`);
check('blob nao comeca com MZ', !(corpo[0] === 0x4d && corpo[1] === 0x5a), corpo.subarray(0, 2).toString('hex'));
await para(s1);

fs.rmSync(path.join(DATA, 'payload.bin'), { force: true });
const s2 = await sobe();
const r2 = await fetch(`${BASE}/api/stage?token=${TOKEN}`);
check('/api/stage sem payload.bin da 503', r2.status === 503, String(r2.status));
const erro = await r2.json().catch(() => ({}));
check('503 explica a falta do payload', String(erro.error || '').includes('payload'),
      JSON.stringify(erro));
await para(s2);

console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
