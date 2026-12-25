// language: JavaScript (ESM), file: tools/test-update-sig.mjs
// Prova da assinatura X-2p-Sig do /x: HMAC-SHA256(token do assinante, EXE).
// O agente confere esse HMAC no auto-update (remote_ops op_self_update).
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.SIG_PORT || 8798);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-sig-'));
const TOKEN = 'sig-admin-token';
let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

for (const f of ['payload.bin', 'payload_key.h', 'base.exe']) {
  const src = path.join(ROOT, 'data', f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(DATA, f));
}
const filho = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
  cwd: ROOT,
  env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN,
         NEXUS_BIND: '127.0.0.1', NEXUS_PUBLIC_URL: `http://127.0.0.1:${PORTA}`,
         NEXUS_SYNC_URL: '' },
  stdio: ['ignore', 'ignore', 'pipe'],
});
filho.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
for (let i = 0; i < 80; ++i) { try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) break; } catch {} await new Promise(r => setTimeout(r, 200)); }

async function tenant(nome) {
  return (await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: nome, days: 1 }),
  })).json();
}
const a = await tenant('sig-a');
const b = await tenant('sig-b');
const ra = await fetch(`${BASE}/x?token=${a.token}`);
const bufA = Buffer.from(await ra.arrayBuffer());
const sigA = ra.headers.get('x-2p-sig') || '';
const esperadoA = crypto.createHmac('sha256', a.token).update(bufA).digest('hex');
check('x entrega EXE com X-2p-Sig', ra.status === 200 && sigA.length === 64, `${ra.status}/${sigA.length}`);
check('assinatura confere com o token do assinante', sigA === esperadoA);
const errada = crypto.createHmac('sha256', b.token).update(bufA).digest('hex');
check('token de outro assinante NAO valida o EXE', errada !== sigA);
const rb = await fetch(`${BASE}/x?token=${b.token}`);
const bufB = Buffer.from(await rb.arrayBuffer());
const sigB = rb.headers.get('x-2p-sig') || '';
const esperadoB = crypto.createHmac('sha256', b.token).update(bufB).digest('hex');
check('segundo assinante tambem assina', sigB === esperadoB, `${sigB.length}`);

filho.kill('SIGTERM');
console.log(`\n${ok} ok, ${falhas} falha(s)`);
process.exit(falhas ? 1 : 0);
