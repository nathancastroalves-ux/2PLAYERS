// language: JavaScript (ESM), file: tools/test-c2-require.mjs
// Default: agente sem sessao C2 NAO recebe comando (fim do fallback em claro).
// Com kx, o comando chega cifrado (ct).
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.C2R_PORT || 8956);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-c2r-'));
const TOKEN = 'c2r-admin-token';
let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

const env = { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN,
              NEXUS_PUBLIC_URL: '', NEXUS_SYNC_URL: '', NEXUS_VAULT: '0' };
delete env.NEXUS_C2_REQUIRE_SESSION;  // testa o DEFAULT do servidor
const filho = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
  cwd: ROOT, env, stdio: ['ignore', 'ignore', 'pipe'],
});
filho.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
for (let i = 0; i < 80; ++i) { try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) break; } catch {} await new Promise(r => setTimeout(r, 200)); }

async function post(caminho, corpo) {
  return (await fetch(`${BASE}${caminho}?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corpo),
  })).json();
}

// agente antigo (sem kx)
const hb1 = await post('/api/agent/heartbeat', { id: 'old-1', name: 'old', computer: 'LAB', user: 'u' });
check('heartbeat antigo sem sessao', !(hb1.c2 && hb1.c2.sid));
const enq = await post('/api/client/command', { client: 'old-1', type: 'ping', payload: { msg: 'claro' } });
check('comando enfileirado', typeof enq.request_id === 'string');
const hb2 = await post('/api/agent/heartbeat', { id: 'old-1', name: 'old', computer: 'LAB', user: 'u' });
check('default: antigo NAO recebe comando em claro', (hb2.commands || []).length === 0,
      JSON.stringify(hb2.commands || []).slice(0, 120));

// agente com ECDH
const ecdh = crypto.createECDH('prime256v1');
ecdh.generateKeys();
const hb3 = await post('/api/agent/heartbeat', { id: 'new-1', name: 'new', computer: 'LAB', user: 'u',
  kx: ecdh.getPublicKey('base64') });
check('handshake devolve kx+sid', !!(hb3.c2 && hb3.c2.kx && hb3.c2.sid));
await post('/api/client/command', { client: 'new-1', type: 'ping', payload: { msg: 'segredo' } });
const hb4 = await post('/api/agent/heartbeat', { id: 'new-1', name: 'new', computer: 'LAB', user: 'u',
  kx: ecdh.getPublicKey('base64') });
const cmd = (hb4.commands || [])[0] || {};
check('novo recebe comando cifrado (ct, sem payload)', !!cmd.ct && !cmd.payload,
      JSON.stringify(cmd).slice(0, 120));

filho.kill('SIGKILL');
console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
