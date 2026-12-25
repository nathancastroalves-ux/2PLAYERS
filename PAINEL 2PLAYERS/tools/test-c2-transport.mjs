// language: JavaScript (ESM), file: tools/test-c2-transport.mjs
// Prova fim a fim do item 6 no painel real: agente ECDH P-256 faz heartbeat com
// kx, painel devolve a publica e passa a cifrar os comandos (ct). O agente
// decifra, executa e devolve resultado cifrado; o painel guarda em claro. Um
// segundo agente sem kx continua recebendo payload em claro (fallback).
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.C2T_PORT || 8795);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-c2t-'));
const TOKEN = 'c2t-admin-token';

let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

const filho = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
  cwd: ROOT,
  env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN,
         NEXUS_PUBLIC_URL: '', NEXUS_SYNC_URL: '', NEXUS_C2_REQUIRE_SESSION: '0' },
  stdio: ['ignore', 'ignore', 'pipe'],
});
filho.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
for (let i = 0; i < 80; ++i) { try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) break; } catch {} await new Promise(r => setTimeout(r, 200)); }

async function post(caminho, corpo) {
  return (await fetch(`${BASE}${caminho}?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corpo),
  })).json();
}
function cifra(chave, texto) {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', chave, nonce);
  const ct = Buffer.concat([c.update(texto, 'utf8'), c.final()]);
  return Buffer.concat([nonce, c.getAuthTag(), ct]).toString('base64');
}
function decifra(chave, b64) {
  const b = Buffer.from(b64, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', chave, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}

// --- agente novo com ECDH
const ecdh = crypto.createECDH('prime256v1');
ecdh.generateKeys();
const hb1 = await post('/api/agent/heartbeat', { id: 'ag-c2-1', name: 'c2', computer: 'LAB',
  user: 'u', kx: ecdh.getPublicKey('base64') });
check('handshake no heartbeat devolve kx+sid', !!(hb1.c2 && hb1.c2.kx && hb1.c2.sid),
      JSON.stringify(hb1.c2 || {}));
const chave = crypto.createHash('sha256').update(ecdh.computeSecret(Buffer.from(hb1.c2.kx, 'base64'))).digest();
const sid = hb1.c2.sid;

const cmd = await post('/api/client/command', { client: 'ag-c2-1', type: 'ping',
  payload: { msg: 'segredo-c2', n: 7 } });
check('comando enfileirado', typeof cmd.request_id === 'string', JSON.stringify(cmd));
// rekey por heartbeat: o agente manda novo kx e recebe novo sid/chave
const ecdh2 = crypto.createECDH('prime256v1');
ecdh2.generateKeys();
const hb2 = await post('/api/agent/heartbeat', { id: 'ag-c2-1', name: 'c2', computer: 'LAB', user: 'u',
  kx: ecdh2.getPublicKey('base64') });
check('rekey: novo sid a cada heartbeat', !!(hb2.c2 && hb2.c2.sid && hb2.c2.sid !== sid),
      JSON.stringify(hb2.c2 || {}));
const chave2 = crypto.createHash('sha256').update(ecdh2.computeSecret(Buffer.from(hb2.c2.kx, 'base64'))).digest();
const sid2 = hb2.c2.sid;
const c1 = (hb2.commands || [])[0] || {};
check('comando chega cifrado (ct, sem payload)', !!c1.ct && !c1.payload,
      JSON.stringify(c1).slice(0, 120));
let claro = null;
try { claro = JSON.parse(decifra(chave2, c1.ct)); } catch {}
check('agente decifra o payload', !!claro && claro.msg === 'segredo-c2', JSON.stringify(claro));
let chaveVelha = true;
try { decifra(chave, c1.ct); } catch { chaveVelha = false; }
check('chave da sessao anterior nao decifra a nova', chaveVelha === false);

const corpoResultado = { agent_id: 'ag-c2-1', request_id: cmd.request_id, sid: sid2,
  ct: cifra(chave2, JSON.stringify({ pong: 'segredo-c2', n: 7 })) };
await post('/api/agent/result', corpoResultado);
const res = await (await fetch(`${BASE}/api/client/result?id=${cmd.request_id}&token=${TOKEN}`)).json();
const pong = (res.result && res.result.pong) || res.pong;
check('painel decifra o resultado', pong === 'segredo-c2',
      JSON.stringify(res).slice(0, 160));
const dup = await fetch(`${BASE}/api/agent/result?token=${TOKEN}`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(corpoResultado),
});
check('resultado repetido rejeitado (anti-replay)', dup.status === 409, String(dup.status));

// --- agente antigo sem kx: fallback claro
await post('/api/agent/heartbeat', { id: 'ag-old', name: 'old', computer: 'LAB', user: 'u' });
const cmd2 = await post('/api/client/command', { client: 'ag-old', type: 'ping', payload: { msg: 'velho' } });
const hb3 = await post('/api/agent/heartbeat', { id: 'ag-old', name: 'old', computer: 'LAB', user: 'u' });
const c2 = (hb3.commands || [])[0] || {};
check('agente antigo recebe payload em claro', !!c2.payload && !c2.ct,
      JSON.stringify(c2).slice(0, 120));
check('payload antigo intacto', c2.payload && c2.payload.msg === 'velho', JSON.stringify(c2.payload));

filho.kill('SIGTERM');
console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
