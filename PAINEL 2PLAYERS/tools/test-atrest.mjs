// language: JavaScript (ESM), file: tools/test-atrest.mjs
// Prova da cifra em repouso: cria assinante, derruba o painel e verifica que o
// token nao existe em texto no nexus.db/WAL/espelho, que atrest.key e blob
// DPAPI, que o painel decifra ao subir e que os backups em disco sao .enc.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as atrest from './atrest.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORT = Number(process.env.ATREST_PORT || 8794);
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-atrest-'));
const TOKEN = 'atrest-admin-token';

let ok = 0;
let falhas = 0;
function check(nome, cond, detalhe = '') {
  if (cond) { ++ok; console.log(`  ok   ${nome}`); }
  else { ++falhas; console.log(`  FAIL ${nome}${detalhe ? ' - ' + detalhe : ''}`); }
}

async function subir() {
  const filho = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORT), NEXUS_DATA: DATA,
           NEXUS_TOKEN: TOKEN, NEXUS_VAULT: '0', NEXUS_PUBLIC_URL: '', NEXUS_SYNC_URL: '' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  filho.stderr.on('data', (p) => { const t = String(p); if (/erro|Error/.test(t)) process.stderr.write(t); });
  for (let i = 0; i < 60; ++i) {
    try { const r = await fetch(`${BASE}/api/status?token=${TOKEN}`); if (r.ok) return filho; } catch { /* sobe */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('servidor nao subiu');
}
async function parar(filho) {
  filho.kill('SIGTERM');
  await new Promise((r) => { filho.on('exit', r); setTimeout(r, 3000); });
}

const s1 = await subir();
const criado = await (await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ name: 'atrest', days: 30 }),
})).json();
const token = criado.token || criado.tenant?.token || '';
check('assinante criado com token', token.length >= 32, JSON.stringify(criado).slice(0, 120));

const resp_backup = await fetch(`${BASE}/api/backup?token=${TOKEN}`);
const buf_backup = Buffer.from(await resp_backup.arrayBuffer());
if (buf_backup.subarray(0, 15).toString() !== 'SQLite format 3') {
  console.log('    status:', resp_backup.status, 'tipo:', resp_backup.headers.get('content-type'), 'primeiros:', JSON.stringify(buf_backup.subarray(0, 120).toString('latin1')));
}
check('download de backup decifra (SQLite)',
      buf_backup.subarray(0, 15).toString() === 'SQLite format 3');
await parar(s1);

const partes = [];
for (const nome of ['nexus.db', 'nexus.db-wal', 'espelho.json']) {
  const p = path.join(DATA, nome);
  if (fs.existsSync(p)) partes.push(fs.readFileSync(p));
}
const texto = Buffer.concat(partes).toString('latin1');
check('token NAO aparece em texto no banco/WAL/espelho', token.length > 0 && !texto.includes(token));
check('banco tem marcador enc:v1:', texto.includes('enc:v1:'));
const chave = fs.readFileSync(path.join(DATA, 'atrest.key'));
check('atrest.key maior que 32 bytes (DPAPI)', chave.length > 32);
check('atrest.key nao e o token', chave.toString('latin1') !== token);

const pasta = path.join(DATA, 'backups');
const nomes = fs.existsSync(pasta) ? fs.readdirSync(pasta) : [];
check('backup em disco esta cifrado (.enc)', nomes.some((n) => n.endsWith('.enc')), nomes.join(','));
check('nao sobra backup .db em texto', !nomes.some((n) => n.endsWith('.db')), nomes.join(','));
const enc_nome = nomes.find((n) => n.endsWith('.enc'));
if (enc_nome) {
  const bruto = fs.readFileSync(path.join(pasta, enc_nome));
  check('arquivo .enc tem magic 2PENC1', bruto.subarray(0, 6).toString() === '2PENC1');
  check('token nao aparece no .enc', !bruto.toString('latin1').includes(token));
  atrest.init(DATA);
  const claro = atrest.decifrar_backup_buffer(bruto);
  check('backup .enc decifra para SQLite', claro.subarray(0, 15).toString() === 'SQLite format 3');
}

const s2 = await subir();
const lista = await (await fetch(`${BASE}/api/admin/tenants?token=${TOKEN}`)).json();
const devolvido = (lista.tenants || []).find((t) => t.name === 'atrest')?.token || '';
check('painel decifra o token ao subir', devolvido === token, devolvido ? '' : 'sem token na lista');
await parar(s2);

console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
