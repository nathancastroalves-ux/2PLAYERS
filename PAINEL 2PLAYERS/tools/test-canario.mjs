// language: JavaScript (ESM), file: painel/tools/test-canario.mjs
// Canario por percentual e reversao por metrica:
//   - rollout 25% de 4 alvos -> 1 comando de update;
//   - frota cai (3 alvos apagados) -> check devolve "revertido" e enfileira a
//     URL de fallback para todos;
//   - sem rollout -> "sem_rollout".

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = 8945 + Math.floor(Math.random() * 9);
const TOKEN = 'can' + Math.floor(Math.random() * 1e6);
const BASE = `http://127.0.0.1:${PORTA}`;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), '2p-can-'));
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

let ok = 0;
let falhou = 0;
function check(nome, cond, detalhe = '') {
  if (cond) { ok += 1; console.log(`  ok   ${nome}${detalhe ? '  (' + detalhe + ')' : ''}`); }
  else { falhou += 1; console.log(`  FAIL ${nome}${detalhe ? '  (' + detalhe + ')' : ''}`); }
}

async function json(caminho, opcoes = {}) {
  const r = await fetch(BASE + caminho, opcoes);
  const t = await r.text();
  try { return { status: r.status, corpo: JSON.parse(t) }; } catch { return { status: r.status, corpo: t }; }
}

async function heartbeat(token, id) {
  return json('/api/agent/heartbeat?token=' + encodeURIComponent(token), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, name: id, computer: id, user: 'u', os: 'Windows', ver: '1', ip: '10.0.0.1' }),
  });
}

async function main() {
  const painel = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DIR, NEXUS_TOKEN: TOKEN, NEXUS_PUBLIC_URL: BASE, NEXUS_SOCKS: '0', NEXUS_VAULT: '0' },
    stdio: 'ignore',
  });
  try {
    for (let i = 0; i < 60; i += 1) { await esperar(250); try { await fetch(BASE + '/api/status'); break; } catch { /* sobe */ } }
    const criado = await json('/api/admin/tenant?token=' + TOKEN, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', name: 'Canario', days: 30 }),
    });
    const token = criado.corpo.token;
    for (const id of ['a1', 'a2', 'a3', 'a4']) {
      await heartbeat(token, id);
    }
    await esperar(500);

    const sem = await json('/api/update/check?token=' + TOKEN, { method: 'POST' });
    check('sem rollout: sem_rollout', sem.corpo && sem.corpo.decision === 'sem_rollout', JSON.stringify(sem.corpo));

    const rollout = await json('/api/update/rollout?token=' + TOKEN, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://exemplo.test/novo.exe', fallback_url: 'https://exemplo.test/bom.exe', percent: 25 }),
    });
    check('rollout 25% de 4 = 1 alvo', rollout.corpo && rollout.corpo.queued === 1 && rollout.corpo.baseline === 4, JSON.stringify(rollout.corpo));

    const status = await json('/api/update/rollout?token=' + TOKEN);
    check('status mostra o rollout', Boolean(status.corpo && status.corpo.rollout && status.corpo.rollout.percent === 25));

    // derruba a frota: 3 alvos somem
    for (const id of ['a2', 'a3', 'a4']) {
      await json('/api/agent/delete?token=' + TOKEN, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client: id }),
      });
    }
    await esperar(500);

    const check2 = await json('/api/update/check?token=' + TOKEN, { method: 'POST' });
    check('frota caiu: revertido', check2.corpo && check2.corpo.decision === 'revertido',
      JSON.stringify(check2.corpo));

    const banco = new DatabaseSync(path.join(DIR, 'nexus.db'), { readOnly: true });
    const updates = banco.prepare("SELECT COUNT(*) AS n FROM commands WHERE type = 'update'").get().n;
    banco.close();
    check('fallback enfileirado para todos', updates >= 2, updates + ' comando(s) de update');

    const denovo = await json('/api/update/check?token=' + TOKEN, { method: 'POST' });
    check('rollout limpo depois da reversao', denovo.corpo && denovo.corpo.decision === 'sem_rollout');
  } finally {
    try { painel.kill(); } catch { /* morreu */ }
  }
}

try { await main(); } finally {
  try { fs.rmSync(DIR, { recursive: true, force: true }); } catch { /* preso */ }
}
console.log(`\n${ok} ok, ${falhou} falha(s)`);
process.exit(falhou ? 1 : 0);
