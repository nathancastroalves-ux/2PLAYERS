// language: JavaScript (ESM), file: painel/tools/test-capacidades.mjs
// Telemetria de capacidade: o heartbeat guarda "capabilities", o /api/clients
// expoe, e um evento "capacidade" so e criado quando resumo/motivos mudam.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = 8961 + Math.floor(Math.random() * 9);
const TOKEN = 'cap' + Math.floor(Math.random() * 1e6);
const BASE = `http://127.0.0.1:${PORTA}`;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), '2p-cap-'));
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

async function heartbeat(token, id, capabilities) {
  const body = { id, name: id, computer: id, user: 'u', os: 'Windows', ver: '1', ip: '10.0.0.9' };
  if (capabilities) body.capabilities = capabilities;
  return json('/api/agent/heartbeat?token=' + encodeURIComponent(token), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

function contarEventos(dir, id) {
  const db = new DatabaseSync(path.join(dir, 'nexus.db'), { readOnly: true });
  try {
    return db.prepare("SELECT COUNT(*) AS n FROM events WHERE kind = 'capacidade' AND agent_id = ?").get(id).n;
  } finally {
    db.close();
  }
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
      body: JSON.stringify({ action: 'create', name: 'Capacidade', days: 30 }),
    });
    const token = criado.corpo.token;
    check('tenant criado', Boolean(token));

    const id = 'cap1';
    const degradada = {
      summary: 'degraded',
      reasons: ['ASR C003 em Block: loader/ferramentas copiadas sem assinatura bloqueados'],
      strategies: { lsass: 'werfaultsecure' },
      asr: { block: ['c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'], audit: [] },
    };
    await heartbeat(token, id, degradada);
    await esperar(300);
    let lista = await json('/api/clients?token=' + TOKEN);
    const alvo = (lista.corpo.clients || []).find((c) => c.id === id) || null;
    check('alvo aparece', Boolean(alvo));
    check('capabilities exposto', Boolean(alvo && alvo.capabilities && alvo.capabilities.summary === 'degraded'),
      alvo && alvo.capabilities ? JSON.stringify(alvo.capabilities).slice(0, 120) : 'ausente');
    check('reasons preservados', Boolean(alvo && Array.isArray(alvo.capabilities.reasons) && alvo.capabilities.reasons.length === 1));
    check('evento de degradacao criado', contarEventos(DIR, id) === 1, String(contarEventos(DIR, id)));

    // mesmo estado de novo: nao cria evento novo
    await heartbeat(token, id, degradada);
    await esperar(300);
    check('heartbeat repetido nao duplica evento', contarEventos(DIR, id) === 1, String(contarEventos(DIR, id)));

    // volta para ok: evento novo
    await heartbeat(token, id, { summary: 'ok', reasons: [], strategies: { lsass: 'ntopenprocess' } });
    await esperar(300);
    lista = await json('/api/clients?token=' + TOKEN);
    const alvo2 = (lista.corpo.clients || []).find((c) => c.id === id) || null;
    check('capabilities atualizado para ok', Boolean(alvo2 && alvo2.capabilities && alvo2.capabilities.summary === 'ok'));
    check('evento de retorno criado', contarEventos(DIR, id) === 2, String(contarEventos(DIR, id)));

    const eventos = await json('/api/events?token=' + TOKEN + '&limit=50');
    const meus = (eventos.corpo.events || []).filter((e) => e.kind === 'capacidade' && e.agent_id === id);
    check('eventos legiveis na API', meus.length >= 2, meus.map((e) => e.detail).join(' | '));
    check('detalhe do evento tem o motivo', meus.some((e) => String(e.detail).includes('C003')));

    // heartbeat antigo sem capabilities continua funcionando
    await heartbeat(token, 'oldsemcap', null);
    await esperar(300);
    lista = await json('/api/clients?token=' + TOKEN);
    const velho = (lista.corpo.clients || []).find((c) => c.id === 'oldsemcap') || null;
    check('agente antigo ainda registra', Boolean(velho));
    check('agente antigo fica sem capabilities', Boolean(velho && velho.capabilities === null));
  } finally {
    try { painel.kill(); } catch { /* morreu */ }
  }
}

try { await main(); } finally {
  try { fs.rmSync(DIR, { recursive: true, force: true }); } catch { /* preso */ }
}
console.log(`\n${ok} ok, ${falhou} falha(s)`);
process.exit(falhou ? 1 : 0);
