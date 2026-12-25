// language: JavaScript (ESM), file: painel/tools/test-rbac.mjs
// Papéis e auditoria: viewer não executa, dono executa, /api/audit mostra as ações.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = 8975 + Math.floor(Math.random() * 9);
const TOKEN = 'rbac' + Math.floor(Math.random() * 1e6);
const BASE = `http://127.0.0.1:${PORTA}`;
const HWID_VIEWER = '1'.repeat(64);
const HWID_DONO = '2'.repeat(64);
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), '2p-rbac-'));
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
  try { return { status: r.status, corpo: JSON.parse(t), cookie: r.headers.get('set-cookie') }; }
  catch { return { status: r.status, corpo: t, cookie: r.headers.get('set-cookie') }; }
}

async function login(usuario, senha, hwid) {
  const r = await fetch(BASE + '/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-2P-Hwid': hwid },
    body: `u=${encodeURIComponent(usuario)}&p=${encodeURIComponent(senha)}`,
  });
  const cookie = (r.headers.get('set-cookie') || '').split(';')[0];
  return { status: r.status, cookie };
}

async function main() {
  const painel = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: DIR, NEXUS_TOKEN: TOKEN, NEXUS_PUBLIC_URL: BASE, NEXUS_SOCKS: '0' },
    stdio: 'ignore',
  });
  try {
    for (let i = 0; i < 60; i += 1) { await esperar(250); try { await fetch(BASE + '/api/status'); break; } catch { /* sobe */ } }

    const tenant = await json('/api/admin/tenant?token=' + TOKEN, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', name: 'RBAC', days: 30 }),
    });
    check('tenant criado', Boolean(tenant.corpo && tenant.corpo.id));

    // One login per tenant: viewer and tenant owner must live in different tenants.
    const tenantDono = await json('/api/admin/tenant?token=' + TOKEN, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', name: 'RBAC-DONO', days: 30 }),
    });
    check('segundo tenant criado', Boolean(tenantDono.corpo && tenantDono.corpo.id));

    const viewer = await json('/api/admin/user?token=' + TOKEN, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', tenant: tenant.corpo.id, username: 'olho', password: 'senha-forte-123', role: 'viewer', hwid: HWID_VIEWER }),
    });
    check('usuario viewer criado', viewer.status === 200 && viewer.corpo.ok === true);

    const dono = await json('/api/admin/user?token=' + TOKEN, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', tenant: tenantDono.corpo.id, username: 'dono', password: 'senha-forte-123', hwid: HWID_DONO }),
    });
    check('usuario dono criado', dono.status === 200 && dono.corpo.ok === true);

    const segundo = await json('/api/admin/user?token=' + TOKEN, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', tenant: tenant.corpo.id, username: 'outro', password: 'senha-forte-123', hwid: '3'.repeat(64) }),
    });
    check('segundo login no mesmo tenant e recusado (409)', segundo.status === 409, String(segundo.status));

    const sessaoViewer = await login('olho', 'senha-forte-123', HWID_VIEWER);
    check('viewer autenticou', sessaoViewer.status === 303 && sessaoViewer.cookie.startsWith('nexus_session='));

    const sessaoDono = await login('dono', 'senha-forte-123', HWID_DONO);
    check('dono autenticou', sessaoDono.status === 303);

    const comandoViewer = await json('/api/client/command', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', cookie: sessaoViewer.cookie, 'X-2P-Hwid': HWID_VIEWER },
      body: JSON.stringify({ client: 'x', type: 'sysinfo', payload: {} }),
    });
    check('viewer NAO enfileira comando (403)', comandoViewer.status === 403, String(comandoViewer.status));

    const comandoDono = await json('/api/client/command', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', cookie: sessaoDono.cookie, 'X-2P-Hwid': HWID_DONO },
      body: JSON.stringify({ client: 'x', type: 'sysinfo', payload: {} }),
    });
    check('dono passa da checagem de papel', comandoDono.status !== 403, String(comandoDono.status));

    const auditoria = await json('/api/audit', { headers: { cookie: sessaoViewer.cookie, 'X-2P-Hwid': HWID_VIEWER } });
    const acoes = (auditoria.corpo && auditoria.corpo.audit) || [];
    check('auditoria acessível ao tenant', auditoria.status === 200 && Array.isArray(acoes), acoes.length + ' linha(s)');
    check('auditoria registrou login', acoes.some((a) => a.action === 'login'));
  } finally {
    try { painel.kill(); } catch { /* morreu */ }
  }
}

try { await main(); } finally {
  try { fs.rmSync(DIR, { recursive: true, force: true }); } catch { /* preso */ }
}
console.log(`\n${ok} ok, ${falhou} falha(s)`);
process.exit(falhou ? 1 : 0);
