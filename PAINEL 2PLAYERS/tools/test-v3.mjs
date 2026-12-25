// language: JavaScript (ESM), file: painel/tools/test-v3.mjs
// Teste de ponta a ponta da v3: sessao, CSRF, TTL de comando, lapide,
// espelho/recuperacao, historico de IP e handshake do rendezvous.
//
//   node tools/test-v3.mjs
//
// Sobe um servidor de verdade em porta propria, com data dir temporario,
// e derruba no fim. Nao toca no banco do painel real.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORT = Number(process.env.TEST_PORT || 8791);
const TOKEN = 'test-token-v3-4f8d2e61c9a74b38';
const BASE = `http://127.0.0.1:${PORT}`;
const HWID = 'c'.repeat(64);
const DATA = path.join(os.tmpdir(), `nexus-v3-test-${Date.now()}`);

let passed = 0;
let failed = 0;

function check(name, condition, detail = '') {
  if (condition) {
    ++passed;
    console.log(`  ok   ${name}`);
  } else {
    ++failed;
    console.log(`  FAIL ${name}${detail ? ' — ' + detail : ''}`);
  }
}

function start_server() {
  const child = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: {
      ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0',
      NEXUS_PORT: String(PORT),
      NEXUS_DATA: DATA,
      NEXUS_TOKEN: TOKEN,
      NEXUS_COMMAND_TTL_MS: '1500',
      NEXUS_SYNC_URL: '',
      NEXUS_PUBLIC_URL: '',
      NEXUS_C2_REQUIRE_SESSION: '0', // agente fake sem kx: testa TTL de comando no modo legado
      NEXUS_VAULT: '0', // cobre o caminho de recuperacao pelo espelho (sem o .db.enc)
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', () => {});
  child.stderr.on('data', (chunk) => {
    const text = String(chunk);
    if (/erro|ERRO|Error/.test(text)) process.stderr.write(`    [server] ${text}`);
  });
  return child;
}

async function wait_ready(tries = 80) {
  for (let i = 0; i < tries; ++i) {
    try {
      const response = await fetch(`${BASE}/api/status?token=${TOKEN}`);
      if (response.ok) return true;
    } catch {
      /* ainda subindo */
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  return false;
}

async function stop_server(child) {
  if (!child) return;
  child.kill('SIGTERM');
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill();
      resolve();
    }, 4000);
    child.on('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

function cookie_of(response) {
  const header = response.headers.get('set-cookie') || '';
  return header.split(';')[0];
}

async function heartbeat(id, extra = {}) {
  const response = await fetch(`${BASE}/api/agent/heartbeat?token=${TOKEN}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      id,
      name: `pc-${id.slice(0, 6)}`,
      computer: `PC-${id.slice(0, 6)}`,
      user: 'owner',
      ip: '10.0.0.9',
      install_date: '2026-12-01 10:00',
      os: 'Windows 11',
      country: 'BR',
      ...extra,
    }),
  });
  return { response, body: await response.json() };
}

async function main() {
  fs.mkdirSync(DATA, { recursive: true });
  let server = start_server();
  if (!(await wait_ready())) {
    console.error('servidor nao subiu');
    process.exit(1);
  }

  console.log('\n[sessao e login]');
  const login = await fetch(`${BASE}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-2P-Hwid': HWID },
    body: 'u=2players&p=2players',
    redirect: 'manual',
  });
  const cookie = cookie_of(login);
  check('login devolve cookie de sessao', cookie.startsWith('nexus_session='));
  check('cookie e SameSite=Strict', /SameSite=Strict/i.test(login.headers.get('set-cookie') || ''));

  const withCookie = await fetch(`${BASE}/api/status`, { headers: { cookie, 'X-2P-Hwid': HWID } });
  check('sessao abre /api/status', withCookie.ok);

  const forged = await fetch(`${BASE}/api/agent/delete`, {
    method: 'POST',
    headers: { cookie, 'X-2P-Hwid': HWID, 'Content-Type': 'application/json', Origin: 'https://evil.example' },
    body: JSON.stringify({ client: 'x' }),
  });
  check('CSRF de outra origem e barrado', forged.status === 403, `status ${forged.status}`);

  const noauth = await fetch(`${BASE}/api/clients`);
  check('sem credencial e 401', noauth.status === 401);

  // sessao nao e derivavel do token: um cookie inventado nao abre nada
  const fake = await fetch(`${BASE}/api/status`, {
    headers: { cookie: 'nexus_session=' + 'a'.repeat(64) },
  });
  check('cookie inventado nao abre o painel', fake.status === 401);

  console.log('\n[heartbeat e handshake]');
  const first = await heartbeat('guid-alpha-0001');
  check('heartbeat autenticado por token', first.response.ok);
  check('agente novo sem comando pendente', Array.isArray(first.body.commands) && first.body.commands.length === 0);

  const handshake = await fetch(`${BASE}/api/agent/handshake?token=${TOKEN}`, { method: 'POST' });
  const handshake_body = await handshake.json();
  check('handshake responde ok', handshake.ok && handshake_body.ok === true);
  check('handshake informa TTL de comando', handshake_body.command_ttl_ms === 1500);

  const bad_handshake = await fetch(`${BASE}/api/agent/handshake?token=errado`, { method: 'POST' });
  check('handshake com token errado e 401', bad_handshake.status === 401);

  console.log('\n[TTL de comando]');
  const queued = await fetch(`${BASE}/api/client/command?token=${TOKEN}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client: 'guid-alpha-0001', type: 'proc_list', payload: {} }),
  });
  check('comando enfileirado', queued.ok);
  const soon = await heartbeat('guid-alpha-0001');
  check('comando dentro do TTL e entregue', soon.body.commands.length === 1);

  await fetch(`${BASE}/api/client/command?token=${TOKEN}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client: 'guid-alpha-0001', type: 'shell', payload: { command: 'whoami' } }),
  });
  await new Promise((resolve) => setTimeout(resolve, 1900));
  const late = await heartbeat('guid-alpha-0001');
  check('comando vencido nao e entregue', late.body.commands.length === 0,
    `recebeu ${late.body.commands.length}`);

  console.log('\n[historico de IP]');
  await heartbeat('guid-alpha-0001', { ip: '10.0.0.77' });
  const client = await fetch(`${BASE}/api/agent/heartbeat?token=${TOKEN}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9' },
    body: JSON.stringify({ id: 'guid-alpha-0001', computer: 'PC-alpha', install_date: '2026-12-01 10:00' }),
  });
  check('mesmo id com IP novo continua 200', client.ok);
  const ips = await fetch(`${BASE}/api/client/ips?client=guid-alpha-0001&token=${TOKEN}`);
  const ips_body = await ips.json();
  check('IP novo entra no historico', ips_body.history.some((row) => row.ip === '203.0.113.9'));
  const clients = await fetch(`${BASE}/api/clients?token=${TOKEN}`).then((r) => r.json());
  check('trocar de IP nao cria alvo novo', clients.clients.length === 1,
    `${clients.clients.length} alvos`);

  console.log('\n[login discord: pagina, cache e proxy]');
  {
    const page = await fetch(`${BASE}/discord.html?token=${TOKEN}`);
    const html = await page.text();
    check('pagina do Login Discord e servida', page.ok && html.includes('Login Discord'));
    check('pagina tem o botao de buscar token', html.includes('Buscar token no alvo'));

    const noToken = await fetch(`${BASE}/api/discord/req?token=${TOKEN}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: '/users/@me' }),
    });
    check('proxy exige token do alvo', noToken.status === 400);

    const badPath = await fetch(`${BASE}/api/discord/req?token=${TOKEN}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: 'abc', path: 'https://evil.example/x' }),
    });
    check('proxy recusa caminho que nao e do Discord', badPath.status === 400);

    const traversal = await fetch(`${BASE}/api/discord/req?token=${TOKEN}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: 'abc', path: '/../../evil' }),
    });
    check('proxy recusa volta de diretorio', traversal.status === 400);

    const bogus = await fetch(`${BASE}/api/discord/req?token=${TOKEN}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: 'nao.e.um.token.valido', path: '/users/@me' }),
    }).then((r) => r.json());
    if (bogus.status === 0) {
      console.log('  --   sem internet para validar contra o Discord (pulado)');
    } else {
      check('token invalido volta 401 do Discord', bogus.ok === false && bogus.status === 401,
        `status ${bogus.status}`);
      check('resposta do Discord chega inteira', String(bogus.body || '').includes('Unauthorized'));
    }

    const save = await fetch(`${BASE}/api/discord/token?token=${TOKEN}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client: 'guid-alpha-0001', token: 'salvo.para.teste' }),
    });
    check('token do discord e gravado', save.ok);
    const read = await fetch(`${BASE}/api/discord/token?client=guid-alpha-0001&token=${TOKEN}`).then((r) => r.json());
    check('token do discord volta do banco', read.token === 'salvo.para.teste');
  }

  console.log('\n[lapide: apagar no painel e definitivo]');  const del = await fetch(`${BASE}/api/agent/delete?token=${TOKEN}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client: 'guid-alpha-0001' }),
  });
  check('delete responde ok', del.ok);
  const after_delete = await heartbeat('guid-alpha-0001');
  check('alvo apagado nao volta por heartbeat', after_delete.body.deleted === true);
  const clients_after = await fetch(`${BASE}/api/clients?token=${TOKEN}`).then((r) => r.json());
  check('alvo apagado sai da lista', clients_after.clients.length === 0);

  const restored = await fetch(`${BASE}/api/agent/restore?token=${TOKEN}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client: 'guid-alpha-0001' }),
  });
  check('restore remove a lapide', restored.ok);
  const back = await heartbeat('guid-alpha-0001');
  check('alvo volta depois do restore', back.body.deleted !== true);
  await fetch(`${BASE}/api/agent/delete?token=${TOKEN}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client: 'guid-alpha-0001' }),
  });

  console.log('\n[espelho: formatar o PC e recuperar a lista]');
  await heartbeat('guid-beta-0002');
  await heartbeat('guid-beta-0003');
  await new Promise((resolve) => setTimeout(resolve, 1200));

  const health = await fetch(`${BASE}/api/system/health?token=${TOKEN}`).then((r) => r.json());
  check('health conta os alvos', health.agents === 2, `${health.agents}`);
  check('health mostra o espelho', health.mirror_bytes > 0);
  check('health mostra as lapides', health.tombstones === 1);

  await stop_server(server);
  // simula PC formatado: some com o banco, mantem a pasta de dados
  for (const name of fs.readdirSync(DATA)) {
    if (name.startsWith('nexus.db')) fs.rmSync(path.join(DATA, name), { force: true });
  }
  server = start_server();
  if (!(await wait_ready())) {
    console.error('servidor nao voltou');
    process.exit(1);
  }
  const recovered = await fetch(`${BASE}/api/clients?token=${TOKEN}`).then((r) => r.json());
  const ids = recovered.clients.map((row) => row.id).sort();
  check('lista volta do espelho com o banco apagado', ids.length === 2, ids.join(','));
  check('alvo apagado NAO volta junto', !ids.includes('guid-alpha-0001'));

  console.log('\n[banco corrompido nao perde nada]');
  await stop_server(server);
  fs.writeFileSync(path.join(DATA, 'nexus.db'), 'isto nao e um banco sqlite');
  for (const name of fs.readdirSync(DATA)) {
    if (name.startsWith('nexus.db-')) fs.rmSync(path.join(DATA, name), { force: true });
  }
  server = start_server();
  if (!(await wait_ready())) {
    console.error('servidor nao subiu com banco corrompido');
    process.exit(1);
  }
  const after_corrupt = await fetch(`${BASE}/api/clients?token=${TOKEN}`).then((r) => r.json());
  check('banco corrompido: lista continua', after_corrupt.clients.length === 2,
    `${after_corrupt.clients.length}`);
  const broken_kept = fs.readdirSync(path.join(DATA, 'backups')).some((n) => n.startsWith('corrompido-'));
  check('banco ruim e guardado, nunca apagado', broken_kept);

  console.log('\n[rendezvous nao anuncia tunel morto]');
  await stop_server(server);
  {
    // arquivo do tunel parado ha 30 min = cloudflared morto. O painel tem que
    // se recusar a republicar essa URL: mandar a frota para um endereco morto
    // e a forma mais rapida de perder todos os alvos de uma vez.
    const url_file = path.join(DATA, 'public_url.txt');
    fs.writeFileSync(url_file, 'https://tunel-morto.example\n', 'utf8');
    const old = new Date(Date.now() - 30 * 60 * 1000);
    fs.utimesSync(url_file, old, old);
  }
  server = start_server();
  if (!(await wait_ready())) {
    console.error('servidor nao subiu no teste de rendezvous');
    process.exit(1);
  }
  await new Promise((resolve) => setTimeout(resolve, 1500));
  const rendezvous = await fetch(`${BASE}/api/system/health?token=${TOKEN}`).then((r) => r.json());
  check('URL morta aparece como candidata', rendezvous.rendezvous.public_url === 'https://tunel-morto.example');
  check('URL morta NAO e publicada', rendezvous.rendezvous.published_url === '',
    `publicou ${rendezvous.rendezvous.published_url}`);

  await stop_server(server);
  console.log(`\n${passed} ok, ${failed} falha(s)\n`);
  process.exit(failed ? 1 : 0);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
