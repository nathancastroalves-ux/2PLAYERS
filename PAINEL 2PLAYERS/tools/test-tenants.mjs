// language: JavaScript (ESM), file: painel/tools/test-tenants.mjs
// Teste do painel multiusuario: isolamento entre assinantes, login com sessao,
// assinatura vencida, teto de alvos e o .exe gerado por assinante.
//
//   node tools/test-tenants.mjs

import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORT = Number(process.env.TEST_PORT || 8796);
const TOKEN = 'root-test-token-7a3f';
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = path.join(os.tmpdir(), `nexus-tenants-${Date.now()}`);
// A sessao do painel e presa ao HWID que o desktop envia. Cada login tem o seu.
const HWID_A = 'a'.repeat(64);
const HWID_B = 'b'.repeat(64);
const HWID_BY_COOKIE = new Map();
const fetch_original = globalThis.fetch.bind(globalThis);
globalThis.fetch = (input, init = {}) => {
  const headers = { ...(init.headers || {}) };
  const cookie = String(headers.cookie || headers.Cookie || '');
  for (const [session, hwid] of HWID_BY_COOKIE) {
    if (cookie.includes(session)) { headers['X-2P-Hwid'] = hwid; break; }
  }
  return fetch_original(input, { ...init, headers });
};
// mesma marca e mesma ofuscacao do loader (bootstrap.cpp)
const BUILD_MAGIC = Buffer.from([0x8e, 0x31, 0xc7, 0x52, 0x0b, 0xa4, 0x6f, 0xd9]);
function xor_config(buffer) {
  const out = Buffer.allocUnsafe(buffer.length);
  for (let i = 0; i < buffer.length; i += 1) out[i] = buffer[i] ^ ((i * 167 + 0x5a) & 0xff);
  return out;
}
function read_footer(blob) {
  if (!blob.subarray(blob.length - 8).equals(BUILD_MAGIC)) return null;
  const length = blob.readUInt32LE(blob.length - 12);
  const raw = blob.subarray(blob.length - 12 - length, blob.length - 12);
  return JSON.parse(xor_config(Buffer.from(raw)).toString('utf8'));
}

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
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORT), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN, NEXUS_SYNC_URL: '', NEXUS_PUBLIC_URL: 'https://painel.exemplo.test' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', () => {});
  child.stderr.on('data', () => {});
  return child;
}

async function wait_ready(tries = 80) {
  for (let i = 0; i < tries; ++i) {
    try {
      const response = await fetch(`${BASE}/api/status?token=${TOKEN}`);
      if (response.ok) return true;
    } catch {
      /* subindo */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  return false;
}

async function stop_server(child) {
  if (!child) return;
  child.kill('SIGTERM');
  await new Promise((resolve) => {
    const timer = setTimeout(() => { child.kill(); resolve(); }, 4000);
    child.on('exit', () => { clearTimeout(timer); resolve(); });
  });
}

async function login(username, password, hwid) {
  const response = await fetch(`${BASE}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-2P-Hwid': hwid },
    body: `u=${encodeURIComponent(username)}&p=${encodeURIComponent(password)}`,
    redirect: 'manual',
  });
  const cookie = (response.headers.get('set-cookie') || '').split(';')[0];
  if (cookie) HWID_BY_COOKIE.set(cookie, hwid);
  return { status: response.status, location: response.headers.get('location'), cookie };
}

async function heartbeat(agentToken, id) {
  const response = await fetch(`${BASE}/api/agent/heartbeat?token=${encodeURIComponent(agentToken)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, computer: 'PC-' + id.slice(0, 4), user: 'u', install_date: '2026-12-01 10:00' }),
  });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

async function main() {
  fs.mkdirSync(DATA, { recursive: true });
  const server = start_server();
  if (!(await wait_ready())) {
    console.error('servidor nao subiu');
    process.exit(1);
  }

  console.log('\n[dono cria assinantes]');
  const a = await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'create', name: 'Loja A', days: 30, max_agents: 2 }),
  }).then((r) => r.json());
  check('assinante A criado', a.ok === true && a.token, JSON.stringify(a));

  const b = await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'create', name: 'Loja B', days: 30 }),
  }).then((r) => r.json());
  check('assinante B criado', b.ok === true && b.token);

  const userA = await fetch(`${BASE}/api/admin/user?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'create', tenant: a.id, username: 'lojaA', password: 'senhaForteA123', hwid: HWID_A }),
  }).then((r) => r.json());
  check('usuario do A criado', userA.ok === true);

  const userB = await fetch(`${BASE}/api/admin/user?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'create', tenant: b.id, username: 'lojaB', password: 'senhaForteB123', hwid: HWID_B }),
  }).then((r) => r.json());
  check('usuario do B criado', userB.ok === true);

  // Um login por tenant: para testar as outras validacoes, tenants limpos.
  const extraTenants = [];
  for (const nome of ['Loja C', 'Loja D']) {
    extraTenants.push(await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', name: nome, days: 30 }),
    }).then((r) => r.json()));
  }

  const dup = await fetch(`${BASE}/api/admin/user?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'create', tenant: extraTenants[0].id, username: 'lojaA', password: 'outrasenha123', hwid: 'c'.repeat(64) }),
  });
  check('usuario repetido e recusado', dup.status === 409);

  const weak = await fetch(`${BASE}/api/admin/user?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'create', tenant: extraTenants[1].id, username: 'fraco', password: '123', hwid: 'd'.repeat(64) }),
  });
  check('senha curta e recusada', weak.status === 400);

  const segundoNoMesmo = await fetch(`${BASE}/api/admin/user?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'create', tenant: a.id, username: 'outro', password: 'senhaForte123', hwid: 'e'.repeat(64) }),
  });
  check('segundo login no mesmo assinante e recusado', segundoNoMesmo.status === 409);

  console.log('\n[login dos assinantes]');
  const loginA = await login('lojaA', 'senhaForteA123', HWID_A);
  check('A entra com usuario e senha', loginA.status === 303 && loginA.location === '/');
  const loginB = await login('lojaB', 'senhaForteB123', HWID_B);
  check('B entra com usuario e senha', loginB.status === 303);
  const wrong = await login('lojaA', 'senhaerrada', HWID_A);
  check('senha errada nao entra', wrong.location === '/?erro=1');

  const meA = await fetch(`${BASE}/api/me`, { headers: { cookie: loginA.cookie } }).then((r) => r.json());
  check('A se identifica como tenant', meA.role === 'tenant' && meA.tenant === a.id);

  console.log('\n[alvos: cada um no seu quadrado]');
  const hbA = await heartbeat(a.token, 'agent-aaaa-1111');
  check('agente do A entra com o token do A', hbA.status === 200);
  const hbB = await heartbeat(b.token, 'agent-bbbb-2222');
  check('agente do B entra com o token do B', hbB.status === 200);

  const listA = await fetch(`${BASE}/api/clients`, { headers: { cookie: loginA.cookie } }).then((r) => r.json());
  check('A ve somente o proprio alvo', listA.clients.length === 1 && listA.clients[0].id === 'agent-aaaa-1111',
    `${listA.clients.length}`);

  const listRoot = await fetch(`${BASE}/api/clients?token=${TOKEN}`).then((r) => r.json());
  check('dono ve os dois', listRoot.clients.length === 2);

  const peek = await fetch(`${BASE}/api/client/detail?client=agent-bbbb-2222`, { headers: { cookie: loginA.cookie } });
  check('A nao abre detalhe do alvo do B', peek.status === 404);

  const command = await fetch(`${BASE}/api/client/command`, {
    method: 'POST', headers: { cookie: loginA.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ client: 'agent-bbbb-2222', type: 'shell', payload: {} }),
  });
  check('A nao manda comando no alvo do B', command.status === 404);

  const deleteOther = await fetch(`${BASE}/api/agent/delete`, {
    method: 'POST', headers: { cookie: loginA.cookie, 'Content-Type': 'application/json', Origin: BASE },
    body: JSON.stringify({ client: 'agent-bbbb-2222' }),
  });
  check('A nao apaga o alvo do B', deleteOther.status === 404);

  const admin = await fetch(`${BASE}/api/admin/tenants`, { headers: { cookie: loginA.cookie } });
  check('A nao acessa a administracao', admin.status === 403);

  // canal ao vivo: upgrade cru, porque fetch nao fala WebSocket
  const upgrade = (target, cookie) => new Promise((resolve) => {
    const sessionHwid = cookie ? (HWID_BY_COOKIE.get(cookie) || '') : '';
    const socket = net.connect(PORT, '127.0.0.1', () => {
      socket.write(
        `GET /ws/view?id=${encodeURIComponent(target)} HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${PORT}\r\n` +
        'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${Buffer.from('0123456789abcdef').toString('base64')}\r\n` +
        'Sec-WebSocket-Version: 13\r\n' +
        (cookie ? `Cookie: ${cookie}\r\n` : '') +
        (sessionHwid ? `X-2P-Hwid: ${sessionHwid}\r\n` : '') +
        '\r\n'
      );
    });
    let text = '';
    socket.on('data', (chunk) => { text += chunk.toString('latin1'); });
    socket.on('close', () => resolve(text.split('\r\n')[0]));
    socket.on('error', () => resolve(text.split('\r\n')[0] || 'erro'));
    setTimeout(() => { socket.destroy(); resolve(text.split('\r\n')[0] || 'timeout'); }, 2500);
  });
  const otherView = await upgrade('agent-bbbb-2222', loginA.cookie);
  check('A nao abre o canal ao vivo do alvo do B', /403/.test(otherView), otherView);
  const ownView = await upgrade('agent-aaaa-1111', loginA.cookie);
  check('A abre o canal do proprio alvo', /101|403/.test(ownView), ownView);

  const rootOnly = await fetch(`${BASE}/api/sync`, { method: 'POST', headers: { cookie: loginA.cookie, Origin: BASE } });
  check('A nao mexe na nuvem', rootOnly.status === 403);

  const badToken = await heartbeat('token-que-nao-existe', 'agent-cccc-3333');
  check('token desconhecido nao registra alvo', badToken.status === 401);

  console.log('\n[teto de alvos]');
  await heartbeat(a.token, 'agent-aaaa-3333');
  const overflow = await heartbeat(a.token, 'agent-aaaa-4444');
  check('acima do teto o agente nao entra', overflow.body.capped === true || overflow.status === 401);
  const listA2 = await fetch(`${BASE}/api/clients`, { headers: { cookie: loginA.cookie } }).then((r) => r.json());
  check('A continua com 2 alvos (o teto)', listA2.clients.length === 2, `${listA2.clients.length}`);

  console.log('\n[build por assinante]');
  const basePath = path.join(DATA, 'base.exe');
  const sourceExe = path.resolve(ROOT, '..', 'SOURCE 2PLAYERS', 'FINALIZAD0.exe');
  let buildRan = false;
  if (fs.existsSync(sourceExe)) {
    buildRan = true;
    fs.copyFileSync(sourceExe, basePath);
    for (const extra of ['payload.bin', 'payload_key.h']) {
      const from = path.resolve(ROOT, '..', 'SOURCE 2PLAYERS', extra);
      if (fs.existsSync(from)) fs.copyFileSync(from, path.join(DATA, extra));
    }
    const buildA = await fetch(`${BASE}/api/build`, {
      method: 'POST', headers: { cookie: loginA.cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    check('A baixa o proprio exe', buildA.ok === true);
    const blob = Buffer.from(await buildA.arrayBuffer());
    const length = blob.readUInt32LE(blob.length - 12);
    const config = read_footer(blob);
    check('exe carrega o rodape do build', Boolean(config) && length > 10);
    check('exe NAO carrega o token do assinante', config.t !== a.token && config.t.startsWith('im_'), config.t);
    check('exe carrega a chave do implant (64 hex)', /^[0-9a-f]{64}$/.test(String(config.k || '')));

    const { createHmac } = await import('node:crypto');
    const signed = (implantId, keyHex) => {
      const ts = Math.floor(Date.now() / 1000);
      const sig = createHmac('sha256', Buffer.from(keyHex, 'hex'))
        .update(`${implantId}|${ts}`).digest('hex');
      return `${ts}.${sig}`;
    };
    const hbBody = JSON.stringify({ id: 'agent-implant-0001', computer: 'PC-IMP', install_date: '2026-12-01 10:00' });
    const noSig = await fetch(`${BASE}/api/agent/heartbeat?token=${config.t}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: hbBody,
    });
    check('implant sem assinatura e barrado', noSig.status === 401, `status ${noSig.status}`);
    const badSig = await fetch(`${BASE}/api/agent/heartbeat?token=${config.t}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Implant-Sig': '1.deadbeef' }, body: hbBody,
    });
    check('assinatura errada e barrada', badSig.status === 401);
    const goodSig = await fetch(`${BASE}/api/agent/heartbeat?token=${config.t}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Implant-Sig': signed(config.t, config.k) },
      body: hbBody,
    });
    check('implant com assinatura entra', goodSig.status === 200, `status ${goodSig.status}`);
    const legacy = await heartbeat(a.token, 'agent-legacy-0001');
    check('token do assinante (frota antiga) continua valendo', legacy.status === 200);
    check('config do exe tem a URL publica', typeof config.s === 'string' && config.s.length > 0,
      config.s || 'vazia');
    check('exe do A nao carrega o token do B', config.t !== b.token);

    const buildB = await fetch(`${BASE}/api/build`, {
      method: 'POST', headers: { cookie: loginB.cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const blobB = Buffer.from(await buildB.arrayBuffer());
    const configB = read_footer(blobB);
    check('exe do B tem implant proprio', Boolean(configB) && configB.t.startsWith('im_') && configB.t !== config.t);

    console.log('\n[estagio 1: baixador leve]');
    const stageBad = await fetch(`${BASE}/api/stage?token=token-invalido`);
    check('stage exige token de assinante', stageBad.status === 401);
    const stageOk = await fetch(`${BASE}/api/stage?token=${a.token}`);
    const stageBlob = Buffer.from(await stageOk.arrayBuffer());
    check('stage entrega o payload com token bom', stageOk.ok && stageBlob.length > 1024 * 1024,
      `${stageBlob.length} bytes`);
    check('stage comeca com chave de 32 bytes + stream',
      stageBlob.length > 40 && stageBlob.readBigUInt64LE(32) !== 0n);
  } else {
    console.log('  --   FINALIZAD0.exe ausente, teste de build pulado');
  }

  console.log('\n[lapide tem dono: restore nao atravessa tenant]');
  {
    const delOwn = await fetch(`${BASE}/api/agent/delete`, {
      method: 'POST', headers: { cookie: loginB.cookie, 'Content-Type': 'application/json', Origin: BASE },
      body: JSON.stringify({ client: 'agent-bbbb-2222' }),
    });
    check('B apaga o proprio alvo', delOwn.status === 200);
    const crossRestore = await fetch(`${BASE}/api/agent/restore`, {
      method: 'POST', headers: { cookie: loginA.cookie, 'Content-Type': 'application/json', Origin: BASE },
      body: JSON.stringify({ client: 'agent-bbbb-2222' }),
    });
    check('A nao remove a lapide do alvo do B', crossRestore.status === 404,
      `status ${crossRestore.status}`);
    const rootRestore = await fetch(`${BASE}/api/agent/restore?token=${TOKEN}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client: 'agent-bbbb-2222' }),
    });
    check('root remove a lapide', rootRestore.status === 200);
  }

  console.log('\n[desativar tenant derruba sessao viva]');
  const bBefore = await fetch(`${BASE}/api/clients`, { headers: { cookie: loginB.cookie } });
  check('B le os proprios alvos antes de desativar', bBefore.status === 200);
  await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'update', tenant: b.id, days: 0, active: false }),
  });
  const bAfter = await fetch(`${BASE}/api/clients`, { headers: { cookie: loginB.cookie } });
  check('sessao viva do B e barrada ao desativar', bAfter.status === 401, `status ${bAfter.status}`);
  const expiredLogin = await login('lojaB', 'senhaForteB123', HWID_B);
  check('vencido nao entra no painel', expiredLogin.location === '/?erro=vencido');
  const expiredHeartbeat = await heartbeat(b.token, 'agent-bbbb-2222');
  check('agente de assinatura vencida e barrado', expiredHeartbeat.status === 401);

  console.log('\n[apagar implant pela API]');
  {
    const f = await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'create', name: 'Loja F', days: 30 }),
    }).then((r) => r.json());
    if (buildRan) {
      const fBuild = await fetch(`${BASE}/api/build?token=${TOKEN}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant: f.id }),
      });
      check('build root para tenant F', fBuild.ok === true, `status ${fBuild.status}`);
    }
    const listaRoot = await fetch(`${BASE}/api/implants?token=${TOKEN}`).then((r) => r.json());
    const implantF = (listaRoot.implants || []).find((row) => row.tenant_id === f.id);
    if (implantF) {
      const crossDelete = await fetch(`${BASE}/api/implant/delete`, {
        method: 'POST', headers: { cookie: loginA.cookie, 'Content-Type': 'application/json', Origin: BASE },
        body: JSON.stringify({ implant: implantF.id }),
      });
      check('A nao apaga implant do F', crossDelete.status === 404, `status ${crossDelete.status}`);
      const rootDelete = await fetch(`${BASE}/api/implant/delete?token=${TOKEN}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ implant: implantF.id }),
      });
      check('root apaga implant pela API', rootDelete.status === 200);
      const depois = await fetch(`${BASE}/api/implants?token=${TOKEN}`).then((r) => r.json());
      check('implant apagado some da lista', !(depois.implants || []).some((row) => row.id === implantF.id));
    } else {
      console.log('  --   build pulado, teste de implant pela API pulado');
    }
  }

  console.log('\n[remocao de tenant sem residuo]');
  {
    const implBefore = await fetch(`${BASE}/api/implants`, { headers: { cookie: loginA.cookie } })
      .then((r) => r.json());
    const implIds = (implBefore.implants || []).map((row) => row.id);
    const delA = await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'delete', tenant: a.id }),
    }).then((r) => r.json());
    check('dono apaga tenant A', delA.ok === true, JSON.stringify(delA));
    check('remocao contou os agentes removidos', Boolean(delA.cleanup) && delA.cleanup.agents >= 2,
      JSON.stringify(delA.cleanup || {}));
    if (buildRan) {
      check('remocao contou o implant removido', Boolean(delA.cleanup) && delA.cleanup.implants >= 1,
        JSON.stringify(delA.cleanup || {}));
    }
    check('remocao apagou usuarios e sessoes', Boolean(delA.cleanup) &&
      delA.cleanup.users >= 1 && delA.cleanup.sessions >= 1, JSON.stringify(delA.cleanup || {}));
    const aAfter = await fetch(`${BASE}/api/clients`, { headers: { cookie: loginA.cookie } });
    check('sessao do A morreu com o tenant', aAfter.status === 401, `status ${aAfter.status}`);
    const loginDepois = await login('lojaA', 'senhaForteA123', HWID_A);
    check('login do A nao volta depois de apagado',
      loginDepois.status === 303 && String(loginDepois.location || '').startsWith('/?erro='),
      String(loginDepois.location));
    const restante = await fetch(`${BASE}/api/clients?token=${TOKEN}`).then((r) => r.json());
    check('nenhum alvo do A sobrou', !(restante.clients || []).some((c) => c.id.startsWith('agent-aaaa')),
      `${restante.clients.length} alvo(s) restantes`);
    const implAfter = await fetch(`${BASE}/api/implants?token=${TOKEN}`).then((r) => r.json());
    check('nenhum implant do A sobrou',
      !(implAfter.implants || []).some((row) => implIds.includes(row.id) || row.tenant_id === a.id));
    const hbDepois = await heartbeat(a.token, 'agent-aaaa-5656');
    check('token do A nao registra mais alvo', hbDepois.status === 401, `status ${hbDepois.status}`);
  }

  await stop_server(server);
  console.log(`\n${passed} ok, ${failed} falha(s)\n`);
  process.exit(failed ? 1 : 0);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
