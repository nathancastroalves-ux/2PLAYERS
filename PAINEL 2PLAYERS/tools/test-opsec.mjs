// language: JavaScript (ESM), file: painel/tools/test-opsec.mjs
// Testes da rodada de OPSEC:
//   1. nenhuma credencial/canal padrao no codigo distribuido
//   2. token nasce na primeira execucao e fica em data/panel_token.txt
//   3. rendezvous desligado por padrao (nada publicado em servico publico)
//   4. panic switch enfileira self_destruct para a frota
//   5. Worker recusa sem SYNC_TOKEN e nao fala com serviço de terceiro sem topico
//
//   node tools/test-opsec.mjs

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const SRC = path.resolve(ROOT, '..', 'SOURCE 2PLAYERS');

let passed = 0;
let failed = 0;
function check(nome, condicao, detalhe = '') {
  if (condicao) {
    ++passed;
    console.log(`  ok   ${nome}`);
  } else {
    ++failed;
    console.log(`  FAIL ${nome}${detalhe ? ' - ' + detalhe : ''}`);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (file) => fs.readFileSync(file, 'utf8');

// ---------------------------------------------------------------- 1. estatico
console.log('\n[sem credencial nem canal padrao no codigo]');
{
  const server = read(path.join(ROOT, 'server.mjs'));
  const worker = read(path.join(ROOT, 'worker', 'proxy.js'));
  const defaults = read(path.join(SRC, 'agent_defaults.h'));

  check('server: sem FALLBACK_TOKEN', !server.includes('FALLBACK_TOKEN'));
  check('server: sem FALLBACK_TOPIC', !server.includes('FALLBACK_TOPIC'));
  check('server: sem o topico publico antigo', !server.includes('grabber-7c91e3b4'));
  check('server: sem o token publico antigo', !server.includes('4f8d2e61c9a74b38'));
  check('worker: sem topico fixo', !worker.includes('grabber-7c91e3b4'));
  check('worker: sem token fixo', !worker.includes('4f8d2e61c9a74b38'));
  check('worker: le RENDEZVOUS_TOPIC do ambiente', worker.includes('RENDEZVOUS_TOPIC'));
  check('agente: sem topico compilado por padrao', !defaults.includes('grabber-7c91e3b4'));
  check('agente: token compilado vazio', !defaults.includes('4f8d2e61c9a74b38'));
}

// ---------------------------------------------------------------- servidor
async function subir(extraEnv, dataDir) {
  const porta = 8920 + Math.floor(Math.random() * 70);
  const env = {
    ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0',
    NEXUS_PORT: String(porta),
    NEXUS_DATA: dataDir,
    NEXUS_BIND: '127.0.0.1',
    NEXUS_SYNC_URL: '',
    NEXUS_PUBLIC_URL: '',
    ...extraEnv,
  };
  const child = spawn(process.execPath, ['server.mjs'], {
    cwd: ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let saida = '';
  child.stdout.on('data', (d) => { saida += d.toString(); });
  child.stderr.on('data', (d) => { saida += d.toString(); });
  const base = `http://127.0.0.1:${porta}`;
  for (let i = 0; i < 120; ++i) {
    await sleep(100);
    try {
      const r = await fetch(base + '/login', { method: 'GET' });
      if (r.status) return { child, base, porta, saida: () => saida };
    } catch { /* ainda subindo */ }
  }
  child.kill();
  throw new Error('servidor nao subiu: ' + saida.slice(-400));
}

console.log('\n[token nasce na primeira execucao]');
const DATA1 = fs.mkdtempSync(path.join(os.tmpdir(), '2p-opsec-'));
{
  const srv = await subir({ NEXUS_TOKEN: '' }, DATA1);
  try {
    const tokenFile = path.join(DATA1, 'panel_token.txt');
    check('data/panel_token.txt criado', fs.existsSync(tokenFile));
    const token = fs.existsSync(tokenFile) ? read(tokenFile).trim() : '';
    check('token com 64 hex', /^[0-9a-f]{64}$/.test(token), token.slice(0, 12));
    const bom = await fetch(`${srv.base}/?token=${token}`);
    const html = await bom.text();
    check('token gerado abre o painel', bom.status === 200 && !html.includes('name="u"'));
    const ruim = await fetch(`${srv.base}/?token=${'a'.repeat(64)}`);
    const htmlRuim = await ruim.text();
    check('token errado cai no login', htmlRuim.includes('name="u"'));
    check('banner nao anuncia topico', srv.saida().includes('desligado'));
  } finally {
    srv.child.kill();
  }
}

console.log('\n[rendezvous desligado por padrao]');
const DATA2 = fs.mkdtempSync(path.join(os.tmpdir(), '2p-opsec-'));
const TOKEN2 = 'opsec-' + Math.random().toString(36).slice(2);
{
  const srv = await subir({ NEXUS_TOKEN: TOKEN2 }, DATA2);
  try {
    const health = await fetch(`${srv.base}/api/system/health?token=${TOKEN2}`).then((r) => r.json());
    check('health: topic vazio', health.rendezvous.topic === '', health.rendezvous.topic);
    check('health: topic_set false', health.rendezvous.topic_set === false);
    check('health: nada publicado', health.rendezvous.published_url === '');
    check('health: nenhuma sequencia de publicacao', Number(health.rendezvous.seq) === 0);
  } finally {
    srv.child.kill();
  }
}

console.log('\n[panic switch]');
{
  const srv = await subir({ NEXUS_TOKEN: TOKEN2 }, DATA2);
  try {
    const semToken = await fetch(`${srv.base}/api/panic`, { method: 'POST' });
    check('panic sem token: 401', semToken.status === 401);
    const comToken = await fetch(`${srv.base}/api/panic?token=${TOKEN2}`, { method: 'POST' });
    const corpo = await comToken.json();
    check('panic com token: ok', comToken.status === 200 && corpo.ok === true);
    check('panic: TTL de 30 dias', Number(corpo.ttl_days) === 30);
  } finally {
    srv.child.kill();
  }
}

// ---------------------------------------------------------------- worker
console.log('\n[Worker sem token e sem topico]');
{
  // Caches da borda nao existem no Node: stub minimo para exercitar o codigo.
  globalThis.caches = { default: { match: async () => null, put: async () => {} } };
  const originalFetch = globalThis.fetch;
  let chamouTerceiro = false;
  globalThis.fetch = async (url, ...resto) => {
    chamouTerceiro = true;
    return originalFetch(url, ...resto);
  };

  const mod = await import(pathToFileURL(path.join(ROOT, 'worker', 'proxy.js')).href);
  const handler = mod.default;

  const semToken = await handler.fetch(
    new Request('https://worker.test/rendezvous?token=abc'),
    {}
  );
  check('worker sem SYNC_TOKEN: 401', semToken.status === 401);

  const semTopico = await handler.fetch(
    new Request('https://worker.test/', { headers: { accept: 'text/html' } }),
    { SYNC_TOKEN: 'x' }
  );
  check('worker sem topico: pagina offline (503)', semTopico.status === 503);
  check('worker nao chamou ntfy nem o tunel', chamouTerceiro === false);

  const health = await handler.fetch(
    new Request('https://worker.test/sync/health?token=x'),
    { SYNC_TOKEN: 'x' }
  );
  const corpo = await health.json();
  check('worker health: db desligado, tunel nulo', corpo.db === false && corpo.tunnel === null);

  globalThis.fetch = originalFetch;
}

console.log(`\n${passed} ok, ${failed} falha(s)`);
process.exit(failed ? 1 : 0);
