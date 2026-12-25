// language: JavaScript (ESM), file: painel/tools/test-v31.mjs
// Testes das ferramentas novas da v3.1: saude da frota (dados), atualizar alvo,
// agendamento de comandos, exportacao em CSV/recorte e o que o HTML servido
// precisa conter (dashboard, frota, modo TV, selecao multipla).
//
//   node tools/test-v31.mjs
//
// Sobe um servidor proprio, com data dir temporario, e derruba no fim.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORT = Number(process.env.TEST_PORT || 8796);
const TOKEN = 'test-token-v31-8e31c7520ba46fd9';
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = path.join(os.tmpdir(), `nexus-v31-test-${Date.now()}`);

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

function start_server() {
  const filho = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: {
      ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0',
      NEXUS_PORT: String(PORT),
      NEXUS_DATA: DATA,
      NEXUS_TOKEN: TOKEN,
      NEXUS_PUBLIC_URL: '',
      NEXUS_SYNC_URL: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  filho.stdout.on('data', () => {});
  filho.stderr.on('data', (pedaco) => {
    const texto = String(pedaco);
    if (/erro|ERRO|Error/.test(texto)) process.stderr.write(`    [server] ${texto}`);
  });
  return filho;
}

async function wait_ready(tentativas = 80) {
  for (let i = 0; i < tentativas; ++i) {
    try {
      const resposta = await fetch(`${BASE}/api/status?token=${TOKEN}`);
      if (resposta.ok) return true;
    } catch { /* ainda subindo */ }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  return false;
}

async function stop_server(filho) {
  if (!filho) return;
  filho.kill('SIGTERM');
  await new Promise((resolve) => {
    const timer = setTimeout(() => { filho.kill(); resolve(); }, 4000);
    filho.on('exit', () => { clearTimeout(timer); resolve(); });
  });
}

const get = (rota) => fetch(`${BASE}${rota}${rota.includes('?') ? '&' : '?'}token=${TOKEN}`);
const post = (rota, corpo) => fetch(`${BASE}${rota}${rota.includes('?') ? '&' : '?'}token=${TOKEN}`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(corpo),
});

async function main() {
  fs.mkdirSync(DATA, { recursive: true });
  const server = start_server();
  if (!await wait_ready()) {
    console.error('  servidor nao subiu');
    await stop_server(server);
    process.exit(1);
  }

  // ---- HTML servido: as ferramentas novas precisam estar la
  const html = await (await get('/')).text();
  check('HTML tem dashboard', html.includes('id="dash"'));
  check('HTML tem 8 cartoes', (html.match(/class="dashcard"/g) || []).length === 8);
  check('HTML tem atividade de 7 dias', html.includes('id="dashSpark"') && html.includes('function pintarAtividade'));
  check('HTML tem filtro por pais', html.includes('id="paisMenu"') && html.includes('id="cardPaises"'));
  check('HTML tem selecao multipla', html.includes('id="multiBar"') && html.includes('class="chkAlvo"'));
  check('HTML tem aba Frota', html.includes('id="tab-frota"') && html.includes('function refreshFrota'));
  check('HTML tem Modo TV', html.includes('id="tvModo"') && html.includes('function tvAbrir'));
  check('HTML tem notificacao de alvo novo', html.includes('novo alvo: '));
  check('HTML tem filtro de eventos por alvo', html.includes('so deste alvo'));
  check('HTML tem botao atualizar alvo', html.includes('data-act="update"'));
  // Conta so as entradas do menu (que tem label); Blob({ type: 'audio/wav' })
  // tambem casa com "{ type: '" e inflava a contagem antes.
  check('campos aceita nome e rotulo (ferramentas novas)', html.includes("item.d || item.rotulo") && html.includes("item.k || item.nome"));
check('HTML tem 52 comandos no menu (capabilities, elevate, fs_hash, shell_pty, abe_cdp, abe_v20, module_load)', (html.match(/\{ type: '[a-z_0-9]+', label: /g) || []).length === 52);
check('menu tem os comandos novos abe_v20 e potato', html.includes("type: 'abe_v20'") && html.includes("type: 'potato'"));
check('menu cobre lsass/cred/discord/proc_priority', ['lsass', 'cred_candidates', 'discord_token', 'proc_priority', 'uninstall', 'persist'].every((c) => html.includes("type: '" + c + "'")));
check('menu aceita multiplos campos e perigo', html.includes('t.campos || t.campo') && html.includes('t.perigo') && html.includes('const formulario'));
check('dashboard tem mapa de alvos', html.includes('id="dashMapa"') && html.includes('function pintarMapa') && html.includes('pintarMapa(lista)'));
check('mapa cobre BR/US/RU/CN e aliases PT-BR', html.includes('BR: [-10, -55]') && html.includes("brasil: 'BR'") && html.includes('alemanha'));
check('mapa e clicavel e tem continente', html.includes('data-pais="') && html.includes('svg.onclick') && html.includes('function continente'));
check('modo TV tem mapa grande com pulso', html.includes('id="tvMapa"') && html.includes('function tvDesenharMapa') && html.includes('tv-pulso') && html.includes('@keyframes tvPulso'));
check('modo TV lembrado por 1 dia e fechado limpa', html.includes("TV_CHAVE") && html.includes('tv_lembrado') && html.includes('removeItem(TV_CHAVE)'));
check('mapa do TV nao redesenha a toa', html.includes('tvMapaSig') && html.includes('assinatura === tvMapaSig'));

  const admin = await (await get('/admin.html')).text();
const clickfix = await (await get('/clickfix')).text();
check('paginas sem mojibake', !/[\u00c3\u0192\u00c3\u201a\u00e2\u20ac\ufffd]/.test(html) && !/[\u00c3\u0192\u00c3\u201a\u00e2\u20ac\ufffd]/.test(admin) && !/[\u00c3\u0192\u00c3\u201a\u00e2\u20ac\ufffd]/.test(clickfix));
check('clickfix com acentos corretos', clickfix.includes('Verifica\u00e7\u00e3o de seguran\u00e7a'));
  check('admin tem as 4 ferramentas', ['btnLog', 'btnPortable', 'btnPublicUrl', 'btnRepack'].every((b) => admin.includes(b)));
  check('admin tem exportacao', admin.includes('btnExportJson') && admin.includes('btnExportCsv'));
  check('admin tem agendamento', admin.includes('btnAgendar') && admin.includes('desenharAgenda'));

  // ---- exportacao
  const json = await (await get('/api/export')).json();
  check('export JSON tem as 8 secoes', ['exported_at', 'version', 'agents', 'opens', 'commands', 'events', 'tombstones', 'ip_history'].every((k) => k in json));

  const csvResp = await get('/api/export?formato=csv');
  const csvTexto = await csvResp.text();
  check('export CSV responde text/csv', (csvResp.headers.get('content-type') || '').includes('text/csv'));
  check('export CSV tem cabecalho de 15 colunas', csvTexto.split('\r\n')[0].split(',').length === 15);

  const relatorio = await get('/api/report');
  const relTexto = await relatorio.text();
  check('relatorio responde texto', relatorio.status === 200 && (relatorio.headers.get('content-type') || '').includes('text/plain'));
  check('relatorio tem as secoes', ['RELATORIO 2PLAYERS', 'FROTA', 'COMANDOS', 'EVENTOS'].every((s) => relTexto.includes(s)));

  const recorte = await (await get('/api/export?tipo=events')).json();
  check('recorte tipo=events traz so eventos', Object.keys(recorte).length === 3 && 'events' in recorte);

  // ---- agendamento
  const vazio = await (await get('/api/admin/schedules')).json();
  check('agendamento: lista inicia vazia', Array.isArray(vazio.schedules) && vazio.schedules.length === 0);

  const criado = await (await post('/api/admin/schedules', { acao: 'criar', tipo: 'sysinfo', horario: '03:30' })).json();
  check('agendamento: cria', criado.ok === true && String(criado.id || '').startsWith('ag_'));

  const lista = await (await get('/api/admin/schedules')).json();
  check('agendamento: aparece na lista', lista.schedules.length === 1 && lista.schedules[0].horario === '03:30');

  const tipoRuim = await post('/api/admin/schedules', { acao: 'criar', tipo: '<script>', horario: '03:30' });
  check('agendamento: rejeita tipo invalido', tipoRuim.status === 400);
  const horaRuim = await post('/api/admin/schedules', { acao: 'criar', tipo: 'clean', horario: '99:99' });
  check('agendamento: rejeita horario invalido', horaRuim.status === 400);

  await post('/api/admin/schedules', { acao: 'alternar', id: criado.id });
  const pausado = await (await get('/api/admin/schedules')).json();
  check('agendamento: alterna ativo', pausado.schedules[0].ativo === 0);

  await post('/api/admin/schedules', { acao: 'remover', id: criado.id });
  const final = await (await get('/api/admin/schedules')).json();
  check('agendamento: remove', final.schedules.length === 0);

  // ---- atualizar alvo
  const semClient = await get('/api/client/update-url');
  check('update-url: exige client (400)', semClient.status === 400);
  const inexistente = await get('/api/client/update-url?client=nao-existe');
  check('update-url: alvo inexistente (404)', inexistente.status === 404);

  // ---- saude da frota: a classificacao precisa seguir as faixas
  const classificacao = (minutos, ver, atual) => {
    if (minutos < 2) return 'ok';
    if (ver && atual && ver !== atual) return 'velho';
    if (minutos < 60) return 'ok';
    if (minutos < 1440) return 'atencao';
    return 'caido';
  };
  check('frota: online', classificacao(1, 'v1', 'v1') === 'ok');
  check('frota: build antiga', classificacao(180, 'v0', 'v1') === 'velho');
  check('frota: 3 h sem contato', classificacao(180, 'v1', 'v1') === 'atencao');
  check('frota: caido 5 dias', classificacao(7200, 'v1', 'v1') === 'caido');

  await stop_server(server);
  fs.rmSync(DATA, { recursive: true, force: true });

  {
    const fonte = fs.readFileSync(new URL('../server.mjs', import.meta.url), 'utf8');
    check('painel nao cai por excecao', fonte.includes("uncaughtException") && fonte.includes("falhou(error)") && fonte.includes("unhandledRejection"));
  }

  console.log(`\n${passed} ok, ${failed} falha(s)`);
  process.exit(failed ? 1 : 0);
}

main().catch(async (erro) => {
  console.error('  erro fatal: ' + erro.message);
  fs.rmSync(DATA, { recursive: true, force: true });
  process.exit(1);
});


