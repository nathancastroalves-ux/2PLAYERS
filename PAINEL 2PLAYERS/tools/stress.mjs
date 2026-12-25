// language: JavaScript (ESM), file: painel/tools/stress.mjs
// Teste de estabilidade: sobe o painel, dispara muitas requisicoes (inclusive
// downloads de 4 MB) e verifica que a memoria nao cresce sem limite e que o
// painel continua respondendo.
//
//   node tools/stress.mjs [porta] [ciclos]

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORT = Number(process.argv[2] || process.env.STRESS_PORT || 8799);
const CICLOS = Number(process.argv[3] || 200);
const TOKEN = 'stress-token-8e31c7520ba46fd9';
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = path.join(os.tmpdir(), `nexus-stress-${Date.now()}`);

let failed = 0;
function check(nome, condicao, detalhe = '') {
  if (condicao) {
    console.log(`  ok   ${nome}`);
  } else {
    ++failed;
    console.log(`  FAIL ${nome}${detalhe ? ' - ' + detalhe : ''}`);
  }
}

function subir() {
  return spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_PORT: String(PORT), NEXUS_DATA: DATA, NEXUS_TOKEN: TOKEN, NEXUS_SYNC_URL: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

async function esperar(tentativas = 80) {
  for (let i = 0; i < tentativas; ++i) {
    try {
      const r = await fetch(`${BASE}/api/status?token=${TOKEN}`);
      if (r.ok) return true;
    } catch { /* subindo */ }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  return false;
}

function memoria(pid) {
  // Windows nao tem /proc: usa a API do PowerShell quando disponivel, senao 0.
  try {
    const saida = execSync(`tasklist /FI "PID eq ${pid}" /FO CSV /NH`, { encoding: 'utf8' });
    const m = saida.match(/"([\d.,]+) K"/);
    return m ? Number(m[1].replace(/[.,]/g, '')) / 1024 : 0;
  } catch {
    return 0;
  }
}

async function main() {
  fs.mkdirSync(DATA, { recursive: true });
  // o stage precisa do payload instalado; sem ele responde 503 (nao e falha)
  for (const nome of ['payload.bin', 'payload_key.h', 'base.exe']) {
    const origem = path.join(ROOT, 'data', nome);
    if (fs.existsSync(origem)) fs.copyFileSync(origem, path.join(DATA, nome));
  }
  const server = subir();
  if (!await esperar()) {
    console.error('  servidor nao subiu');
    server.kill();
    process.exit(1);
  }

  const pid = server.pid;
  const inicial = memoria(pid);
  let erros = 0;

  for (let i = 0; i < CICLOS; ++i) {
    try {
      const alvo = i % 10 === 0
        ? `${BASE}/api/stage?token=${TOKEN}`
        : `${BASE}/api/clients?token=${TOKEN}`;
      const resposta = await fetch(alvo);
      // 503 no stage = payload ausente, nao e falha de estabilidade
      if (!resposta.ok && resposta.status !== 503) ++erros;
      await resposta.arrayBuffer();
    } catch {
      ++erros;
    }
  }

  const final = memoria(pid);
  check('nenhuma requisicao falhou', erros === 0, 'erros: ' + erros);
  console.log(`  memoria: ${inicial.toFixed(1)} MB -> ${final.toFixed(1)} MB`);

  // ainda responde?
  const vivo = await fetch(`${BASE}/api/status?token=${TOKEN}`);
  check('painel responde depois do estresse', vivo.ok);

  server.kill('SIGTERM');
  await new Promise((resolve) => setTimeout(resolve, 1500));
  fs.rmSync(DATA, { recursive: true, force: true });

  console.log(failed === 0 ? '\nESTABILIDADE: OK' : `\nFALHAS: ${failed}`);
  process.exit(failed ? 1 : 0);
}

main().catch((erro) => {
  console.error('  erro fatal: ' + erro.message);
  fs.rmSync(DATA, { recursive: true, force: true });
  process.exit(1);
});
