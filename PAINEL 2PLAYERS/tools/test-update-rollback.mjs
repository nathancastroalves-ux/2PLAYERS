// language: JavaScript (ESM), file: painel/tools/test-update-rollback.mjs
// Prova o update A/B usando o NOSSO binario como aplicador (--apply-update) e
// arquivos temporarios como alvo/build nova. Nada do agente e instalado.
//
//   node tools/test-update-rollback.mjs "..\SOURCE 2PLAYERS\FINALIZAD0.exe"
//
// Caso 1 (falha): a build nova nunca escreve o ACK -> o alvo volta ao binario
//                 anterior (hash identico) e o .old some.
// Caso 2 (sucesso): o ACK aparece -> o alvo fica com a build nova.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SYS = path.join(process.env.WINDIR || 'C:\\Windows', 'System32');
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), '2p-upd-'));
const APPLICATOR = path.resolve(process.argv[2] ||
  path.join(HERE, '..', '..', 'SOURCE 2PLAYERS', 'FINALIZAD0.exe'));

let ok = 0;
let falhou = 0;
function check(nome, cond, detalhe = '') {
  if (cond) { ok += 1; console.log(`  ok   ${nome}${detalhe ? '  (' + detalhe + ')' : ''}`); }
  else { falhou += 1; console.log(`  FAIL ${nome}${detalhe ? '  (' + detalhe + ')' : ''}`); }
}
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const hash = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

async function aplicar(target, next, ack) {
  const filho = spawn(APPLICATOR, ['--apply-update'], {
    env: {
      ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0',
      GRABBER_UPDATE_TARGET: target,
      GRABBER_UPDATE_NEXT: next,
      GRABBER_UPDATE_ACK: ack,
    },
    stdio: 'ignore',
    windowsHide: true,
  });
  const inicio = Date.now();
  await new Promise((resolve) => filho.on('exit', resolve));
  return Date.now() - inicio;
}

async function main() {
  if (!fs.existsSync(APPLICATOR)) throw new Error('aplicador ausente: ' + APPLICATOR);
  // Stand-ins proprios (nao copias do System32): com ASR C003 em Block, copia
  // de binario do sistema no Temp e bloqueada e o teste falhava por EPERM antes
  // de exercitar o update. Estes dois sao PE proprios, sem efeito colateral.
  const alvoOriginal = path.resolve(HERE, '..', '..', '2p_taskname.exe');
  const buildRuim = path.resolve(HERE, '..', '..', 'tools', 'asr_unsigned.exe');
  const buildBoa = path.join(DIR, 'boa.exe');
  for (const origem of [alvoOriginal, buildRuim]) {
    if (!fs.existsSync(origem)) throw new Error('faltou binario de teste: ' + origem);
  }
  // build "boa": o mesmo PE com 4 bytes de overlay -> hash diferente e roda igual
  fs.writeFileSync(buildBoa, Buffer.concat([fs.readFileSync(alvoOriginal), Buffer.from('2PBO')]));

  console.log('\n[falha: build nova nao confirma heartbeat -> reverte]');
  const target = path.join(DIR, 'target1.exe');
  const next = path.join(DIR, 'next.exe');
  const ack = path.join(DIR, 'ack');
  fs.copyFileSync(alvoOriginal, target);
  fs.copyFileSync(buildRuim, next);
  const original = hash(target);
  const ms = await aplicar(target, next, ack);
  check('alvo voltou ao binario anterior', hash(target) === original, `${Math.round(ms / 1000)} s`);
  check('backup .old removido', !fs.existsSync(target + '.old'));

  console.log('\n[sucesso: ACK chega -> fica a build nova]');
  const target2 = path.join(DIR, 'target2.exe');
  const next2 = path.join(DIR, 'next2.exe');
  const ack2 = path.join(DIR, 'ack2');
  fs.copyFileSync(alvoOriginal, target2);
  fs.copyFileSync(buildBoa, next2);
  const antes = hash(target2);
  const novo = hash(next2);
  const promessa = aplicar(target2, next2, ack2);
  await esperar(6000);
  fs.writeFileSync(ack2, '1');
  const ms2 = await promessa;
  check('alvo trocado para a build nova', hash(target2) === novo, `${Math.round(ms2 / 1000)} s`);
  check('hash mudou em relacao ao anterior', hash(target2) !== antes);
  check('backup .old removido no sucesso', !fs.existsSync(target2 + '.old'));

  console.log('\n[guardas]');
  const antesGuarda = hash(target2);
  const ms3 = await aplicar(target2, path.join(DIR, 'inexistente.exe'), ack2);
  check('sem build nova: nao troca', hash(target2) === antesGuarda && ms3 < 10000, `${Math.round(ms3 / 1000)} s`);
}

try {
  await main();
} finally {
  try { fs.rmSync(DIR, { recursive: true, force: true }); } catch { /* preso */ }
}
console.log(`\n${ok} ok, ${falhou} falha(s)`);
process.exit(falhou ? 1 : 0);

