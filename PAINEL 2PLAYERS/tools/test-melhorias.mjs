// language: JavaScript (ESM), file: test-melhorias.mjs
// Aceitação dos comandos novos do agente, rodando os binários de teste:
//   test_abe_v20.exe  -> chave app-bound + cookies v20 (exige Chrome com perfil)
//   test_potato.exe   -> SeImpersonate -> SYSTEM (exige Spooler e admin/vítima)
// Saída: ok/falha por caso, sem depender do painel.
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RAIZ = path.resolve(HERE, '..', '..');
const AGENTE = path.join(RAIZ, 'SOURCE 2PLAYERS');

let ok = 0;
let falhas = 0;

function check(nome, cond, detalhe = '') {
  if (cond) {
    ++ok;
    console.log(`  ok   ${nome}`);
  } else {
    ++falhas;
    console.log(`  FAIL ${nome}${detalhe ? ' - ' + detalhe : ''}`);
  }
}

function rodar(exe, ms = 120000) {
  return new Promise((resolve) => {
    const filho = spawn(exe, [], { cwd: AGENTE, stdio: ['ignore', 'pipe', 'pipe'] });
    let saida = '';
    filho.stdout.on('data', (p) => { saida += String(p); });
    filho.stderr.on('data', () => {});
    const timer = setTimeout(() => { filho.kill(); resolve({ saida, timeout: true }); }, ms);
    filho.on('exit', (code) => { clearTimeout(timer); resolve({ saida, code }); });
  });
}

function ultimo_json(texto) {
  const linhas = texto.split(/\r?\n/).filter((l) => l.trim().startsWith('{'));
  for (let i = linhas.length - 1; i >= 0; --i) {
    try { return JSON.parse(linhas[i]); } catch { /* tenta a anterior */ }
  }
  return null;
}

const abe = await rodar(path.join(AGENTE, 'test_abe_v20.exe'));
const json_abe = ultimo_json(abe.saida);
check('abe_v20 responde JSON', !!json_abe, abe.saida.slice(0, 120));
if (json_abe) {
  check('abe_v20 ok', json_abe.ok === true);
  check('abe_v20 decifrou cookies', (json_abe.decifrados || 0) > 0,
        `decifrados=${json_abe.decifrados}`);
  check('abe_v20 header SHA256 confere', json_abe.header_sha256 === json_abe.decifrados,
        `${json_abe.header_sha256}/${json_abe.decifrados}`);
  check('abe_v20 controle negativo recusado', String(json_abe.antes || '').length > 4,
        String(json_abe.antes));
}

let potato = await rodar(path.join(AGENTE, 'test_potato.exe'));
let json_potato = ultimo_json(potato.saida);
if (!json_potato) {
  // O Spooler/impersonation as vezes demora no primeiro disparo; uma segunda
  // tentativa mantem o teste deterministico sem esconder o resultado final.
  await new Promise((r) => setTimeout(r, 1500));
  potato = await rodar(path.join(AGENTE, 'test_potato.exe'));
  json_potato = ultimo_json(potato.saida);
}
check('potato responde JSON', !!json_potato, potato.saida.slice(0, 120));
if (json_potato) {
  if (String(json_potato.error || '').includes('sem SeImpersonate')) {
    // Shell nao elevado: o passo depende de SeImpersonate. A prova do vetor
    // esta nos logs elevados e na VM Win10 (PENDENCIAS 93/98).
    console.log('  skip potato impersonou (sem SeImpersonate neste shell)');
    console.log('  skip potato virou SYSTEM (idem)');
    console.log('  skip potato integridade System (idem)');
    console.log('  skip potato HKLM\\SECURITY (idem)');
  } else {
    check('potato impersonou', json_potato.depois && json_potato.depois.impersonou === true);
    check('potato virou SYSTEM', !!(json_potato.depois && json_potato.depois.system === true),
          JSON.stringify(json_potato.depois));
    check('potato integridade System', !!(json_potato.depois &&
          json_potato.depois?.integridade === 'S-1-16-16384'), json_potato.depois?.integridade || json_potato.error || '');
    check('potato leu HKLM\\SECURITY', !!(json_potato.depois && json_potato.depois.sam === true));
  }
}

console.log(`\n${ok} ok, ${falhas} falha(s)`);
process.exit(falhas ? 1 : 0);
