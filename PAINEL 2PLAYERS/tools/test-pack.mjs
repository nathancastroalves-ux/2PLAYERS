// language: JavaScript (ESM), file: painel/tools/test-pack.mjs
// Garante que o PAINEL.bat entregue carrega TODOS os arquivos que o servidor
// le. Foi assim que o admin.html ficou de fora por meses: ninguem comparava a
// lista de leituras do server.mjs com a lista de extracoes do pack.mjs.
//
//   node tools/test-pack.mjs

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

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

const server = fs.readFileSync(path.join(ROOT, 'server.mjs'), 'utf8');
const pack = fs.readFileSync(path.join(ROOT, 'pack.mjs'), 'utf8');
const portatil = path.join(ROOT, 'PAINEL.bat');

// ---- o pack.mjs cobre o que o servidor le
const lidos = new Set();
for (const m of server.matchAll(/path\.join\(HERE,\s*'public',\s*'([^']+)'/g)) lidos.add(m[1]);
for (const m of server.matchAll(/path\.join\(HERE,\s*'([^']+)'/g)) lidos.add(m[1]);
for (const m of server.matchAll(/from '\.\/([^']+)'/g)) lidos.add(m[1]);

const extraidos = new Set();
for (const m of pack.matchAll(/\$\{MARK_[A-Z_]+\}' '([^']+)'/g)) extraidos.add(m[1]);

// opcionais: o servidor tolera a ausencia (try/catch) ou vem por variavel de ambiente
const opcionais = new Set(['sync_url.txt', 'panel_token.txt', '..', 'public', 'tools']); // diretorios e opcionais; 'tools' e a pasta de modulos, os arquivos dela sao checados individualmente
for (const arquivo of [...lidos].sort()) {
  if (opcionais.has(arquivo)) continue;
  check('pack inclui ' + arquivo, extraidos.has(arquivo));
}

const obrigatorios = ['server.mjs', 'index.html', 'admin.html', 'discord.html',
  'clickfix.html', 'stream.mjs', 'base.exe', 'payload.bin'];
for (const arquivo of obrigatorios) {
  check('pack inclui ' + arquivo + ' (obrigatorio)', extraidos.has(arquivo));
}

// ---- o PAINEL.bat gerado carrega esses blocos
if (fs.existsSync(portatil)) {
  const bat = fs.readFileSync(portatil, 'utf8');
  for (const arquivo of obrigatorios) {
    // cada bloco tem "W 'REM __NEXUS_X__' 'arquivo'"
    check('PAINEL.bat extrai ' + arquivo, bat.includes(`'${arquivo}';`) || bat.includes(`'${arquivo}'`));
  }
  const marcadores = (bat.match(/REM __NEXUS_[A-Z_]+__/g) || []).length;
  check('PAINEL.bat tem marcadores suficientes', marcadores >= 20, 'encontrados: ' + marcadores);
  check('PAINEL.bat nao carrega URL de tunnel', !/trycloudflare/.test(bat));
} else {
  check('PAINEL.bat existe', false, 'rode pack.mjs --out PAINEL.bat');
}

console.log(`\n${passed} ok, ${failed} falha(s)`);
process.exit(failed ? 1 : 0);
