// language: JavaScript (ESM), file: tools/audit-ui.mjs
// Auditoria de contrato: todo comando que a interface chama tem que existir no
// agente. Pega botao orfao antes do cliente (foi assim que o file_list preso na
// caixa passou despercebido por 40 rodadas).
//
//   node tools/audit-ui.mjs [--strict]
import fs from 'node:fs';
import path from 'node:path';

const raiz = path.resolve(process.argv[2] || '.');
const agente_cpp = path.join(raiz, '..', 'SOURCE 2PLAYERS', 'remote_agent.cpp');
const ui = path.join(raiz, 'public', 'index.html');

function ler(caminho) { return fs.readFileSync(caminho, 'utf8'); }

const fonte_ui = ler(ui);
const fonte_agente = ler(agente_cpp);

const diretos = [...fonte_ui.matchAll(/run\('([a-z_0-9]+)'/g)].map((m) => m[1]);
const do_menu = [...fonte_ui.matchAll(/\{ type: '([a-z_0-9]+)'/g)].map((m) => m[1]);
const usados = [...new Set([...diretos, ...do_menu])].sort();
const do_agente = [...new Set([...fonte_agente.matchAll(/type == "([a-z_0-9]+)"/g)].map((m) => m[1]))].sort();

const faltando = usados.filter((tipo) => !do_agente.includes(tipo));
const sem_botao = do_agente.filter((tipo) => !usados.includes(tipo));

console.log('comandos chamados pela UI : ' + usados.length);
console.log('comandos no agente        : ' + do_agente.length);
console.log('UI sem implementacao      : ' + faltando.length);
if (faltando.length) for (const tipo of faltando) console.log('   FALTA no agente: ' + tipo);
console.log('agente sem botao na UI    : ' + sem_botao.length);
if (process.argv.includes('--lista')) for (const tipo of sem_botao) console.log('   sem botao: ' + tipo);

if (faltando.length) {
  console.log('\nRESULTADO: FALHA (botao apontando para comando inexistente)');
  process.exit(1);
}
console.log('\nRESULTADO: OK (todo comando da UI existe no agente)');
