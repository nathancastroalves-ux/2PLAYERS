// language: JavaScript (ESM), file: tools/vault-key.mjs
// Escrow da chave-mestra do painel: exporta embrulhada com senha (scrypt) para
// backup, ou importa de volta para o DPAPI do usuario local.
//   node tools/vault-key.mjs export <senha> <arquivo> [data_dir]
//   node tools/vault-key.mjs import <senha> <arquivo> [data_dir]
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as atrest from './atrest.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const [acao, senha, arquivo, dir] = process.argv.slice(2);
const DATA = dir || process.env.NEXUS_DATA || path.resolve(HERE, '..', 'data');
if (!acao || !senha || !arquivo) {
  console.error('uso: vault-key.mjs export|import <senha> <arquivo> [data_dir]');
  process.exit(1);
}
atrest.init(DATA);
if (acao === 'export') {
  atrest.exportar_chave(senha, arquivo);
  console.log(`chave exportada para ${arquivo}`);
} else if (acao === 'import') {
  atrest.importar_chave(arquivo, senha, DATA);
  console.log(`chave importada para ${DATA}`);
} else {
  console.error('acao desconhecida');
  process.exit(1);
}
