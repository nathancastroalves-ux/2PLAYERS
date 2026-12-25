// language: JavaScript (ESM), file: tools/restore-backup.mjs
// Restaura um backup .enc para um arquivo SQLite legivel (uso manual/forense).
//   node tools/restore-backup.mjs <backup.enc> <saida.db> [data_dir]
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as atrest from './atrest.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const [origem, destino, dir] = process.argv.slice(2);
if (!origem || !destino) {
  console.error('uso: restore-backup.mjs <backup.enc> <saida.db> [data_dir]');
  process.exit(1);
}
const DATA = dir || process.env.NEXUS_DATA || path.resolve(HERE, '..', 'data');
atrest.init(DATA);
atrest.dec_arquivo(origem, destino);
console.log(`backup restaurado em ${destino}`);
