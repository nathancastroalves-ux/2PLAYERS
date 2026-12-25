// language: JavaScript (ESM), file: tools/vault.mjs
// Banco vivo cifrado em repouso: o SQLite roda em :memory: e o unico arquivo em
// disco e data/nexus.db.enc (AES-256-GCM da chave DPAPI do atrest). Migra o
// nexus.db legado no primeiro boot e grava por serialize().
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import * as atrest from './atrest.mjs';

export function abrir(data_dir) {
  const enc = path.join(data_dir, 'nexus.db.enc');
  const plain = path.join(data_dir, 'nexus.db');
  if (fs.existsSync(enc)) {
    // nexus.db em texto ao lado do .enc e resto de versao antiga ou arquivo
    // plantado/corrompido: guarda em backups em vez de ignorar calado
    if (fs.existsSync(plain)) {
      const destino = path.join(data_dir, 'backups', 'corrompido-' + Date.now() + '.db');
      try {
        fs.mkdirSync(path.dirname(destino), { recursive: true });
        fs.renameSync(plain, destino);
        for (const sufixo of ['-wal', '-shm']) fs.rmSync(plain + sufixo, { force: true });
      } catch { /* sem arquivo */ }
    }
    const buffer = atrest.dec_buffer(fs.readFileSync(enc));
    const db = new DatabaseSync(':memory:');
    db.deserialize(buffer);
    return { db, origem: 'enc' };
  }
  if (fs.existsSync(plain)) {
    let origem = null;
    try {
      origem = new DatabaseSync(plain);
      const buffer = origem.serialize();
      origem.close();
      origem = null;
      gravar_buffer(buffer, enc);
      fs.rmSync(plain, { force: true });
      for (const sufixo of ['-wal', '-shm']) fs.rmSync(plain + sufixo, { force: true });
      const db = new DatabaseSync(':memory:');
      db.deserialize(buffer);
      return { db, origem: 'migrado' };
    } catch {
      try { if (origem) origem.close(); } catch { /* ja caiu */ }
      // banco legado ilegivel: guarda em backups/corrompido-*.db e comeca novo
      const destino = path.join(data_dir, 'backups', 'corrompido-' + Date.now() + '.db');
      try {
        fs.mkdirSync(path.dirname(destino), { recursive: true });
        fs.renameSync(plain, destino);
        for (const sufixo of ['-wal', '-shm']) fs.rmSync(plain + sufixo, { force: true });
      } catch { /* sem arquivo */ }
      return { db: new DatabaseSync(':memory:'), origem: 'novo' };
    }
  }
  return { db: new DatabaseSync(':memory:'), origem: 'novo' };
}

function gravar_buffer(buffer, destino) {
  const temp = destino + `.tmp-${process.pid}`;
  fs.writeFileSync(temp, buffer);
  atrest.enc_arquivo(temp, destino);
  fs.rmSync(temp, { force: true });
}

function fsync_file(caminho) {
  const fd = fs.openSync(caminho, 'r+');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

export function gravar(db, data_dir) {
  const enc = path.join(data_dir, 'nexus.db.enc');
  const plain = enc + '.plain-' + process.pid;
  fs.writeFileSync(plain, Buffer.from(db.serialize()));
  const tmp = enc + '.tmp-' + process.pid;
  atrest.enc_arquivo_mestre(plain, tmp);
  fs.rmSync(plain, { force: true });
  fsync_file(tmp);
  fs.renameSync(tmp, enc);  // troca atomica
  return enc;
}

export function assinatura(data_dir) {
  try {
    const stat = fs.statSync(path.join(data_dir, 'nexus.db.enc'));
    return `vault:${stat.size}:${Math.round(stat.mtimeMs)}`;
  } catch {
    return 'vault:0:0';
  }
}
