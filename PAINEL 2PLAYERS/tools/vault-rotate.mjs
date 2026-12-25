// language: JavaScript (ESM), file: tools/vault-rotate.mjs
// Rotaciona a chave-mestra do vault: re-cifra o banco (arquivo + campos
// sensiveis), os backups legados e mantem a chave de backup separada.
//   node tools/vault-rotate.mjs [data_dir]
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import * as atrest from './atrest.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DATA = process.argv[2] || process.env.NEXUS_DATA || path.resolve(HERE, '..', 'data');
atrest.init(DATA);

const enc = path.join(DATA, 'nexus.db.enc');
if (!fs.existsSync(enc)) {
  console.error('nexus.db.enc ausente');
  process.exit(1);
}
const antiga = atrest.chave_mestra();
const bancoBuf = atrest.dec_buffer(fs.readFileSync(enc));
const pasta = path.join(DATA, 'backups');
const nomes = fs.existsSync(pasta) ? fs.readdirSync(pasta).filter((n) => n.endsWith('.enc')) : [];
const backups = nomes.map((n) => {
  const p = path.join(pasta, n);
  const st = fs.statSync(p);
  return {
    nome: n,
    claro: atrest.decifrar_backup_buffer(fs.readFileSync(p)),
    atime: st.atime,
    mtime: st.mtime,
  };
});

function abrir(buf) {
  const db = new DatabaseSync(':memory:');
  db.deserialize(buf);
  return db;
}
function rotacionar_campos(db, de, para) {
  for (const t of db.prepare('SELECT id, token FROM tenants').all()) {
    const claro = atrest.dec_com(de, t.token);
    if (String(claro).startsWith('enc:v1:')) throw new Error(`token nao decifrou (${t.id})`);
    db.prepare('UPDATE tenants SET token = ? WHERE id = ?')
      .run(atrest.enc_lookup_com(para, claro), t.id);
  }
  for (const i of db.prepare('SELECT id, secret FROM implants').all()) {
    db.prepare('UPDATE implants SET secret = ? WHERE id = ?')
      .run(atrest.enc_com(para, atrest.dec_com(de, i.secret)), i.id);
  }
  for (const u of db.prepare('SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL').all()) {
    db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?')
      .run(atrest.enc_com(para, atrest.dec_com(de, u.totp_secret)), u.id);
  }
  for (const d of db.prepare('SELECT agent_id, token FROM discord_tokens').all()) {
    db.prepare('UPDATE discord_tokens SET token = ? WHERE agent_id = ?')
      .run(atrest.enc_com(para, atrest.dec_com(de, d.token)), d.agent_id);
  }
}

const bancoDb = abrir(bancoBuf);
const backupsDb = backups.map((b) => ({ nome: b.nome, db: abrir(b.claro), atime: b.atime, mtime: b.mtime }));
const nova = atrest.nova_chave(DATA);
rotacionar_campos(bancoDb, antiga, nova);

const tmpDir = path.join(DATA, `.rot-${process.pid}`);
fs.mkdirSync(tmpDir, { recursive: true });
const tmpPlain = path.join(tmpDir, 'db.plain');
fs.writeFileSync(tmpPlain, Buffer.from(bancoDb.serialize()));
const tmpEnc = enc + '.rot';
atrest.enc_arquivo_mestre(tmpPlain, tmpEnc);
fs.renameSync(tmpEnc, enc);

for (const b of backupsDb) {
  rotacionar_campos(b.db, antiga, nova);
  const p = path.join(tmpDir, 'b.plain');
  fs.writeFileSync(p, Buffer.from(b.db.serialize()));
  const destino = path.join(pasta, b.nome);
  const t = destino + '.rot';
  atrest.enc_arquivo(p, t);
  fs.renameSync(t, destino);
  // Re-cifrar nao pode mudar a ordem de "backup mais novo": o restore escolhe
  // por mtime. Preserva o timestamp original de cada backup.
  try { fs.utimesSync(destino, b.atime, b.mtime); } catch { /* mantem */ }
}
fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(`chave rotacionada; ${backups.length} backup(s) re-cifrado(s)`);
