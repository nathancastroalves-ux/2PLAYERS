// language: JavaScript (ESM), file: tools/test-vault.mjs
// Prova do banco vivo cifrado, do escrow da chave e do restore do backup.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as atrest from './atrest.mjs';
import { DatabaseSync } from 'node:sqlite';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PORTA = Number(process.env.VAULT_PORT || 8796);
const BASE = `http://127.0.0.1:${PORTA}`;
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-vault-'));
const TOKEN = 'vault-admin-token';
let ok = 0, falhas = 0;
function check(n, c, d = '') { if (c) { ++ok; console.log(`  ok   ${n}`); } else { ++falhas; console.log(`  FAIL ${n}${d ? ' - ' + d : ''}`); } }

async function sobe(dir = DATA) {
  const f = spawn(process.execPath, [path.join(ROOT, 'server.mjs')], {
    cwd: ROOT,
    env: { ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0', NEXUS_PORT: String(PORTA), NEXUS_DATA: dir, NEXUS_TOKEN: TOKEN,
           NEXUS_VAULT: '1', NEXUS_PUBLIC_URL: '', NEXUS_SYNC_URL: '' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  f.stderr.on('data', (p) => { const t = String(p); if (/Error/.test(t)) process.stderr.write(t); });
  for (let i = 0; i < 80; ++i) { try { if ((await fetch(`${BASE}/api/status?token=${TOKEN}`)).ok) return f; } catch {} await new Promise(r => setTimeout(r, 200)); }
  throw new Error('servidor nao subiu');
}
async function para(f) {
  f.kill('SIGTERM');
  await new Promise((r) => {
    let pronto = false;
    const t = setTimeout(() => { if (!pronto) f.kill('SIGKILL'); }, 3000);
    f.on('exit', () => { pronto = true; clearTimeout(t); r(); });
    setTimeout(r, 5000);
  });
}

const s1 = await sobe();
const criado = await (await fetch(`${BASE}/api/admin/tenant?token=${TOKEN}`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ name: 'vault', days: 30 }),
})).json();
const token = criado.token || criado.tenant?.token || '';
check('assinante criado', token.length >= 32, JSON.stringify(criado).slice(0, 120));
await new Promise(r => setTimeout(r, 1200));
await para(s1);

check('nexus.db em texto NAO existe', !fs.existsSync(path.join(DATA, 'nexus.db')));
const enc = path.join(DATA, 'nexus.db.enc');
check('nexus.db.enc existe', fs.existsSync(enc));
let bruto = Buffer.alloc(0);
if (fs.existsSync(enc)) bruto = fs.readFileSync(enc);
check('arquivo comeca com 2PENC1', bruto.subarray(0, 6).toString() === '2PENC1');
check('token nao aparece no .enc', token.length > 0 && !bruto.toString('latin1').includes(token));

// backup .enc decifra para SQLite
atrest.init(DATA);
const pastaBackups = path.join(DATA, 'backups');
const encs = fs.existsSync(pastaBackups) ? fs.readdirSync(pastaBackups).filter(n => n.endsWith('.enc')) : [];
let restaurou = false;
if (encs.length) {
  const saida = path.join(DATA, 'restaurado.db');
  atrest.dec_arquivo(path.join(pastaBackups, encs[0]), saida);
  restaurou = fs.readFileSync(saida).subarray(0, 15).toString() === 'SQLite format 3';
}
check('backup .enc restaura para SQLite', restaurou, encs.join(','));

// escrow: exporta com senha, importa em outro data_dir e abre o banco la
const escrow = path.join(DATA, 'chave.escrow');
atrest.exportar_chave('senha-escrow', escrow);
check('chave exportada com senha', fs.existsSync(escrow) && fs.readFileSync(escrow, 'utf8').includes('"kdf":"scrypt"'));
check('arquivo de escrow nao contem a chave em claro', !fs.readFileSync(escrow, 'latin1').includes(token));
const DATA2 = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-vault2-'));
atrest.init(DATA2);
atrest.importar_chave(escrow, 'senha-escrow', DATA2);
fs.copyFileSync(enc, path.join(DATA2, 'nexus.db.enc'));
const s2 = await sobe(DATA2);
const lista = await fetch(`${BASE}/api/admin/tenants?token=${TOKEN}`).then(r => r.json());
const voltou = (lista.tenants || []).find(t => t.name === 'vault')?.token || '';
check('outra maquina (escrow) reabre o banco', voltou === token, voltou ? '' : 'sem token');
await para(s2);

// chave de backup e arquivo proprio (separada da chave-mestra)
const bk = path.join(DATA2, 'backup.key');
const mk = path.join(DATA2, 'atrest.key');
check('chave de backup e arquivo proprio', fs.existsSync(bk) && !fs.readFileSync(bk).equals(fs.readFileSync(mk)));

console.log(`\n${ok} ok, ${falhas} falha(s)  (data: ${DATA})`);
process.exit(falhas ? 1 : 0);
