// language: JavaScript (ESM), file: painel/tools/purge-residue.mjs
// Limpeza manual de residuos no banco cifrado (nexus.db.enc). Rode com o
// servico parado; o modo padrao e somente leitura. Sem --apply nada e gravado.
//
//   node tools/purge-residue.mjs --data /opt/2players/data --tenant t_xxx
//   node tools/purge-residue.mjs --data /opt/2players/data --orphans
//   node tools/purge-residue.mjs --data /opt/2players/data --command <id>
//   node tools/purge-residue.mjs --data /opt/2players/data --agent <id> \
//        --baseline /root/2players-backup/pre-e2e/nexus.db.enc --apply
//
// --orphans remove linhas de tenant que nao existe mais (implants, agents,
// users, sessoes, invites, schedules, audit e as linhas ligadas aos agentes).
// --tenant <id> faz o mesmo para um tenant especifico, sem apagar a linha do
// tenant. --command apaga um comando isolado. --agent + --baseline restaura
// last_seen/beat_count do agente a partir de um backup .enc.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import * as atrest from './atrest.mjs';
import * as vault from './vault.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
function arg(name, fallback = '') {
  const i = args.indexOf('--' + name);
  return i >= 0 ? String(args[i + 1] ?? '') : fallback;
}
const APPLY = args.includes('--apply');
const ORPHANS = args.includes('--orphans');
const DATA = path.resolve(arg('data', path.resolve(HERE, '..', 'data')));
const TENANT = arg('tenant');
const COMMAND = arg('command');
const EVENT = arg('event');
const AGENT = arg('agent');
const BASELINE = arg('baseline');

function open_enc(file) {
  const old_data = process.env.NEXUS_DATA;
  process.env.NEXUS_DATA = DATA;
  atrest.init(DATA);
  const { db } = vault.abrir(DATA);
  if (old_data === undefined) delete process.env.NEXUS_DATA;
  else process.env.NEXUS_DATA = old_data;
  return db;
}

const db = open_enc(DATA);
const q = (sql, ...p) => db.prepare(sql).all(...p);
const run = (sql, ...p) => db.prepare(sql).run(...p);

const tenantRows = q('SELECT id, name FROM tenants');
const tenantIds = new Set(tenantRows.map((row) => String(row.id)));
const agentRows = q('SELECT id, tenant_id, last_seen, beat_count FROM agents');
const agentIds = new Set(agentRows.map((row) => String(row.id)));

// Tenants alvo: os pedidos explicitamente mais os orfaos encontrados nas
// tabelas com tenant_id.
const tabelasTenant = ['implants', 'agents', 'users', 'auth_sessions', 'invites', 'schedules', 'audit'];
const orfaos = new Set();
for (const tabela of tabelasTenant) {
  for (const row of q(`SELECT DISTINCT tenant_id FROM ${tabela} WHERE tenant_id IS NOT NULL`)) {
    const id = String(row.tenant_id);
    // 'master' e o escopo dos logins root do banco: nao e tenant e nao e orfao.
    if (id && id !== 'master' && !tenantIds.has(id)) orfaos.add(id);
  }
}
const alvos = new Set();
if (TENANT) alvos.add(TENANT);
if (ORPHANS) for (const id of orfaos) alvos.add(id);

const placar = {
  modo: APPLY ? 'apply' : 'somente-leitura',
  data: DATA,
  tenants: tenantRows.length,
  alvos: [...alvos],
  orfaos: [...orfaos],
  agentes: agentRows.length,
  implants: q('SELECT COUNT(*) AS n FROM implants')[0].n,
  commands: q('SELECT COUNT(*) AS n FROM commands')[0].n,
  audit: q('SELECT COUNT(*) AS n FROM audit')[0].n,
  events: q('SELECT COUNT(*) AS n FROM events')[0].n,
};
console.log(JSON.stringify(placar, null, 2));

for (const t of alvos) {
  const agents = q('SELECT id FROM agents WHERE tenant_id = ?', t).map((row) => String(row.id));
  const conta = {};
  conta.agents = agents.length;
  for (const tabela of ['implants', 'users', 'auth_sessions', 'invites', 'schedules', 'audit']) {
    conta[tabela] = q(`SELECT COUNT(*) AS n FROM ${tabela} WHERE tenant_id = ?`, t)[0].n;
  }
  for (const id of agents) {
    for (const tabela of ['commands', 'frames', 'tpm_identities', 'opens', 'ip_history', 'discord_tokens', 'events']) {
      conta[tabela] = (conta[tabela] || 0) + q(`SELECT COUNT(*) AS n FROM ${tabela} WHERE agent_id = ?`, id)[0].n;
    }
  }
  console.log(`tenant ${t}:`, JSON.stringify(conta));
}

if (COMMAND) {
  const row = q('SELECT id, agent_id, type, created_at, delivered_at, result_at FROM commands WHERE id = ?', COMMAND)[0];
  console.log('command:', row || 'nao encontrado');
}
if (EVENT) {
  const row = q('SELECT id, kind, agent_id, detail, created_at FROM events WHERE id = ?', EVENT)[0];
  console.log('event:', row || 'nao encontrado');
}
let baselineAgent = null;
if (AGENT) {
  const now = q('SELECT id, tenant_id, name, last_seen, beat_count FROM agents WHERE id = ?', AGENT)[0];
  console.log('agent atual:', now || 'nao encontrado');
  if (BASELINE) {
    atrest.init(DATA);
    const baseRaw = fs.readFileSync(BASELINE);
    const baseDb = new DatabaseSync(':memory:');
    baseDb.deserialize(atrest.dec_buffer(baseRaw));
    baselineAgent = baseDb.prepare('SELECT id, tenant_id, name, last_seen, beat_count FROM agents WHERE id = ?').get(AGENT) || null;
    console.log('agent baseline:', baselineAgent || 'nao encontrado');
    baseDb.close();
  }
}

if (!APPLY) {
  console.log('dry-run: nada foi gravado. repita com --apply para executar.');
  process.exit(0);
}

const agora = Date.now();
db.exec('BEGIN IMMEDIATE');
try {
  for (const t of alvos) {
    const agents = q('SELECT id FROM agents WHERE tenant_id = ?', t).map((row) => String(row.id));
    const marks = agents.map(() => '?').join(',');
    for (const id of agents) {
      run(`INSERT INTO tombstones (id, deleted_at, reason, tenant_id) VALUES (?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET deleted_at = excluded.deleted_at,
             reason = excluded.reason, tenant_id = COALESCE(excluded.tenant_id, tombstones.tenant_id)`,
          id, agora, 'limpeza_residuo', t);
    }
    if (agents.length) {
      for (const tabela of ['commands', 'frames', 'tpm_identities', 'opens', 'ip_history', 'discord_tokens', 'events']) {
        run(`DELETE FROM ${tabela} WHERE agent_id IN (${marks})`, ...agents);
      }
    }
    run('DELETE FROM agents WHERE tenant_id = ?', t);
    for (const tabela of ['implants', 'users', 'auth_sessions', 'invites', 'schedules', 'audit']) {
      run(`DELETE FROM ${tabela} WHERE tenant_id = ?`, t);
    }
  }
  if (COMMAND) run('DELETE FROM commands WHERE id = ?', COMMAND);
  if (EVENT) run('DELETE FROM events WHERE id = ?', EVENT);
  if (AGENT && baselineAgent) {
    run('UPDATE agents SET last_seen = ?, beat_count = ? WHERE id = ?',
        Number(baselineAgent.last_seen), Number(baselineAgent.beat_count), AGENT);
  }
  run('INSERT INTO audit (tenant_id, user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      null, 'console', 'limpeza_residuo',
      JSON.stringify({ alvos: [...alvos], command: COMMAND || '', event: EVENT || '', agent: AGENT || '' }),
      'local', Date.now());
  db.exec('COMMIT');
} catch (error) {
  try { db.exec('ROLLBACK'); } catch { /* ignora */ }
  console.error('rollback:', error && error.message ? error.message : error);
  process.exit(1);
}
vault.gravar(db, DATA);
console.log('gravado:', path.join(DATA, 'nexus.db.enc'));
