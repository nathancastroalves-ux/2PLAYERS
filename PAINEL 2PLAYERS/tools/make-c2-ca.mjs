// language: JavaScript (ESM), file: tools/make-c2-ca.mjs
// Gera a CA de cliente do C2 (data/c2-ca.crt + data/c2-ca.key). O servidor usa
// essa CA para assinar o certificado mTLS de cada login; o Caddy precisa
// confiar nela no client_auth da porta 8443.
//
//   node tools/make-c2-ca.mjs [--force]
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const DATA = path.join(ROOT, 'data');
const CERT = path.join(DATA, 'c2-ca.crt');
const KEY = path.join(DATA, 'c2-ca.key');
const FORCE = process.argv.includes('--force');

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

if (fs.existsSync(CERT) || fs.existsSync(KEY)) {
  if (!FORCE) {
    console.error('CA ja existe em data/c2-ca.crt|key. Use --force para substituir (os logins antigos perdem validade).');
    process.exit(2);
  }
}
fs.mkdirSync(DATA, { recursive: true });
const result = spawnSync(openssl_bin(), [
  'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', KEY, '-out', CERT, '-days', '3650', '-sha256',
  '-subj', '/CN=2PLAYERS Client CA',
], { stdio: 'inherit' });
if (result.error) {
  console.error('openssl nao encontrado: ' + result.error.message);
  process.exit(1);
}
if (result.status !== 0) process.exit(result.status || 1);
try { fs.chmodSync(KEY, 0o600); } catch { /* Windows */ }

const pem = fs.readFileSync(CERT, 'utf8');
const fingerprint = new crypto.X509Certificate(pem).fingerprint256;
fs.appendFileSync(path.join(DATA, 'c2-ca.info.txt'),
  `CA gerada em ${new Date().toISOString()}\n${fingerprint}\n`);
console.log('CA criada:\n  ' + CERT + '\n  ' + KEY + '\n  SHA-256 ' + fingerprint);
console.log('Aponte o client_auth do Caddy 8443 para data/c2-ca.crt e reinicie o painel.');
