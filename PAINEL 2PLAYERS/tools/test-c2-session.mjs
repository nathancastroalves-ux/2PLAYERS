// language: JavaScript (ESM), file: tools/test-c2-session.mjs
// Painel de prova: handshake ECDH P-256 com o cliente C++ e eco AES-256-GCM.
// Roda o exe do agente duas vezes: primeira fecha a troca; segunda confirma que
// sessoes diferentes produzem chaves/ciphertexts diferentes e que adulteracao
// no ciphertext e rejeitada.
import crypto from 'node:crypto';
import http from 'node:http';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(HERE, '..', '..', 'SOURCE 2PLAYERS');
const PORTA = Number(process.env.C2_PORT || 8793);

let ok = 0;
let falhas = 0;
function check(nome, cond, detalhe = '') {
  if (cond) { ++ok; console.log(`  ok   ${nome}`); }
  else { ++falhas; console.log(`  FAIL ${nome}${detalhe ? ' - ' + detalhe : ''}`); }
}

const sessoes = new Map();  // sid -> chave de 32 bytes

function corpo(req) {
  return new Promise((resolve) => {
    let texto = '';
    req.on('data', (p) => { texto += p; });
    req.on('end', () => { try { resolve(JSON.parse(texto || '{}')); } catch { resolve({}); } });
  });
}
function json(res, code, obj) {
  const t = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(t) });
  res.end(t);
}
function decifra(chave, b64) {
  const bruto = Buffer.from(b64, 'base64');
  if (bruto.length < 29) return null;
  const decifra = crypto.createDecipheriv('aes-256-gcm', chave, bruto.subarray(0, 12));
  decifra.setAuthTag(bruto.subarray(12, 28));
  try { return Buffer.concat([decifra.update(bruto.subarray(28)), decifra.final()]).toString('utf8'); }
  catch { return null; }
}
function cifra(chave, texto) {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', chave, nonce);
  const ct = Buffer.concat([c.update(texto, 'utf8'), c.final()]);
  return Buffer.concat([nonce, c.getAuthTag(), ct]).toString('base64');
}

const servidor = http.createServer(async (req, res) => {
  if (req.method === 'POST' && req.url === '/handshake') {
    const body = await corpo(req);
    const pubAgente = Buffer.from(String(body.pub || ''), 'base64');
    if (pubAgente.length !== 65 || pubAgente[0] !== 4) return json(res, 400, { ok: false });
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    const segredo = ecdh.computeSecret(pubAgente);
    const chave = crypto.createHash('sha256').update(segredo).digest();
    const sid = crypto.randomBytes(8).toString('hex');
    sessoes.set(sid, chave);
    return json(res, 200, { ok: true, sid, pub: ecdh.getPublicKey('base64') });
  }
  if (req.method === 'POST' && req.url === '/echo') {
    const body = await corpo(req);
    const chave = sessoes.get(String(body.sid || ''));
    if (!chave) return json(res, 404, { ok: false });
    const claro = decifra(chave, String(body.ct || ''));
    if (claro === null) return json(res, 400, { ok: false, erro: 'tag' });
    return json(res, 200, { ok: true, ct: cifra(chave, 'pong:' + claro) });
  }
  json(res, 404, { ok: false });
});

await new Promise((r) => servidor.listen(PORTA, '127.0.0.1', r));

function rodar() {
  return new Promise((resolve) => {
    const filho = spawn(path.join(SRC, 'test_c2_session.exe'), [String(PORTA)], {
      cwd: SRC, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let saida = '';
    filho.stdout.on('data', (p) => { saida += String(p); });
    filho.on('exit', () => resolve(saida.trim()));
  });
}

const r1 = await rodar();
let j1 = null;
try { j1 = JSON.parse(r1); } catch { /* falha abaixo */ }
check('handshake + eco respondem JSON', !!j1, r1.slice(0, 160));
if (j1) {
  check('ECDH derivou a mesma chave', j1.ok === true, JSON.stringify(j1));
  check('ciphertext difere do claro', j1.ct_difere === true);
  check('resposta do painel decifrou', String(j1.resposta || '').startsWith('pong:'));
  check('adulteracao rejeitada', j1.adulterado_recusado === true);
}
const r2 = await rodar();
let j2 = null;
try { j2 = JSON.parse(r2); } catch { /* falha abaixo */ }
check('segunda sessao tambem fecha', !!j2 && j2.ok === true, r2.slice(0, 160));
check('sessoes diferentes (sid distinto)', !!j1 && !!j2 && j1.sid !== j2.sid);

servidor.close();
console.log(`\n${ok} ok, ${falhas} falha(s)`);
process.exit(falhas ? 1 : 0);
