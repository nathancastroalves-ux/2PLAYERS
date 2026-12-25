// language: JavaScript (CommonJS)
// Assina o atestado do painel (app.asar|guard|main) com a chave Ed25519
// privada. O servidor aceita data/panel-attest.txt (chave legada) e
// data/panel-attest-next.txt (esta chave).
//
// Uso: node sign-attest.cjs [chave.pem] [saida.txt]
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const root = __dirname;
const keyPath = process.argv[2] || path.join(root, 'attest-panel.key');
const outPath = process.argv[3] || path.join(root, 'dist', 'panel-attest-next.txt');
const resources = path.join(root, 'dist', 'win-unpacked', 'resources');
const files = ['app.asar', '2p-guard.exe', 'main.jsc.enc'];

const hashes = files.map((name) => {
  const file = path.join(resources, name);
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
});
const key = crypto.createPrivateKey(fs.readFileSync(keyPath));
const signature = crypto.sign(null, Buffer.from(hashes.join('|'), 'utf8'), key).toString('base64');

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, hashes.concat(signature).join('\n') + '\n');
const publicKey = crypto.createPublicKey(key).export({ type: 'spki', format: 'pem' }).trim();
console.log(JSON.stringify({
  output: outPath,
  app_asar: hashes[0],
  guard: hashes[1],
  main: hashes[2],
  public_key: publicKey,
}, null, 2));
