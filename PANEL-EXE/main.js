// 2PLAYERS loader: o bytecode real fica cifrado em resources/main.jsc.enc.
// O guard nativo valida anti-debug e decripta para um temporario antes do
// require; o app.asar nao contem main.jsc.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const resources = process.resourcesPath || path.dirname(process.execPath);
const guard = path.join(resources, '2p-guard.exe');
const encrypted = path.join(resources, 'main.jsc.enc');

if (!fs.existsSync(guard) || !fs.existsSync(encrypted)) {
  console.error('2PLAYERS: guard/app ausente');
  process.exit(1);
}

const temp = path.join(os.tmpdir(), '2p-' + crypto.randomBytes(8).toString('hex') + '.jsc');
try {
  execFileSync(guard, ['decrypt', encrypted, temp, String(process.pid)], {
    windowsHide: true,
    stdio: 'ignore',
  });
} catch (error) {
  console.error('2PLAYERS: guard bloqueou (' + (error && error.status ? error.status : 'erro') + ')');
  process.exit(1);
}

require('bytenode');
try {
  require(temp);
} finally {
  try { fs.unlinkSync(temp); } catch { /* temp ja removido */ }
}
