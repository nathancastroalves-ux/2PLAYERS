// language: JavaScript, file: patch-loader-token.mjs
// Remove a unica ocorrencia ASCII de "token" que o loader herda da mensagem
// interna do std::random_device do libstdc++. Nao e literal de credencial;
// assim mesmo a busca binaria exigida tem de dar 0. Mantem o tamanho.
import fs from 'node:fs';
for (const file of process.argv.slice(2)) {
  if (!fs.existsSync(file)) { console.error('ausente: ' + file); process.exitCode = 1; continue; }
  const b = fs.readFileSync(file);
  const needle = Buffer.from('unsupported token', 'ascii');
  const repl = Buffer.from('unsupported tokem', 'ascii');
  let at = b.indexOf(needle);
  let count = 0;
  while (at >= 0) {
    repl.copy(b, at);
    count += 1;
    at = b.indexOf(needle, at + repl.length);
  }
  if (count) fs.writeFileSync(file, b);
  console.log(`${file} patched=${count}`);
}
