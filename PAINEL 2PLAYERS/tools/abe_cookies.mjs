// language: JavaScript (ESM), file: tools/abe_cookies.mjs
// Cookies v20 sem a chave do ABE: o proprio Chrome decifra.
// Fecha o Chrome (libera o lock), copia o perfil, sobe com CDP e le tudo.
//
//   node tools/abe_cookies.mjs [--manter-chrome] [--json]
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { launch } from './cdp.mjs';

const manter = process.argv.includes('--manter-chrome');
const json = process.argv.includes('--json');
const origem = path.join(process.env.LOCALAPPDATA, 'Google', 'Chrome', 'User Data');

function matarChrome() {
  try {
    execFileSync('taskkill', ['/IM', 'chrome.exe', '/T', '/F'], { stdio: 'ignore' });
    return true;
  } catch { return false; }
}

function copiarArvore(de, para, contagem) {
  let itens = [];
  try { itens = fs.readdirSync(de, { withFileTypes: true }); } catch { return; }
  for (const item of itens) {
    const a = path.join(de, item.name);
    const b = path.join(para, item.name);
    if (item.isDirectory()) { try { fs.mkdirSync(b, { recursive: true }); copiarArvore(a, b, contagem); } catch { contagem.falhas++; } }
    else { try { fs.copyFileSync(a, b); contagem.ok++; } catch (erro) { contagem.falhas++; contagem.ultimo = item.name + ': ' + (erro.code || erro.message); } }
  }
}

if (!fs.existsSync(origem)) {
  console.log('Chrome nao encontrado em', origem);
  process.exit(1);
}

if (!manter) {
  const morto = matarChrome();
  console.log(morto ? 'chrome encerrado (lock liberado)' : 'chrome nao estava rodando');
  await new Promise((r) => setTimeout(r, 2000));
}

const destino = path.join(os.tmpdir(), 'abe-perfil-' + Date.now());
const contagem = { ok: 0, falhas: 0 };
fs.mkdirSync(path.join(destino, 'Default'), { recursive: true });
try { fs.copyFileSync(path.join(origem, 'Local State'), path.join(destino, 'Local State')); contagem.ok++; } catch { contagem.falhas++; }
for (const sub of ['Network', 'Local Storage', 'Preferences', 'Login Data', 'Web Data']) {
  copiarArvore(path.join(origem, 'Default', sub), path.join(destino, 'Default', sub), contagem);
}
console.log('perfil copiado: ' + contagem.ok + ' arquivos (' + contagem.falhas + ' falhas)' + (contagem.ultimo ? ' ultimo erro: ' + contagem.ultimo : ''));

const chrome = await launch({ headless: true, user_data_dir: destino, url: 'https://example.com' });
let lista = [];
try {
  await new Promise((r) => setTimeout(r, 4000));
  const tudo = await chrome.send('Network.getAllCookies', {});
  lista = (tudo && tudo.cookies) || [];
} finally {
  await chrome.close();
  try { fs.rmSync(destino, { recursive: true, force: true }); } catch { }
}

const comValor = lista.filter((c) => c.value && c.value.length > 3);
console.log('cookies: ' + lista.length + ' totais, ' + comValor.length + ' com valor');
if (json) {
  fs.writeFileSync('cookies.json', JSON.stringify(comValor, null, 2), 'utf8');
  console.log('salvo em cookies.json');
} else {
  for (const c of comValor.slice(0, 12)) {
    console.log('  ' + c.domain + '  ' + c.name + ' = ' + String(c.value).slice(0, 50));
  }
}
process.exit(comValor.length > 0 ? 0 : 2);
