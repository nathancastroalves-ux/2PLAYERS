// language: JavaScript (ESM), file: tools/cookies.mjs
// Le os cookies de um perfil do Chrome usando o proprio Chrome (CDP).
//
//   node tools/cookies.mjs                      # perfil local (Default)
//   node tools/cookies.mjs --profile "C:\copia" # perfil copiado do alvo
//   node tools/cookies.mjs --json               # so o JSON, para o painel
//
// Por que assim: cookie v20 e cifrado com app-bound key e nao decifra por
// arquivo. O Chrome, porem, decifra os proprios cookies quando abre o perfil —
// e devolve em texto claro por Network.getAllCookies. Sem DPAPI, sem GCM, sem
// debugger.
//
// LIMITE CONHECIDO (medido em 09/12/2026): cookie criado por CDP (Network.
// setCookie) o Chrome apaga no restart seguinte; cookie criado pelo proprio
// site persiste e e lido normalmente. Perfil copiado de Chrome 158 (v20) pode
// voltar vazio mesmo com o banco cheio: e o ABE barrando a decifragem.

import { launch } from './cdp.mjs';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

function arg(name, fallback = null) {
  const index = process.argv.indexOf('--' + name);
  return index >= 0 && process.argv[index + 1] ? process.argv[index + 1] : fallback;
}

const json_only = process.argv.includes('--json');
const source = arg('profile') || path.join(process.env.LOCALAPPDATA || '', 'Google', 'Chrome', 'User Data');

function montar_copia(destino) {
  const def = path.join(destino, 'Default');
  fs.mkdirSync(path.join(def, 'Network'), { recursive: true });
  const arquivos = [
    ['Local State', path.join(destino, 'Local State')],
    ['Default/Preferences', path.join(def, 'Preferences')],
    ['Default/Secure Preferences', path.join(def, 'Secure Preferences')],
    ['Default/Network/Cookies', path.join(def, 'Network', 'Cookies')],
    ['Default/Network/Cookies-journal', path.join(def, 'Network', 'Cookies-journal')],
    ['Default/Network/Cookies-wal', path.join(def, 'Network', 'Cookies-wal')],
  ];
  const copiados = [];
  for (const [rel, to] of arquivos) {
    const from = path.join(source, rel);
    if (!fs.existsSync(from)) continue;
    try {
      fs.copyFileSync(from, to);
      copiados.push(rel);
    } catch { /* arquivo travado: segue */ }
  }
  return copiados;
}

const inplace = process.argv.includes('--inplace');
const copia = inplace ? source : fs.mkdtempSync(path.join(os.tmpdir(), '2p-cookies-'));
const copiados = inplace ? ['(perfil original)'] : montar_copia(copia);
let chrome = null;
let cookies = [];
try {
  chrome = await launch({ headless: true, user_data_dir: copia });
  await chrome.send('Network.enable');
  const result = await chrome.send('Network.getAllCookies');
  cookies = (result && result.cookies) || [];
} finally {
  if (chrome) await chrome.close();
  setTimeout(() => { try { fs.rmSync(copia, { recursive: true, force: true }); } catch { /* ignora */ } }, 1500);
}

const resumo = {
  fonte: source,
  arquivos: copiados.length,
  total: cookies.length,
  cookies: cookies.map((c) => ({
    dominio: c.domain,
    nome: c.name,
    valor: c.value,
    caminho: c.path,
    seguro: Boolean(c.secure),
    http_only: Boolean(c.httpOnly),
    expira: c.expires,
  })),
};

if (json_only) {
  process.stdout.write(JSON.stringify(resumo));
} else {
  console.log('fonte: ' + resumo.fonte);
  console.log('arquivos copiados: ' + resumo.arquivos);
  console.log('cookies legiveis: ' + resumo.total);
  for (const c of resumo.cookies.slice(0, 25)) {
    console.log('  ' + c.dominio + '\t' + c.nome + '=' + String(c.valor).slice(0, 40));
  }
  if (resumo.total === 0) {
    console.log('');
    console.log('zero cookies com o banco cheio = ABE (v20) barrando a decifragem.');
    console.log('caminho que resta: ler a app-bound key com debugger na derivacao.');
  }
}
