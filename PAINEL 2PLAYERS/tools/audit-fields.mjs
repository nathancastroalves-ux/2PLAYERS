// language: JavaScript (ESM), file: tools/audit-fields.mjs
// Auditoria de CONTRATO DE CAMPOS: compara as chaves que a UI envia em
// run('tipo', {...}) com os campos que o agente le naquele comando.
// Pega o caso "comando existe, responde ok, tela vazia" (rodada 144).
//
//   node tools/audit-fields.mjs
import fs from 'node:fs';
import path from 'node:path';

const raiz = path.resolve(process.argv[2] || '.');
const ui = fs.readFileSync(path.join(raiz, 'public', 'index.html'), 'utf8');
const fonte = fs.readFileSync(path.join(raiz, '..', 'SOURCE 2PLAYERS', 'remote_agent.cpp'), 'utf8');

const chamadas = [...ui.matchAll(/run\('([a-z_0-9]+)',\s*\{([^}]*)\}/g)]
  .map((m) => ({ tipo: m[1], campos: m[2].split(',').map((s) => s.split(':')[0].trim()).filter(Boolean) }));

const porTipo = new Map();
for (const c of chamadas) {
  if (!porTipo.has(c.tipo)) porTipo.set(c.tipo, new Set());
  for (const campo of c.campos) porTipo.get(c.tipo).add(campo);
}

let problemas = 0;
for (const [tipo, campos] of [...porTipo].sort()) {
  const idx = fonte.indexOf('type == "' + tipo + '"');
  if (idx < 0) { console.log('SEM HANDLER: ' + tipo); problemas += 1; continue; }
  // recorta so o bloco do comando (ate o proximo type == "...")
  const proximo = fonte.indexOf('type == "', idx + 10);
  const bloco = fonte.slice(idx, proximo > idx ? proximo : idx + 2500);
  const esperados = new Set([...bloco.matchAll(/json_(?:string|number|bool)\(payload,\s*"([a-z_0-9]+)"/g)].map((m) => m[1]));
  const enviados = [...campos];
  const ignorados = esperados.size ? enviados.filter((c) => !esperados.has(c)) : [];
  if (ignorados.length) {
    problemas += 1;
    console.log(tipo.padEnd(18) + 'UI manda ' + JSON.stringify(enviados) + ' mas o agente le ' + JSON.stringify([...esperados]) + ' -> campo ignorado: ' + ignorados.join(','));
  }
}
console.log(problemas === 0
  ? '\nRESULTADO: OK (todo campo que a UI manda e lido pelo agente)'
  : '\nRESULTADO: ' + problemas + ' comando(s) com campo divergente');
process.exit(problemas === 0 ? 0 : 1);
