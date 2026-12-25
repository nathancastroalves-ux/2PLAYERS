// language: JavaScript (ESM), file: verify-sources.mjs
// Garante que todo .cpp da raiz do agente esta em sources.txt (ou e um arquivo
// de teste/experimento conhecido). Falha o build se aparecer fonte nova sem
// entrar na lista — e o que fazia o link quebrar so no fim.
import fs from 'node:fs';
import path from 'node:path';

const raiz = process.argv[2] || '.';
const lista_path = path.join(raiz, 'sources.txt');
if (!fs.existsSync(lista_path)) {
  console.error(`[verify] sources.txt ausente em ${raiz}`);
  process.exit(1);
}
const lista = new Set(
  fs.readFileSync(lista_path, 'utf8').split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
);
const exclusoes = [
  'test_', 'probe_', 'writetest', 'payload_pack', 'pe_check', 'elev_',
  'icon_copy', 'joiner', 'bootstrap',
];
const cpps = fs.readdirSync(raiz).filter((f) => f.toLowerCase().endsWith('.cpp'));
const faltando = cpps.filter(
  (f) => !lista.has(f) && !exclusoes.some((p) => f.toLowerCase().startsWith(p)),
);
if (faltando.length) {
  console.error('[verify] .cpp na raiz fora de sources.txt:');
  for (const f of faltando.sort()) console.error('  ' + f);
  console.error('  (adicione em sources.txt ou inclua na lista de exclusoes)');
  process.exit(1);
}
console.log(`[verify] sources.txt ok (${lista.size} fontes, ${cpps.length} .cpp na raiz)`);
