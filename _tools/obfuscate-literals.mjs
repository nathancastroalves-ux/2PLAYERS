// language: JavaScript, file: obfuscate-literals.mjs
// Transform deterministico e idempotente: envolve cada literal de string (ou
// sequencia de literais adjacentes) que contenha um dos 12 nomes de credencial
// em XOBF()/XOBFW(). O header obf_literal.h cifra os bytes em tempo de
// compilacao (XOR 0x5A) e decripta em runtime.
//
// Tokenizer proprio: so enxerga strings de verdade. Comentarios, char literals,
// #include e codigo entre aspas de comentario nao entram. A versao anterior
// usava so regex e chegou a envolver um bloco de codigo inteiro entre aspas de
// comentario (quebrou o JSON do c2_chain no build de 24/12).
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'SOURCE 2PLAYERS');
const names = [
  'login data', 'local state', 'app_bound_encrypted_key', 'user data',
  'cookies', 'web data', 'network', 'wallets', 'ssfn', 'roblosecurity',
  'discord', 'token'
];
const skipDirs = new Set(['third_party', 'tests', 'abe', 'build', '.git']);
const skipFiles = new Set(['obf_literal.h']);

function walk(dir, out) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (!skipDirs.has(ent.name)) walk(full, out);
    } else if (/\.(cpp|c|h|hpp)$/i.test(ent.name) && !skipFiles.has(ent.name)) {
      out.push(full);
    }
  }
}

// Devolve os literais de string do arquivo, fora de comentarios e char
// literals. Cada item: { start, end, prefix, content }.
function stringLiterals(src) {
  const out = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '/' && d === '/') { i = src.indexOf('\n', i); if (i < 0) break; continue; }
    if (c === '/' && d === '*') { i = src.indexOf('*/', i + 2); if (i < 0) break; i += 2; continue; }
    if (c === '\'') {
      // char literal: pula escapes
      i += 1;
      while (i < n && src[i] !== '\'') { if (src[i] === '\\') i += 1; i += 1; }
      i += 1;
      continue;
    }
    // prefixos L, u8, u, U antes da abertura
    let prefix = '';
    if (c === 'L' || c === 'u' || c === 'U') {
      const two = src.slice(i, i + 2);
      if (two === 'u8' && src[i + 2] === '"') prefix = 'u8';
      else if (src[i + 1] === '"') prefix = c;
      if (prefix) {
        const start = i;
        const quoteAt = i + prefix.length;
        let j = quoteAt + 1;
        while (j < n) {
          if (src[j] === '\\') { j += 2; continue; }
          if (src[j] === '"') break;
          if (src[j] === '\n') { j = -1; break; }
          j += 1;
        }
        if (j > 0) {
          out.push({ start, end: j + 1, prefix, content: src.slice(quoteAt + 1, j) });
          i = j + 1;
          continue;
        }
      }
      // nao era prefixo de string: cai para o avanco normal
      i += 1;
      continue;
    }
    if (c === '"') {
      const start = i;
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '"') break;
        if (src[j] === '\n') { j = -1; break; }
        j += 1;
      }
      if (j > 0) {
        out.push({ start, end: j + 1, prefix: '', content: src.slice(i + 1, j) });
        i = j + 1;
        continue;
      }
    }
    i += 1;
  }
  return out;
}

function lineOf(src, index) {
  const nl = src.lastIndexOf('\n', index - 1);
  return src.slice(nl + 1, src.indexOf('\n', index) < 0 ? src.length : src.indexOf('\n', index));
}

const files = [];
walk(root, files);
let touched = 0;
let wrapped = 0;

for (const file of files) {
  const src = fs.readFileSync(file, 'utf8');
  const lits = stringLiterals(src);
  // Grupos de literais adjacentes (so espaco em branco entre eles).
  const groups = [];
  for (const lit of lits) {
    const last = groups[groups.length - 1];
    if (last) {
      const prev = last[last.length - 1];
      const gap = src.slice(prev.end, lit.start);
      const sameKind = (prev.prefix === 'L') === (lit.prefix === 'L');
      // Adjacente: so espacos/quebras de linha entre os literais, mesma familia.
      if (sameKind && /^\s*$/.test(gap)) { last.push(lit); continue; }
    }
    groups.push([lit]);
  }
  let out = src;
  for (let g = groups.length - 1; g >= 0; g--) {
    const grp = groups[g];
    const first = grp[0];
    const lastLit = grp[grp.length - 1];
    const content = grp.map((x) => x.content).join('').toLowerCase();
    if (!names.some((n) => content.includes(n))) continue;
    const line = lineOf(src, first.start);
    if (/^\s*#\s*(?:include|import)\b/.test(line)) continue;
    // Ja dentro de um macro de obfuscacao?
    const before = src.slice(0, first.start).replace(/\s+$/, '');
    if (/(?:XOBF|XOBFW|OBF|OBFW|OBW)\s*\($/.test(before)) continue;
    const whole = src.slice(first.start, lastLit.end);
    const wide = grp.some((x) => x.prefix === 'L');
    const wrappedText = (wide ? 'XOBFW(' : 'XOBF(') + whole + ')';
    out = out.slice(0, first.start) + wrappedText + out.slice(lastLit.end);
    wrapped += 1;
  }
  if (out !== src) {
    fs.writeFileSync(file, out, 'utf8');
    touched += 1;
    console.log(path.relative(root, file));
  }
}
console.log(`obfuscate-literals: files=${touched} literals=${wrapped}`);
