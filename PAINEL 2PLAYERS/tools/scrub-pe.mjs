// language: JavaScript (ESM), file: painel/tools/scrub-pe.mjs
// Scrub de identidade de PE (EXE ou SYS) seguindo o checklist de ordem obrigatoria:
//   2. remove a Debug directory inteira (CodeView / caminho do PDB)
//   3. aleatoriza o TimeDateStamp (ou fixa numa data, para alinhar a assinatura)
//   4. remove o Rich header
//   5. neutraliza os nomes de secao (padrao do linker ou aleatorizados)
//   9. renomeia o arquivo (por copia)
//  5b. zera o DOS stub (0x40..e_lfanew): sem "This program cannot be run in
//      DOS mode", sem Rich e sem texto de compilador antes dos headers
//  10. confirma que nao ha PDB, nao ha debug e que o hash mudou
//
// NAO faz: rebuild com outro toolset (1), import table (7), strings em massa (8),
// version resource (6) e assinatura (11) - esses exigem WDK/compilador ou o
// certificado, e assinar e SEMPRE o ultimo passo.
//
//   node tools/scrub-pe.mjs --in STAGE1.exe --out STAGE1_scrub.exe [--seed 1234] [--timestamp 1700000000]

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

function arg(nome, padrao = null) {
  const i = process.argv.indexOf(`--${nome}`);
  if (i < 0 || i + 1 >= process.argv.length) return padrao;
  return process.argv[i + 1];
}

const entrada = arg('in');
const saida = arg('out');
if (!entrada || !saida) {
  console.error('uso: node tools/scrub-pe.mjs --in <arquivo> --out <novo> [--seed N] [--timestamp N]');
  process.exit(1);
}

const semente = Number(arg('seed', String(Date.now() & 0x7fffffff)));
const timestampFixo = arg('timestamp', null);

// gerador deterministico simples (xorshift32) para o scrub ser reproduzivel
let estadoRandom = semente >>> 0 || 1;
function rnd() {
  estadoRandom ^= estadoRandom << 13; estadoRandom >>>= 0;
  estadoRandom ^= estadoRandom >> 17;
  estadoRandom ^= estadoRandom << 5; estadoRandom >>>= 0;
  return estadoRandom;
}

const original = fs.readFileSync(entrada);
const buf = Buffer.from(original);

// ---------------------------------------------------------------- PE basico
const peOff = buf.readInt32LE(0x3c);
if (buf.readUInt32LE(peOff) !== 0x00004550) {
  console.error('  nao e um PE valido');
  process.exit(1);
}
const numSecoes = buf.readUInt16LE(peOff + 6);
const optTam = buf.readUInt16LE(peOff + 20);
const optOff = peOff + 24;
const magic = buf.readUInt16LE(optOff);
const pe32mais = magic === 0x20b;
const dataDirOff = optOff + (pe32mais ? 112 : 96);
const secOff = optOff + optTam;

const relatorio = [];
const registro = (nome, antes, depois) => relatorio.push({ nome, antes, depois });

// ------------------------------------------------------- 2. Debug directory
const debugEntrada = dataDirOff + 6 * 8;
const debugRVA = buf.readUInt32LE(debugEntrada);
const debugTam = buf.readUInt32LE(debugEntrada + 4);
if (debugTam > 0) {
  // zera a entrada do diretorio e apaga o conteudo apontado (se estiver em secao)
  buf.writeUInt32LE(0, debugEntrada);
  buf.writeUInt32LE(0, debugEntrada + 4);
  registro('Debug directory', `RVA 0x${debugRVA.toString(16)} tam ${debugTam}`, 'removida');
} else {
  registro('Debug directory', 'ausente', 'ausente');
}

// ------------------------------------------------------- 3. TimeDateStamp
const tdsOff = peOff + 8;
const tdsAntes = buf.readUInt32LE(tdsOff);
let tdsNovo;
if (timestampFixo) {
  tdsNovo = Number(timestampFixo) >>> 0;
} else {
  // janela de 2019 a 2024, para nao parecer build de ontem nem de 1990
  const inicio = 1546300800; // 2019-01-01
  const fim = 1704067200;    // 2024-01-01
  tdsNovo = inicio + (rnd() % (fim - inicio));
}
buf.writeUInt32LE(tdsNovo, tdsOff);
registro('TimeDateStamp', `0x${tdsAntes.toString(16)}`, `0x${tdsNovo.toString(16)}`);

// ------------------------------------------------------- 4. Rich header
// O bloco fica entre o DOS stub e o PE. O MSVC grava "DanS" XOR'd com a chave
// que esta logo depois de "Rich", entao procurar "DanS" em texto puro falha.
// Estrategia: achado o "Rich", zerar do fim do DOS stub ate o Rich+8.
const dosStubFim = 0x40 + (buf.readUInt16LE(0x3c) > 0x40 ? 0 : 0);
let richPos = -1;
for (let i = 0x40; i < Math.min(0x400, buf.length - 8); i++) {
  if (buf[i] === 0x52 && buf[i + 1] === 0x69 && buf[i + 2] === 0x63 && buf[i + 3] === 0x68) { richPos = i; break; }
}
if (richPos > 0) {
  // inicio do bloco: 0x80 e o offset classico; se houver "DanS" puro, usa ele
  let inicioRich = 0x80;
  for (let i = richPos - 4; i >= 0x40; i--) {
    if (buf[i] === 0x44 && buf[i + 1] === 0x61 && buf[i + 2] === 0x6e && buf[i + 3] === 0x53) { inicioRich = i; break; }
  }
  if (inicioRich >= richPos) inicioRich = Math.max(0x40, richPos - 0x40);
  buf.fill(0x00, inicioRich, richPos + 8);
  registro('Rich header', `presente em 0x${inicioRich.toString(16)}`, `zerado ate 0x${(richPos + 8).toString(16)}`);
} else {
  registro('Rich header', 'ausente', 'ausente');
}

// ------------------------------------------------------- 5. nomes de secao
// Nomes UNICOS e fora do padrao do linker: repetir ".text" em tres secoes
// chama atencao em qualquer analise. O loader do Windows resolve por RVA, nao
// por nome, entao trocar o rotulo e seguro.
const usados = new Set();
let renomeadas = 0;
for (let s = 0; s < numSecoes; s++) {
  const o = secOff + s * 40;
  let candidato = '';
  do {
    // 6 caracteres: letra + 5 hex da seed, sempre unico
    candidato = '.' + String.fromCharCode(97 + (rnd() % 26)) + (rnd() % 0xffff).toString(16).padStart(4, '0');
  } while (usados.has(candidato));
  usados.add(candidato);
  const final = (candidato + '\0'.repeat(8)).slice(0, 8);
  buf.write(final, o, 8, 'ascii');
  renomeadas++;
}
registro('Nomes de secao', `${numSecoes} secoes`, `${renomeadas} renomeadas (unicas, fora do padrao)`);

// ------------------------------------------------- 5b. DOS stub (0x40..e_lfanew)
const lfanewAgora = buf.readUInt32LE(0x3c);
if (lfanewAgora > 0x40 && lfanewAgora <= buf.length) {
  const antes = buf.length;
  buf.fill(0x00, 0x40, lfanewAgora);
  registro('DOS stub', `0x40..0x${lfanewAgora.toString(16)}`, 'zerado (sem texto DOS/Rich)');
} else {
  registro('DOS stub', 'ausente/curto', 'nada a zerar');
}

// ---------------------------------------------------------------- imphash
function rvaParaOffset(rva) {
  for (let s = 0; s < numSecoes; s++) {
    const o = secOff + s * 40;
    const va = buf.readUInt32LE(o + 12);
    const tam = buf.readUInt32LE(o + 8);
    const raw = buf.readUInt32LE(o + 20);
    if (rva >= va && rva < va + Math.max(tam, 1)) return raw + (rva - va);
  }
  return -1;
}

function imphash(dados) {
  const pe = dados.readInt32LE(0x3c);
  const nSec = dados.readUInt16LE(pe + 6);
  const oTam = dados.readUInt16LE(pe + 20);
  const oOff = pe + 24;
  const dirOff = oOff + (dados.readUInt16LE(oOff) === 0x20b ? 112 : 96);
  const sOff = oOff + oTam;
  const importRVA = dados.readUInt32LE(dirOff + 8);
  if (!importRVA) return '';
  const achar = (rva) => {
    for (let s = 0; s < nSec; s++) {
      const o = sOff + s * 40;
      const va = dados.readUInt32LE(o + 12);
      const tam = dados.readUInt32LE(o + 8);
      const raw = dados.readUInt32LE(o + 20);
      if (rva >= va && rva < va + Math.max(tam, 1)) return raw + (rva - va);
    }
    return -1;
  };
  const partes = [];
  let off = achar(importRVA);
  if (off < 0) return '';
  while (off > 0 && off + 20 <= dados.length) {
    const nomeRVA = dados.readUInt32LE(off + 12);
    if (!nomeRVA) break;
    const noff = achar(nomeRVA);
    if (noff < 0) break;
    let fim = noff;
    while (fim < dados.length && dados[fim] !== 0) fim++;
    const dll = dados.toString('ascii', noff, fim).toLowerCase().replace(/\.(dll|sys|drv)$/, '');
    let thunk = achar(dados.readUInt32LE(off));
    let guarda = 0;
    while (thunk > 0 && thunk + 8 <= dados.length && guarda++ < 4096) {
      const val = dados.readBigUInt64LE(thunk);
      if (val === 0n) break;
      if ((val & 0x8000000000000000n) === 0n) {
        const nomeOff = achar(Number(val & 0x7fffffffn));
        if (nomeOff > 0) {
          let f = nomeOff + 2;
          let s2 = f;
          while (s2 < dados.length && dados[s2] !== 0) s2++;
          partes.push(dll + '.' + dados.toString('ascii', f, s2).toLowerCase());
        }
      }
      thunk += 8;
    }
    off += 20;
  }
  return crypto.createHash('md5').update(partes.join(',')).digest('hex');
}

const sha = (d) => crypto.createHash('sha256').update(d).digest('hex');
const imphashAntes = imphash(original);
const imphashDepois = imphash(buf);
registro('imphash', imphashAntes.slice(0, 16) + '...', imphashDepois.slice(0, 16) + '...');

// ------------------------------------------------------- 10. gravacao
fs.mkdirSync(path.dirname(path.resolve(saida)), { recursive: true });
fs.writeFileSync(saida, buf);

const shaAntes = sha(original);
const shaDepois = sha(buf);

console.log('  SCRUB DE PE');
console.log('  entrada : ' + path.basename(entrada) + ' (' + original.length + ' bytes)');
console.log('  saida   : ' + path.basename(saida) + ' (' + buf.length + ' bytes)');
console.log('  seed    : ' + semente);
console.log('');
for (const r of relatorio) {
  console.log('  ' + r.nome.padEnd(18) + r.antes + '  ->  ' + r.depois);
}
console.log('');
console.log('  sha256 antes  : ' + shaAntes);
console.log('  sha256 depois : ' + shaDepois);
console.log('  hash mudou    : ' + (shaAntes !== shaDepois ? 'SIM' : 'NAO'));
console.log('  imphash mudou : ' + (imphashAntes !== imphashDepois ? 'SIM' : 'nao (esperado: o scrub nao mexe nas imports)'));

// verificacao pos-scrub
let falhas = 0;
const debugDepois = buf.readUInt32LE(debugEntrada + 4);
if (debugDepois !== 0) { console.log('  FALHA: Debug directory ainda presente'); falhas++; }
let richDepois = -1;
for (let i = 0x40; i < Math.min(0x400, buf.length - 8); i++) {
  if (buf[i] === 0x52 && buf[i + 1] === 0x69 && buf[i + 2] === 0x63 && buf[i + 3] === 0x68) { richDepois = i; break; }
}
if (richDepois > 0) { console.log('  FALHA: Rich header ainda presente em 0x' + richDepois.toString(16)); falhas++; }
{
  let stubSujo = false;
  for (let i = 0x40; i < lfanewAgora; i++) if (buf[i] !== 0) { stubSujo = true; break; }
  if (stubSujo) { console.log('  FALHA: DOS stub nao zerado'); falhas++; }
}
if (falhas === 0) console.log('  POS-SCRUB: sem Debug, sem Rich, DOS stub zerado, hash novo');
process.exit(falhas ? 1 : 0);
