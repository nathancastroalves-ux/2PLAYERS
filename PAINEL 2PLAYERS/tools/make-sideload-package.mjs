// language: JavaScript (ESM), file: tools/make-sideload-package.mjs
// Monta o pacote de entrega por binario Microsoft assinado:
//   mode srrstr  : copia SystemPropertiesAdvanced.exe + srrstr.dll (agente)
//   mode rundll32: hold.dll (wrapper) + 2pagent.dll (agente) + run.cmd
// A config por assinante e copiada do rodape de um EXE gerado pelo painel.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const MAGIC = Buffer.from([0x8e, 0x31, 0xc7, 0x52, 0x0b, 0xa4, 0x6f, 0xd9]);

function arg(name, fallback) {
  const i = process.argv.indexOf('--' + name);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
function fail(msg) { console.error('ERRO: ' + msg); process.exit(1); }

const exe = arg('exe', '');
const dll = arg('dll', path.join(ROOT, '..', 'SOURCE 2PLAYERS', 'SIDELOAD.dll'));
const out = arg('out', path.join(ROOT, '..', '_lab', 'sideload-pkg'));
const mode = arg('mode', 'srrstr');
const host = arg('host', 'C:\\Windows\\System32\\SystemPropertiesAdvanced.exe');
const hold = arg('hold', path.join(ROOT, 'tools', 'hold.dll'));
if (!exe) fail('informe --exe <EXE gerado pelo painel>');
if (!fs.existsSync(exe)) fail('EXE nao existe: ' + exe);
if (!fs.existsSync(dll)) fail('DLL nao existe: ' + dll);

const exeBuf = fs.readFileSync(exe);
if (exeBuf.length < 12) fail('EXE curto');
// O rodape fica no fim do PE original; se o EXE foi assinado, a tabela de
// certificado e anexada depois. Acha o fim da regiao de config pelo
// DataDirectory[SECURITY] (se houver) e procura a magic antes dela.
function findConfigTail(buf) {
  let scanEnd = buf.length;
  try {
    const pe = buf.readUInt32LE(0x3c);
    const opt = pe + 24;
    if (buf.readUInt16LE(opt) === 0x20b) {
      const dd = opt + 112;
      const off = buf.readUInt32LE(dd + 4 * 8);
      const size = buf.readUInt32LE(dd + 4 * 8 + 4);
      if (off && size && off < scanEnd) scanEnd = off;
    }
  } catch { /* PE estranho: tenta no fim */ }
  const start = Math.max(0, scanEnd - 256);
  for (let i = scanEnd - 8; i >= start; i -= 1) {
    if (!buf.subarray(i, i + 8).equals(MAGIC)) continue;
    const footerStart = i - 4;
    if (footerStart < 0) continue;
    const length = buf.readUInt32LE(footerStart);
    if (length > 0 && length <= 8192 && footerStart - length >= 0) {
      return { footerStart, length };
    }
  }
  return null;
}
const found = findConfigTail(exeBuf);
if (!found) fail('EXE sem rodape de config (gerado pelo painel?)');
const tail = exeBuf.subarray(found.footerStart - found.length, found.footerStart + 12);

const base = fs.readFileSync(dll);
const dllBuf = Buffer.concat([base, tail]);

// Estende a ultima secao para o config+rodape nao ficar como overlay.
try {
  const e_lfanew = dllBuf.readUInt32LE(0x3c);
  const secoes = dllBuf.readUInt16LE(e_lfanew + 6);
  const opt_size = dllBuf.readUInt16LE(e_lfanew + 20);
  const secBase = e_lfanew + 24 + opt_size;
  let ultima = -1, fim = 0;
  for (let i = 0; i < secoes; i += 1) {
    const off = secBase + i * 40;
    const rawSize = dllBuf.readUInt32LE(off + 16);
    const rawPtr = dllBuf.readUInt32LE(off + 20);
    if (rawPtr && rawSize && rawPtr + rawSize <= base.length && rawPtr + rawSize >= fim) {
      fim = rawPtr + rawSize; ultima = off;
    }
  }
  if (ultima >= 0 && fim === base.length) {
    const extra = tail.length;
    const tamanho = dllBuf.readUInt32LE(ultima + 16) + extra;
    dllBuf.writeUInt32LE(tamanho, ultima + 16);
    dllBuf.writeUInt32LE(Math.max(dllBuf.readUInt32LE(ultima + 8), tamanho), ultima + 8);
  }
} catch { /* o loader le o rodape pelo fim do arquivo de qualquer forma */ }

fs.mkdirSync(out, { recursive: true });
if (mode === 'rundll32') {
  if (!fs.existsSync(hold)) fail('hold.dll ausente: ' + hold);
  fs.writeFileSync(path.join(out, '2pagent.dll'), dllBuf);
  fs.copyFileSync(hold, path.join(out, 'hold.dll'));
  fs.writeFileSync(path.join(out, 'run.cmd'),
    '@echo off\r\nstart "" rundll32.exe "%~dp0hold.dll",Hold\r\n');
  console.log('pacote rundll32 em ' + out);
  console.log('  host assinado: C:\\Windows\\System32\\rundll32.exe (nao copiado)');
  console.log('  arquivos: 2pagent.dll, hold.dll, run.cmd');
} else {
  if (!fs.existsSync(host)) fail('host ausente: ' + host);
  fs.copyFileSync(host, path.join(out, 'SystemPropertiesAdvanced.exe'));
  fs.writeFileSync(path.join(out, 'srrstr.dll'), dllBuf);
  fs.writeFileSync(path.join(out, 'run.cmd'),
    '@echo off\r\nstart "" /b "%~dp0SystemPropertiesAdvanced.exe"\r\n');
  console.log('pacote srrstr em ' + out);
  console.log('  host: SystemPropertiesAdvanced.exe (copia assinada pela Microsoft)');
  console.log('  arquivos: SystemPropertiesAdvanced.exe, srrstr.dll, run.cmd');
}
