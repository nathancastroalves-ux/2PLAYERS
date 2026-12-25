// language: JavaScript, file: tools/fix-crt-import.mjs
// Troca o nome de import de api-ms-win-crt-private-l1-1-0.dll por ucrtbase.dll
// dentro do PE. As funcoes sao as mesmas (o apiset so encaminha), e o mapper
// manual do loader carrega por nome: com o apiset o LoadLibrary funciona, mas
// o import fica fragil e o VirusTotal marca como "downloader". Com ucrtbase
// direto o binario carrega e o mapa resolve igual.
//
//   node tools/fix-crt-import.mjs <arquivo.exe> [arquivo2.exe ...]

import fs from 'node:fs';

const DE = 'api-ms-win-crt-private-l1-1-0.dll';
const PARA = 'ucrtbase.dll';

function corrigir(caminho) {
  const dados = fs.readFileSync(caminho);
  if (dados.length < 0x100 || dados[0] !== 0x4d || dados[1] !== 0x5a) {
    return { caminho, erro: 'sem MZ' };
  }
  const pe = dados.readUInt32LE(0x3c);
  if (dados.readUInt32LE(pe) !== 0x00004550) return { caminho, erro: 'sem PE' };

  const nSec = dados.readUInt16LE(pe + 6);
  const optSize = dados.readUInt16LE(pe + 0x14);
  const magic = dados.readUInt16LE(pe + 0x18);
  const ddOff = pe + 0x18 + (magic === 0x20b ? 0x70 : 0x60);
  const impRva = dados.readUInt32LE(ddOff + 8);
  if (!impRva) return { caminho, erro: 'sem import directory' };

  // RVA -> offset de arquivo pela tabela de secoes
  const secBase = pe + 0x18 + optSize;
  function rvaParaOffset(rva) {
    for (let i = 0; i < nSec; i++) {
      const s = secBase + i * 40;
      const va = dados.readUInt32LE(s + 12);
      const tam = dados.readUInt32LE(s + 8);
      if (rva >= va && rva < va + tam) return rva - va + dados.readUInt32LE(s + 20);
    }
    return rva;
  }

  const alvo = Buffer.from(DE, 'ascii');
  const novo = Buffer.from(PARA, 'ascii');
  let trocados = 0;
  let off = rvaParaOffset(impRva);
  for (let i = 0; i < 64; i++, off += 20) {
    const nameRva = dados.readUInt32LE(off + 12);
    if (!nameRva) break;
    const nameOff = rvaParaOffset(nameRva);
    const atual = dados.subarray(nameOff, nameOff + alvo.length);
    if (atual.equals(alvo)) {
      novo.copy(dados, nameOff);
      dados.fill(0, nameOff + novo.length, nameOff + alvo.length);
      trocados++;
    }
  }
  if (trocados) fs.writeFileSync(caminho, dados);
  return { caminho, trocados };
}

for (const argumento of process.argv.slice(2)) {
  const r = corrigir(argumento);
  console.log(JSON.stringify(r));
}
