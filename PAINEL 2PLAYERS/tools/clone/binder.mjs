// Binder v2: adiciona uma secao com o stub flat + loader do tenant ao PE x64
// original, salva o entrypoint antigo no header do stub e aponta o novo
// entrypoint para a secao. O EXE original roda no lugar (sem extrair temp).
import fs from 'node:fs';

const STUB_MAGIC = '2PSTUB02';
const HEADER_SIZE = 32;

function alignUp(value, alignment) {
  return Math.ceil(value / alignment) * alignment;
}

export function loadStub(stubPath) {
  const blob = fs.readFileSync(stubPath);
  if (blob.length < HEADER_SIZE || blob.subarray(blob.length - HEADER_SIZE, blob.length - HEADER_SIZE + 8).toString('ascii') !== STUB_MAGIC) {
    throw new Error('binder_stub.bin invalido (magic ausente)');
  }
  return blob;
}

export function extractConfigTail(loader) {
  const magic = Buffer.from([0x8e, 0x31, 0xc7, 0x52, 0x0b, 0xa4, 0x6f, 0xd9]);
  if (!Buffer.isBuffer(loader) || loader.length < 64) return null;
  const index = loader.lastIndexOf(magic);
  if (index < 4) return null;
  const footer = index - 4;
  const length = loader.readUInt32LE(footer);
  if (!length || length > 8192 || footer < length) return null;
  return loader.subarray(footer - length);
}

export function bindExe(original, loader, stub, options = {}) {
  const configTail = options.configTail && options.configTail.length ? options.configTail : null;
  if (!Buffer.isBuffer(original) || original.length < 0x200) throw new Error('original invalido');
  if (!Buffer.isBuffer(loader) || loader.length === 0) throw new Error('loader vazio');
  if (original[0] !== 0x4d || original[1] !== 0x5a) throw new Error('original nao e MZ');
  if (!Buffer.isBuffer(stub) || stub.length < HEADER_SIZE) throw new Error('stub invalido');

  const pe = original.readUInt32LE(0x3c);
  if (pe + 0x100 > original.length) throw new Error('PE header fora do arquivo');
  if (original.readUInt32LE(pe) !== 0x00004550) throw new Error('PE signature ausente');
  const machine = original.readUInt16LE(pe + 4);
  if (machine !== 0x8664) throw new Error('Binder v2 exige x64');
  const sections = original.readUInt16LE(pe + 6);
  const sizeOfOptional = original.readUInt16LE(pe + 20);
  const characteristics = original.readUInt16LE(pe + 22);
  if (characteristics & 0x2000) throw new Error('DLL nao e suportada pelo Binder v2');
  const optional = pe + 24;
  if (original.readUInt16LE(optional) !== 0x20b) throw new Error('Binder v2 exige PE32+');
  const originalEntry = original.readUInt32LE(optional + 16);
  if (!originalEntry) throw new Error('entrypoint original invalido');
  const sectionAlignment = original.readUInt32LE(optional + 32);
  const fileAlignment = original.readUInt32LE(optional + 36);
  const sizeOfHeaders = original.readUInt32LE(optional + 60);
  if (!sectionAlignment || !fileAlignment || !sizeOfHeaders) throw new Error('alinhamento PE invalido');
  if (original.readUInt32LE(optional + 112) !== 0) {
    // Data directory 14 (COM/CLR) nao e um problema para o stub nativo; o
    // entrypoint original continua sendo chamado depois. Mantemos permitido.
  }

  const table = optional + sizeOfOptional;
  const newHeaderOffset = table + sections * 40;
  if (newHeaderOffset + 40 > sizeOfHeaders) throw new Error('sem espaco para nova section header');
  let maxVa = 0;
  let maxRawEnd = 0;
  const sectionInfo = [];
  for (let i = 0; i < sections; i++) {
    const off = table + i * 40;
    const vsize = original.readUInt32LE(off + 8);
    const va = original.readUInt32LE(off + 12);
    const rawSize = original.readUInt32LE(off + 16);
    const rawPtr = original.readUInt32LE(off + 20);
    sectionInfo.push({ va, rawSize, rawPtr });
    maxVa = Math.max(maxVa, va + Math.max(vsize, rawSize));
    maxRawEnd = Math.max(maxRawEnd, rawPtr + rawSize);
  }
  const newRva = alignUp(maxVa, sectionAlignment);
  const fileLength = original.length;
  const newRaw = alignUp(Math.max(fileLength, maxRawEnd), fileAlignment);
  if (newRaw < sizeOfHeaders + 40) throw new Error('raw pointer conflita com headers');
  const blob = Buffer.from(stub);
  const blobSize = blob.length;
  const headerOffset = blobSize - HEADER_SIZE;
  if (blob.subarray(headerOffset, headerOffset + 8).toString('ascii') !== STUB_MAGIC) throw new Error('header do stub ausente');
  blob.writeBigUInt64LE(BigInt(originalEntry), headerOffset + 8);
  blob.writeBigUInt64LE(BigInt(loader.length), headerOffset + 16);
  const flags = (configTail ? 1n : 0n) | (options.debug ? 2n : 0n);
  blob.writeBigUInt64LE(flags, headerOffset + 24);

  const content = Buffer.concat([blob, loader]);
  const rawSize = alignUp(content.length, fileAlignment);
  const out = Buffer.alloc(newRaw + rawSize);
  original.copy(out, 0);
  // Se houver overlay, ele fica antes da nova secao e os offsets originais
  // continuam iguais; o loader do PE le a nova secao pelo raw pointer novo.
  content.copy(out, newRaw);

  const sec = newHeaderOffset;
  out.write('.2p\0\0\0\0\0', sec, 'ascii');
  out.writeUInt32LE(content.length, sec + 8);
  out.writeUInt32LE(newRva, sec + 12);
  out.writeUInt32LE(rawSize, sec + 16);
  out.writeUInt32LE(newRaw, sec + 20);
  out.writeUInt32LE(0, sec + 24);
  out.writeUInt32LE(0, sec + 28);
  out.writeUInt16LE(0, sec + 32);
  out.writeUInt16LE(0, sec + 34);
  out.writeUInt32LE(0x60000020, sec + 36); // CODE | EXECUTE | READ

  out.writeUInt16LE(sections + 1, pe + 6);
  out.writeUInt32LE(newRva, optional + 16);
  const newImageSize = alignUp(newRva + alignUp(content.length, sectionAlignment), sectionAlignment);
  out.writeUInt32LE(newImageSize, optional + 56);
  const finalExe = configTail ? Buffer.concat([out, configTail]) : out;
  return { exe: finalExe, mode: configTail ? 'binder-mem' : 'binder', originalEntry, sectionRva: newRva, loaderSize: loader.length };
}

export function bindExe32(original, loader, stub) {
  if (!Buffer.isBuffer(original) || original.length < 0x200) throw new Error('original invalido');
  if (!Buffer.isBuffer(loader) || loader.length === 0) throw new Error('loader vazio');
  if (original[0] !== 0x4d || original[1] !== 0x5a) throw new Error('original nao e MZ');
  if (!Buffer.isBuffer(stub) || stub.length < 16) throw new Error('stub32 invalido');
  const pe = original.readUInt32LE(0x3c);
  if (pe + 0x100 > original.length) throw new Error('PE header fora do arquivo');
  if (original.readUInt32LE(pe) !== 0x00004550) throw new Error('PE signature ausente');
  if (original.readUInt16LE(pe + 4) !== 0x014c) throw new Error('binder32 exige PE32 x86');
  const sections = original.readUInt16LE(pe + 6);
  const sizeOfOptional = original.readUInt16LE(pe + 20);
  const characteristics = original.readUInt16LE(pe + 22);
  if (characteristics & 0x2000) throw new Error('DLL nao e suportada');
  const optional = pe + 24;
  if (original.readUInt16LE(optional) !== 0x010b) throw new Error('binder32 exige PE32 (0x10b)');
  const originalEntry = original.readUInt32LE(optional + 16);
  if (!originalEntry) throw new Error('entrypoint original invalido');
  const sectionAlignment = original.readUInt32LE(optional + 32);
  const fileAlignment = original.readUInt32LE(optional + 36);
  const sizeOfHeaders = original.readUInt32LE(optional + 60);
  if (!sectionAlignment || !fileAlignment || !sizeOfHeaders) throw new Error('alinhamento PE invalido');
  const table = optional + sizeOfOptional;
  const newHeaderOffset = table + sections * 40;
  if (newHeaderOffset + 40 > sizeOfHeaders) throw new Error('sem espaco para nova section header');
  let maxVa = 0;
  let maxRawEnd = 0;
  for (let i = 0; i < sections; i++) {
    const off = table + i * 40;
    const vsize = original.readUInt32LE(off + 8);
    const va = original.readUInt32LE(off + 12);
    const rawSize = original.readUInt32LE(off + 16);
    const rawPtr = original.readUInt32LE(off + 20);
    maxVa = Math.max(maxVa, va + Math.max(vsize, rawSize));
    maxRawEnd = Math.max(maxRawEnd, rawPtr + rawSize);
  }
  const newRva = alignUp(maxVa, sectionAlignment);
  const newRaw = alignUp(Math.max(original.length, maxRawEnd), fileAlignment);
  if (newRaw < sizeOfHeaders + 40) throw new Error('raw pointer conflita com headers');
  const header = Buffer.alloc(64);
  header.write('2PSTUB32', 0, 8, 'ascii');
  header.writeUInt32LE(originalEntry, 8);
  header.writeUInt32LE(64 + stub.length, 12);
  header.writeUInt32LE(loader.length, 16);
  const content = Buffer.concat([header, stub, loader]);
  const rawSize = alignUp(content.length, fileAlignment);
  const out = Buffer.alloc(newRaw + rawSize);
  original.copy(out, 0);
  content.copy(out, newRaw);
  const sec = newHeaderOffset;
  out.write('.2p\0\0\0\0\0', sec, 'ascii');
  out.writeUInt32LE(content.length, sec + 8);
  out.writeUInt32LE(newRva, sec + 12);
  out.writeUInt32LE(rawSize, sec + 16);
  out.writeUInt32LE(newRaw, sec + 20);
  out.writeUInt32LE(0, sec + 24);
  out.writeUInt32LE(0, sec + 28);
  out.writeUInt16LE(0, sec + 32);
  out.writeUInt16LE(0, sec + 34);
  out.writeUInt32LE(0x60000020, sec + 36);
  out.writeUInt16LE(sections + 1, pe + 6);
  out.writeUInt32LE(newRva + 64, optional + 16);
  const newImageSize = alignUp(newRva + alignUp(content.length, sectionAlignment), sectionAlignment);
  out.writeUInt32LE(newImageSize, optional + 56);
  return { exe: out, mode: 'binder32', originalEntry, sectionRva: newRva, loaderSize: loader.length };
}

export function bindFile(originalBuffer, loaderBuffer, stubPath, options = {}) {
  return bindExe(originalBuffer, loaderBuffer, loadStub(stubPath), options);
}

export function bindFile32(originalBuffer, loaderBuffer, stub32Path) {
  return bindExe32(originalBuffer, loaderBuffer, fs.readFileSync(stub32Path));
}
