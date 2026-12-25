// language: JavaScript (ESM), file: tools/atrest.mjs
// Cifra em repouso do painel: chave AES-256-GCM aleatoria, guardada protegida
// por DPAPI do usuario (tools/dpapi.exe). Campos sensiveis vao para o SQLite
// como "enc:v1:<base64 nonce|tag|ciphertext>"; backups viram arquivos .enc.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const PREFIXO = 'enc:v1:';
const IS_WIN = process.platform === 'win32';
let CHAVE = null;
let CHAVE_BACKUP = null;
let DPAPI = null;
let DIR = null;

function dpapi(args, timeout = 15000) {
  const r = spawnSync(DPAPI, args, { windowsHide: true, timeout, encoding: 'utf8' });
  return r.status === 0;
}

export function init(data_dir) {
  DIR = data_dir;
  if (IS_WIN) {
    DPAPI = path.join(path.dirname(fileURLToPath(import.meta.url)), 'dpapi.exe');
    if (!fs.existsSync(DPAPI)) throw new Error('dpapi.exe ausente em tools/');
  }
  fs.mkdirSync(DIR, { recursive: true });

  const carregar_ou_criar = (arquivo) => {
    const caminho = path.join(DIR, arquivo);
    const temp = path.join(DIR, `${arquivo}.tmp-${process.pid}`);
    if (fs.existsSync(caminho)) {
      let bruto;
      if (IS_WIN) {
        if (!dpapi(['unprotect', caminho, temp])) throw new Error(`DPAPI: nao consegui abrir ${arquivo}`);
        bruto = fs.readFileSync(temp);
        fs.rmSync(temp, { force: true });
      } else {
        // Linux: chave crua 32 bytes, protegida por permissao 0600 do arquivo.
        bruto = fs.readFileSync(caminho);
      }
      if (bruto.length !== 32) throw new Error(`${arquivo} com tamanho invalido`);
      return bruto;
    }
    const nova = crypto.randomBytes(32);
    if (IS_WIN) {
      fs.writeFileSync(temp, nova);
      if (!dpapi(['protect', temp, caminho])) {
        fs.rmSync(temp, { force: true });
        throw new Error(`DPAPI: nao consegui proteger ${arquivo}`);
      }
      fs.rmSync(temp, { force: true });
    } else {
      fs.writeFileSync(caminho, nova, { mode: 0o600 });
    }
    return nova;
  };

  const existia = fs.existsSync(path.join(DIR, 'atrest.key'));
  const existia_backup = fs.existsSync(path.join(DIR, 'backup.key'));
  CHAVE = carregar_ou_criar('atrest.key');
  CHAVE_BACKUP = carregar_ou_criar('backup.key');
  return { criada: !existia, backup_criada: !existia_backup };
}

export function chave_mestra() { return CHAVE ? Buffer.from(CHAVE) : null; }

export function pronto() {
  return CHAVE !== null;
}

export function eh_cifrado(valor) {
  return typeof valor === 'string' && valor.startsWith(PREFIXO);
}

export function enc(valor) {
  if (valor === null || valor === undefined) return valor;
  const texto = String(valor);
  if (eh_cifrado(texto)) return texto;
  const nonce = crypto.randomBytes(12);
  const cifra = crypto.createCipheriv('aes-256-gcm', CHAVE, nonce);
  const ct = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
  const tag = cifra.getAuthTag();
  return PREFIXO + Buffer.concat([nonce, tag, ct]).toString('base64');
}

export function enc_lookup(valor) {
  if (valor === null || valor === undefined) return valor;
  const texto = String(valor);
  if (eh_cifrado(texto)) return texto;
  // nonce deterministico (HMAC) para permitir busca por igualdade no banco
  const nonce = crypto.createHmac('sha256', CHAVE).update('lookup:' + texto).digest().subarray(0, 12);
  const cifra = crypto.createCipheriv('aes-256-gcm', CHAVE, nonce);
  const ct = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
  const tag = cifra.getAuthTag();
  return PREFIXO + Buffer.concat([nonce, tag, ct]).toString('base64');
}

export function dec(valor) {
  if (typeof valor !== 'string' || !eh_cifrado(valor)) return valor;
  try {
    const bruto = Buffer.from(valor.slice(PREFIXO.length), 'base64');
    const nonce = bruto.subarray(0, 12);
    const tag = bruto.subarray(12, 28);
    const ct = bruto.subarray(28);
    const decifra = crypto.createDecipheriv('aes-256-gcm', CHAVE, nonce);
    decifra.setAuthTag(tag);
    return Buffer.concat([decifra.update(ct), decifra.final()]).toString('utf8');
  } catch {
    return valor;  // valor antigo/estranho: devolve como esta em vez de sumir
  }
}

export function enc_arquivo(origem, destino) {
  const nonce = crypto.randomBytes(12);
  const cifra = crypto.createCipheriv('aes-256-gcm', CHAVE_BACKUP, nonce);
  const bruto = fs.readFileSync(origem);
  const ct = Buffer.concat([cifra.update(bruto), cifra.final()]);
  const tag = cifra.getAuthTag();
  fs.writeFileSync(destino, Buffer.concat([Buffer.from('2PENC1'), nonce, tag, ct]));
}

export function enc_arquivo_mestre(origem, destino) {
  const nonce = crypto.randomBytes(12);
  const cifra = crypto.createCipheriv('aes-256-gcm', CHAVE, nonce);
  const bruto = fs.readFileSync(origem);
  const ct = Buffer.concat([cifra.update(bruto), cifra.final()]);
  const tag = cifra.getAuthTag();
  fs.writeFileSync(destino, Buffer.concat([Buffer.from('2PENC1'), nonce, tag, ct]));
}

export function dec_buffer(bruto) {
  if (bruto.subarray(0, 6).toString() !== '2PENC1') throw new Error('buffer nao cifrado');
  const nonce = bruto.subarray(6, 18);
  const tag = bruto.subarray(18, 34);
  const ct = bruto.subarray(34);
  const decifra = crypto.createDecipheriv('aes-256-gcm', CHAVE, nonce);
  decifra.setAuthTag(tag);
  return Buffer.concat([decifra.update(ct), decifra.final()]);
}

// Backup usa chave propria (backup.key); fallback para a chave-mestra antiga
// mantem backups legados legiveis.
export function decifrar_backup_buffer(bruto) {
  if (bruto.subarray(0, 6).toString() !== '2PENC1') throw new Error('backup nao cifrado');
  const nonce = bruto.subarray(6, 18);
  const tag = bruto.subarray(18, 34);
  const ct = bruto.subarray(34);
  const tentar = (chave) => {
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', chave, nonce);
      d.setAuthTag(tag);
      return Buffer.concat([d.update(ct), d.final()]);
    } catch {
      return null;
    }
  };
  const r1 = tentar(CHAVE_BACKUP);
  if (r1) return r1;
  const r2 = tentar(CHAVE);
  if (r2) return r2;
  throw new Error('backup nao decifra com as chaves atuais');
}

export function dec_arquivo(origem, destino) {
  fs.writeFileSync(destino, decifrar_backup_buffer(fs.readFileSync(origem)));
}

// Rotaciona a chave-mestra (banco/campos). A chave de backup fica separada.
export function nova_chave(data_dir) {
  const nova = crypto.randomBytes(32);
  const temp = path.join(data_dir, `atrest.new-${process.pid}`);
  const alvo = path.join(data_dir, 'atrest.key');
  if (IS_WIN) {
    fs.writeFileSync(temp, nova);
    if (!dpapi(['protect', temp, alvo])) {
      fs.rmSync(temp, { force: true });
      throw new Error('DPAPI: nao consegui gravar atrest.key rotacionada');
    }
    fs.rmSync(temp, { force: true });
  } else {
    fs.writeFileSync(alvo, nova, { mode: 0o600 });
  }
  CHAVE = nova;
  return nova;
}

// Escrow da chave: exporta a chave-mestra embrulhada com senha (scrypt) para
// backup/recuperacao em outra maquina, e importa de volta para o DPAPI local.
export function exportar_chave(senha, destino) {
  if (!CHAVE) throw new Error('chave nao carregada');
  const salt = crypto.randomBytes(16);
  const nonce = crypto.randomBytes(12);
  const k = crypto.scryptSync(String(senha), salt, 32, { N: 16384, r: 8, p: 1 });
  const c = crypto.createCipheriv('aes-256-gcm', k, nonce);
  const ct = Buffer.concat([c.update(CHAVE), c.final()]);
  fs.writeFileSync(destino, JSON.stringify({
    v: 1, kdf: 'scrypt', salt: salt.toString('base64'), nonce: nonce.toString('base64'),
    tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64'),
  }));
}

export function importar_chave(origem, senha, data_dir) {
  const j = JSON.parse(fs.readFileSync(origem, 'utf8'));
  const salt = Buffer.from(j.salt, 'base64');
  const nonce = Buffer.from(j.nonce, 'base64');
  const tag = Buffer.from(j.tag, 'base64');
  const ct = Buffer.from(j.ct, 'base64');
  const k = crypto.scryptSync(String(senha), salt, 32, { N: 16384, r: 8, p: 1 });
  const d = crypto.createDecipheriv('aes-256-gcm', k, nonce);
  d.setAuthTag(tag);
  const chave = Buffer.concat([d.update(ct), d.final()]);
  if (chave.length !== 32) throw new Error('chave invalida');
  const tmp = path.join(data_dir, `atrest.import-${process.pid}`);
  const alvo = path.join(data_dir, 'atrest.key');
  if (IS_WIN) {
    fs.writeFileSync(tmp, chave);
    if (!dpapi(['protect', tmp, alvo])) {
      fs.rmSync(tmp, { force: true });
      throw new Error('DPAPI protect falhou');
    }
    fs.rmSync(tmp, { force: true });
  } else {
    fs.writeFileSync(alvo, chave, { mode: 0o600 });
  }
  CHAVE = Buffer.from(chave);
}

// Variantes com chave explicita (usadas na rotacao de chave do vault).
export function enc_com(chave, valor) {
  if (valor === null || valor === undefined) return valor;
  const texto = String(valor);
  if (eh_cifrado(texto)) return texto;
  const nonce = crypto.randomBytes(12);
  const cifra = crypto.createCipheriv('aes-256-gcm', chave, nonce);
  const ct = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
  return PREFIXO + Buffer.concat([nonce, cifra.getAuthTag(), ct]).toString('base64');
}

export function enc_lookup_com(chave, valor) {
  if (valor === null || valor === undefined) return valor;
  const texto = String(valor);
  if (eh_cifrado(texto)) return texto;
  const nonce = crypto.createHmac('sha256', chave).update('lookup:' + texto).digest().subarray(0, 12);
  const cifra = crypto.createCipheriv('aes-256-gcm', chave, nonce);
  const ct = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
  return PREFIXO + Buffer.concat([nonce, cifra.getAuthTag(), ct]).toString('base64');
}

export function dec_com(chave, valor) {
  if (typeof valor !== 'string' || !eh_cifrado(valor)) return valor;
  try {
    const bruto = Buffer.from(valor.slice(PREFIXO.length), 'base64');
    const nonce = bruto.subarray(0, 12);
    const tag = bruto.subarray(12, 28);
    const ct = bruto.subarray(28);
    const decifra = crypto.createDecipheriv('aes-256-gcm', chave, nonce);
    decifra.setAuthTag(tag);
    return Buffer.concat([decifra.update(ct), decifra.final()]).toString('utf8');
  } catch {
    return valor;
  }
}
