// language: JavaScript (ESM), file: tools/c2_panel.mjs
// Lado painel do canal C2: ECDH P-256 por agente, chave = SHA-256(segredo),
// AES-256-GCM. Sessoes vivem em memoria; reinicio do painel so forca novo
// handshake no proximo heartbeat (o agente reenvia kx quando nao tem sid).
import crypto from 'node:crypto';

const sessoes = new Map();  // agent_id -> { chave, sid, visto }
const TTL_MS = 24 * 60 * 60 * 1000;

function expirar() {
  const agora = Date.now();
  for (const [id, s] of sessoes) {
    if (agora - s.visto > TTL_MS) sessoes.delete(id);
  }
}

// Recebe a publica do agente (base64, ponto 0x04||X||Y) e devolve a publica do
// painel + sid. A chave nunca sai do processo.
export function handshake(agent_id, pub_b64) {
  try {
    const pub = Buffer.from(String(pub_b64 || ''), 'base64');
    if (pub.length !== 65 || pub[0] !== 4) return null;
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    const segredo = ecdh.computeSecret(pub);
    const chave = crypto.createHash('sha256').update(segredo).digest();
    const sid = crypto.randomBytes(12).toString('hex');
    sessoes.set(agent_id, { chave, sid, visto: Date.now() });
    return { pub: ecdh.getPublicKey('base64'), sid };
  } catch {
    return null;
  }
}

export function tem_sessao(agent_id) {
  expirar();
  const s = sessoes.get(agent_id);
  if (!s) return null;
  s.visto = Date.now();
  return s.sid;
}

export function cifrar(agent_id, texto) {
  expirar();
  const s = sessoes.get(agent_id);
  if (!s) return null;
  try {
    const nonce = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', s.chave, nonce);
    const ct = Buffer.concat([c.update(String(texto), 'utf8'), c.final()]);
    return Buffer.concat([nonce, c.getAuthTag(), ct]).toString('base64');
  } catch {
    return null;
  }
}

export function decifrar(agent_id, b64) {
  expirar();
  const s = sessoes.get(agent_id);
  if (!s) return null;
  try {
    const bruto = Buffer.from(String(b64 || ''), 'base64');
    if (bruto.length < 29) return null;
    const d = crypto.createDecipheriv('aes-256-gcm', s.chave, bruto.subarray(0, 12));
    d.setAuthTag(bruto.subarray(12, 28));
    return Buffer.concat([d.update(bruto.subarray(28)), d.final()]).toString('utf8');
  } catch {
    return null;
  }
}

export function sessao_de(agent_id, sid) {
  const s = sessoes.get(agent_id);
  return s && s.sid === sid ? s.sid : null;
}
