// language: JavaScript (ESM), file: tools/test-abe-debugger.mjs
// Mede a segunda via do ABE (hardware breakpoint/debugger, sem COM/injecao).
// Requer perfil Chrome com app_bound_encrypted_key e cookies v20 e o navegador
// FECHADO (a via usa o perfil default e nao mata mais instancias do usuario).
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

function browsers_abertos() {
  const r = spawnSync('tasklist', ['/FI', 'IMAGENAME eq chrome.exe', '/NH'], { encoding: 'utf8' });
  const e = spawnSync('tasklist', ['/FI', 'IMAGENAME eq msedge.exe', '/NH'], { encoding: 'utf8' });
  return `${r.stdout || ''}\n${e.stdout || ''}`.split(/\r?\n/).filter((l) => /chrome\.exe|msedge\.exe/i.test(l)).length;
}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const AGENTE = path.resolve(HERE, '..', '..', 'SOURCE 2PLAYERS');
const exe = path.join(AGENTE, process.env.ABE_EXE || 'test_abe_v20.exe');
const browser = process.env.ABE_BROWSER || 'chrome';
const env = {
  ...process.env, NEXUS_LEGACY_C2: '1', NEXUS_REQUIRE_DESKTOP: '0',
  GRABBER_ABE_DEBUGGER: '1',
  GRABBER_ABE_BROWSER: browser,
};
delete env.GRABBER_ABE_TRACE;
const r = spawnSync(exe, [], { cwd: AGENTE, env, encoding: 'utf8', timeout: 180000 });
const linhas = String(r.stdout || '').split(/\r?\n/).filter((l) => l.trim().startsWith('{'));
let json = null;
for (let i = linhas.length - 1; i >= 0; --i) {
  try { json = JSON.parse(linhas[i]); break; } catch { /* tenta anterior */ }
}
let ok = 0, falhas = 0;
function check(n, c, d = '') {
  if (c) { ++ok; console.log(`  ok   ${n}${d ? '  (' + d + ')' : ''}`); }
  else { ++falhas; console.log(`  FAIL ${n}${d ? '  (' + d + ')' : ''}`); }
}
check('harness respondeu JSON', Boolean(json), (r.stderr || r.stdout || '').slice(0, 120));
if (json && /navegador aberto/.test(String(json.error || ''))) {
  // Navegador do usuario aberto: a via debugger tem de recusar SEM matar.
  const depois = browsers_abertos();
  check('recusa com navegador aberto', true, String(json.error));
  check('nao mata o navegador do usuario', depois > 0, `${depois} processo(s) vivo(s)`);
  console.log(`\n${ok} ok, ${falhas} falha(s)`);
  process.exit(falhas ? 1 : 0);
}
if (json) {
  check('metodo debugger', json.metodo === 'debugger', String(json.metodo || '-'));
  check('ok', json.ok === true, String(json.error || ''));
  check('decifrou cookies v20', (json.decifrados || 0) > 0, `decifrados=${json.decifrados}`);
  check('header SHA256 confere', json.header_sha256 === json.decifrados,
        `${json.header_sha256}/${json.decifrados}`);
  check('chave de 32 bytes em hex', typeof json.chave === 'string' && json.chave.length === 64);
  check('controle negativo recusado', String(json.antes || '').length > 4, String(json.antes || ''));
}
console.log(`\n${ok} ok, ${falhas} falha(s)`);
process.exit(falhas ? 1 : 0);
