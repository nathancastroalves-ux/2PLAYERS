// language: JavaScript (ESM), file: painel/tools/vt-gate.mjs
// Portao de deteccao no CI: mede o build no VirusTotal e reprova se piorar.
//
//   node tools/vt-gate.mjs "..\SOURCE 2PLAYERS\STAGE1.exe" --limite 4
//   VT_API_KEY=... node tools/vt-gate.mjs arquivo.exe --baseline
//
// Sem chave, sai com 2 (nao finge que mediu). Com a chave, usa a API publica
// gratuita: 4 requisicoes/minuto, 500/dia - suficiente para um gate por build.
//
// O historico fica em tools/vt-historico.json: cada build guarda hash, data e
// placar. O gate compara com o melhor placar anterior e falha quando o numero
// de deteccoes sobe.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HISTORICO = path.join(HERE, 'vt-historico.json');
const API = 'https://www.virustotal.com/api/v3';

function ler_argumentos(argv) {
  const opcoes = { arquivo: '', limite: null, baseline: false, chave: process.env.VT_API_KEY || '' };
  for (let i = 0; i < argv.length; ++i) {
    const arg = argv[i];
    if (arg === '--limite') opcoes.limite = Number(argv[++i]);
    else if (arg === '--baseline') opcoes.baseline = true;
    else if (arg === '--chave') opcoes.chave = argv[++i];
    else if (!arg.startsWith('--') && !opcoes.arquivo) opcoes.arquivo = arg;
  }
  return opcoes;
}

function historico_ler() {
  try {
    return JSON.parse(fs.readFileSync(HISTORICO, 'utf8'));
  } catch {
    return { builds: [] };
  }
}

function historico_gravar(dados) {
  fs.writeFileSync(HISTORICO, JSON.stringify(dados, null, 2));
}

async function vt(url, chave, init = {}) {
  const response = await fetch(API + url, {
    ...init,
    headers: { 'x-apikey': chave, ...(init.headers || {}) },
  });
  const texto = await response.text();
  let corpo = null;
  try { corpo = JSON.parse(texto); } catch { /* resposta nao-JSON */ }
  return { status: response.status, corpo, texto };
}

function placar(corpo) {
  const stats = (corpo && corpo.data && corpo.data.attributes && corpo.data.attributes.last_analysis_stats) || null;
  if (!stats) return null;
  const maliciosos = Number(stats.malicious || 0) + Number(stats.suspicious || 0);
  const total = Object.values(stats).reduce((soma, valor) => soma + Number(valor || 0), 0);
  return { maliciosos, total, stats };
}

async function esperar_analise(hash, chave, limite_ms = 10 * 60 * 1000) {
  const inicio = Date.now();
  while (Date.now() - inicio < limite_ms) {
    const r = await vt('/files/' + hash, chave);
    if (r.status === 200) {
      const p = placar(r.corpo);
      if (p) return p;
    }
    await new Promise((resolver) => setTimeout(resolver, 20_000));
  }
  return null;
}

async function main() {
  const { arquivo, limite, baseline, chave } = ler_argumentos(process.argv.slice(2));
  if (!arquivo || !fs.existsSync(arquivo)) {
    console.log('[erro] arquivo inexistente:', arquivo || '(vazio)');
    process.exit(2);
  }
  if (!chave) {
    console.log('[gate] sem VT_API_KEY: nao mediu. Defina a chave (conta gratuita) e rode de novo.');
    process.exit(2);
  }

  const dados = fs.readFileSync(arquivo);
  const hash = crypto.createHash('sha256').update(dados).digest('hex');
  console.log(`arquivo : ${path.basename(arquivo)}`);
  console.log(`sha256  : ${hash}`);

  let resultado = await vt('/files/' + hash, chave);
  let p = resultado.status === 200 ? placar(resultado.corpo) : null;

  if (!p) {
    console.log('estado  : nao analisado ainda, enviando uma vez');
    const form = new FormData();
    form.append('file', new Blob([dados]), path.basename(arquivo));
    const envio = await vt('/files', chave, { method: 'POST', body: form });
    if (envio.status !== 200) {
      console.log(`[erro] envio recusado: HTTP ${envio.status} ${(envio.corpo && envio.corpo.error && envio.corpo.error.message) || ''}`);
      process.exit(2);
    }
    p = await esperar_analise(hash, chave);
  }

  if (!p) {
    console.log('[gate] analise nao terminou a tempo');
    process.exit(2);
  }

  const historico = historico_ler();
  const melhor = historico.builds.reduce(
    (menor, item) => (menor === null || item.maliciosos < menor ? item.maliciosos : menor),
    null
  );
  console.log(`placar  : ${p.maliciosos}/${p.total} (melhor anterior: ${melhor === null ? '-' : melhor})`);

  historico.builds.push({
    arquivo: path.basename(arquivo),
    sha256: hash,
    maliciosos: p.maliciosos,
    total: p.total,
    at: new Date().toISOString(),
    stats: p.stats,
  });
  if (historico.builds.length > 200) historico.builds = historico.builds.slice(-200);
  historico_gravar(historico);

  const teto = Number.isFinite(limite) ? limite : (melhor === null ? 5 : melhor);
  if (baseline) {
    console.log('[gate] baseline gravado (sem veredito)');
    process.exit(0);
  }
  if (p.maliciosos > teto) {
    console.log(`[gate] REPROVADO: ${p.maliciosos} > ${teto}`);
    process.exit(1);
  }
  console.log(`[gate] APROVADO: ${p.maliciosos} <= ${teto}`);
}

await main();
