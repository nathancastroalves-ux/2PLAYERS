// language: JavaScript (ES module), file: painel/worker/proxy.js
// 2Players — Worker unico que faz tres coisas:
//
//  1) URL FIXA E GRATUITA: https://2players.SEU-SUBDOMINIO.workers.dev
//     Le a ultima URL publicada no rendezvous e repassa tudo (HTML, API,
//     cookies) para o tunel atual. O link do operador nunca muda.
//
//  2) NUVEM DE ESTADO: /sync/push e /sync/pull guardam lista de maquinas,
//     aberturas, lapides e historico de IP no D1. Qualquer PC que abrir o
//     painel puxa daqui — inclusive um PC formatado, sem pasta data\.
//     Nada aqui apaga: push e merge, e alvo so sai com lapide do operador.
//
//  3) RENDEZVOUS: /rendezvous guarda a URL viva do painel. O agente usa isso
//     como segundo canal de descoberta; se o ntfy estiver bloqueado no pais
//     do alvo, o Worker responde.
//
// Deploy: dash.cloudflare.com -> Workers & Pages -> Create -> Worker -> cola
// este arquivo -> Deploy. Depois crie o banco D1 e ligue como binding "DB".
// Sem cartao, sem dominio, sem CLI.

// Nada de topico ou token padrao no codigo. Os dois vem do ambiente do Worker
// (Settings -> Variables): RENDEZVOUS_TOPIC e SYNC_TOKEN. Sem SYNC_TOKEN o
// Worker recusa tudo; sem RENDEZVOUS_TOPIC ele nao consulta servico publico
// nenhum - a URL vem do D1 ou de TUNNEL_URL.
const CACHE_KEY = 'https://2players.internal/current-tunnel';
const CACHE_TTL_SECONDS = 45;

function rendezvous_topic(env) {
  return String((env && env.RENDEZVOUS_TOPIC) || '').trim();
}

let schema_ready = false;

async function ensure_schema(env) {
  if (!env || !env.DB || schema_ready) return Boolean(env && env.DB);
  await env.DB.batch([
    env.DB.prepare(
      'CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, payload TEXT NOT NULL, last_seen INTEGER NOT NULL)'
    ),
    env.DB.prepare(
      'CREATE TABLE IF NOT EXISTS opens (key TEXT PRIMARY KEY, payload TEXT NOT NULL, seen_at INTEGER NOT NULL)'
    ),
    env.DB.prepare(
      'CREATE TABLE IF NOT EXISTS tombstones (id TEXT PRIMARY KEY, payload TEXT NOT NULL, deleted_at INTEGER NOT NULL)'
    ),
    env.DB.prepare(
      'CREATE TABLE IF NOT EXISTS ip_history (key TEXT PRIMARY KEY, payload TEXT NOT NULL, seen_at INTEGER NOT NULL)'
    ),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)'),
  ]);
  schema_ready = true;
  return true;
}

function authorized(request, env, url) {
  const expected = String((env && env.SYNC_TOKEN) || '');
  if (!expected) return false;
  const supplied =
    url.searchParams.get('token') || request.headers.get('x-sync-token') || '';
  return supplied === expected;
}

async function stored_rendezvous(env) {
  if (!(await ensure_schema(env))) return null;
  try {
    const row = await env.DB.prepare('SELECT value FROM meta WHERE key = ?')
      .bind('rendezvous')
      .first();
    if (!row || !row.value) return null;
    return JSON.parse(row.value);
  } catch {
    return null;
  }
}

async function discover_tunnel(env) {
  // 1: o que o painel gravou no D1 (mais novo e mais confiavel)
  const stored = await stored_rendezvous(env);
  if (stored && /^https:\/\//.test(stored.url || '')) {
    return String(stored.url).replace(/\/+$/, '');
  }

  // 2: cache curto na borda
  const cached = await caches.default.match(CACHE_KEY);
  if (cached) {
    const text = await cached.text();
    if (text) return text;
  }

  // 3: override manual (env TUNNEL_URL)
  if (env && env.TUNNEL_URL && /^https:\/\//.test(env.TUNNEL_URL)) {
    return env.TUNNEL_URL.replace(/\/+$/, '');
  }

  // 4: ultimo recurso, ntfy publico - so se o operador configurou um topico.
  // Sem topico o Worker nunca fala com servico de terceiro.
  const topic = rendezvous_topic(env);
  if (!topic) return '';
  try {
    const response = await fetch(`https://ntfy.sh/${encodeURIComponent(topic)}/json?poll=1&since=2h`, {
      headers: { 'User-Agent': '2players-proxy' },
      cf: { cacheTtl: 0 },
    });
    if (!response.ok) return '';
    const body = await response.text();
    const matches = [...body.matchAll(/"message":"(https:\/\/[^"]+)"/g)];
    if (!matches.length) return '';
    const url = matches[matches.length - 1][1].replace(/\/+$/, '');
    await caches.default.put(
      CACHE_KEY,
      new Response(url, { headers: { 'Cache-Control': `max-age=${CACHE_TTL_SECONDS}` } })
    );
    return url;
  } catch {
    return '';
  }
}

function offline_page(tunnel) {
  return new Response(
    `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>2Players</title>
<style>
:root{color-scheme:dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;color:#eaf0f8;
font:14px system-ui,"Segoe UI",Inter,sans-serif;
background:radial-gradient(900px 520px at 10% -10%,rgba(59,130,246,.22),transparent 62%),#070a10}
.box{max-width:520px;padding:34px;border-radius:20px;line-height:1.65;
background:linear-gradient(165deg,rgba(255,255,255,.075),rgba(255,255,255,.03));
border:1px solid rgba(255,255,255,.1);backdrop-filter:blur(24px);box-shadow:0 30px 70px rgba(0,0,0,.55)}
.brand{display:flex;align-items:center;gap:11px;margin-bottom:18px}
.mark{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;
background:linear-gradient(145deg,#60a5fa,#3b82f6 55%,#1d4ed8);font-weight:800;font-size:13px;color:#fff;
box-shadow:0 8px 24px rgba(59,130,246,.45)}
b{font-size:16px}h1,.brand span{letter-spacing:.16em;text-transform:uppercase;font-size:10.5px;color:#5d6779}
p{color:#8b97ab;margin:0 0 12px}
code{background:rgba(3,5,9,.8);padding:2px 7px;border-radius:5px;color:#93c5fd}
</style></head><body><div class="box">
<div class="brand"><div class="mark">2P</div><div><b>2Players</b><br><span>control</span></div></div>
<p>O painel nao esta respondendo agora.</p>
<p>O PC que hospeda esta desligado ou o tunel caiu. O Worker esta de pe — ele nao
achou uma URL viva no rendezvous neste minuto.</p>
<p>Ligue o PC e rode <code>PAINEL.bat</code> e <code>TUNEL.bat</code>. Esta pagina se
atualiza sozinha em menos de um minuto.</p>
<p style="font-size:12px;color:#5d6779">ultima URL vista: ${tunnel ? tunnel.replace(/</g, '&lt;') : 'nenhuma'}</p>
</div></body></html>`,
    {
      status: 503,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
    }
  );
}

async function handle_rendezvous_push(request, env) {
  if (!(await ensure_schema(env))) {
    return Response.json({ ok: false, error: 'binding DB ausente' }, { status: 501 });
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json({ ok: false, error: 'json invalido' }, { status: 400 });
  }
  const url = String(body.url || '');
  const seq = Number(body.seq) || 0;
  if (!/^https:\/\//.test(url)) {
    return Response.json({ ok: false, error: 'url invalida' }, { status: 400 });
  }
  // so avanca: sequencia menor (publicacao atrasada de outro PC) nao volta
  const current = await stored_rendezvous(env);
  if (current && Number(current.seq) > seq) {
    return Response.json({ ok: true, kept: true, seq: Number(current.seq) });
  }
  await env.DB.prepare(
    'INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  )
    .bind('rendezvous', JSON.stringify({ url, seq, at: Number(body.at) || Date.now() }))
    .run();
  await caches.default.put(
    CACHE_KEY,
    new Response(url.replace(/\/+$/, ''), {
      headers: { 'Cache-Control': `max-age=${CACHE_TTL_SECONDS}` },
    })
  );
  return Response.json({ ok: true, url, seq });
}

async function handle_push(request, env) {
  if (!(await ensure_schema(env))) {
    return Response.json({ ok: false, error: 'binding DB ausente' }, { status: 501 });
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json({ ok: false, error: 'json invalido' }, { status: 400 });
  }

  const statements = [];

  // lapides primeiro: apagar no painel tem que valer em todo PC
  for (const grave of body.tombstones || []) {
    if (!grave || !grave.id) continue;
    statements.push(
      env.DB.prepare(
        'INSERT INTO tombstones (id, payload, deleted_at) VALUES (?, ?, ?) ' +
        'ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, deleted_at = excluded.deleted_at'
      ).bind(String(grave.id), JSON.stringify(grave), Number(grave.deleted_at) || 0)
    );
    statements.push(
      env.DB.prepare('DELETE FROM agents WHERE id = ?').bind(String(grave.id))
    );
  }

  for (const agent of body.agents || []) {
    if (!agent || !agent.id) continue;
    statements.push(
      env.DB.prepare(
        'INSERT INTO agents (id, payload, last_seen) VALUES (?, ?, ?) ' +
        'ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, last_seen = excluded.last_seen ' +
        'WHERE excluded.last_seen >= agents.last_seen'
      ).bind(String(agent.id), JSON.stringify(agent), Number(agent.last_seen) || 0)
    );
  }
  for (const open of body.opens || []) {
    if (!open || !open.agent_id) continue;
    const key = `${open.agent_id}:${open.install_date || ''}`;
    statements.push(
      env.DB.prepare(
        'INSERT INTO opens (key, payload, seen_at) VALUES (?, ?, ?) ' +
        'ON CONFLICT(key) DO NOTHING'
      ).bind(key, JSON.stringify(open), Number(open.seen_at) || 0)
    );
  }
  for (const row of body.ip_history || []) {
    if (!row || !row.agent_id || !row.ip) continue;
    const key = `${row.agent_id}:${row.ip}`;
    statements.push(
      env.DB.prepare(
        'INSERT INTO ip_history (key, payload, seen_at) VALUES (?, ?, ?) ' +
        'ON CONFLICT(key) DO NOTHING'
      ).bind(key, JSON.stringify(row), Number(row.seen_at) || 0)
    );
  }

  if (statements.length) {
    // D1 aceita ate 100 statements por batch; fatia para nao estourar
    for (let i = 0; i < statements.length; i += 80) {
      await env.DB.batch(statements.slice(i, i + 80));
    }
  }
  return Response.json({
    ok: true,
    agents: (body.agents || []).length,
    opens: (body.opens || []).length,
    tombstones: (body.tombstones || []).length,
    ip_history: (body.ip_history || []).length,
  });
}

async function handle_pull(env) {
  if (!(await ensure_schema(env))) {
    return Response.json(
      { ok: false, error: 'binding DB ausente', agents: [], opens: [], tombstones: [], ip_history: [] },
      { status: 501 }
    );
  }
  const agents = await env.DB.prepare('SELECT payload FROM agents').all();
  const opens = await env.DB.prepare('SELECT payload FROM opens').all();
  const tombstones = await env.DB.prepare('SELECT payload FROM tombstones').all();
  const ip_history = await env.DB.prepare('SELECT payload FROM ip_history').all();
  const parse = (rows) =>
    (rows.results || [])
      .map((row) => {
        try {
          return JSON.parse(row.payload);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  return Response.json({
    ok: true,
    agents: parse(agents),
    opens: parse(opens),
    tombstones: parse(tombstones),
    ip_history: parse(ip_history),
    at: Date.now(),
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/rendezvous') {
      if (!authorized(request, env, url)) {
        return Response.json({ ok: false, error: 'unauthorized' }, { status: 401 });
      }
      if (request.method === 'POST') return handle_rendezvous_push(request, env);
      const stored = await stored_rendezvous(env);
      return Response.json({
        ok: Boolean(stored && stored.url),
        url: (stored && stored.url) || '',
        seq: (stored && stored.seq) || 0,
        at: (stored && stored.at) || 0,
      });
    }
    if (url.pathname === '/sync/push') {
      if (!authorized(request, env, url)) {
        return Response.json({ ok: false, error: 'unauthorized' }, { status: 401 });
      }
      return handle_push(request, env);
    }
    if (url.pathname === '/sync/pull') {
      if (!authorized(request, env, url)) {
        return Response.json({ ok: false, error: 'unauthorized' }, { status: 401 });
      }
      return handle_pull(env);
    }
    if (url.pathname === '/sync/health') {
      const ready = await ensure_schema(env);
      const tunnel = await discover_tunnel(env);
      return Response.json({ ok: true, db: ready, tunnel: tunnel || null, at: Date.now() });
    }

    // --- tudo o mais: proxy para o tunel atual
    const tunnel = await discover_tunnel(env);
    if (!tunnel) return offline_page('');

    let target;
    try {
      target = new URL(tunnel);
    } catch {
      return offline_page('');
    }
    target.pathname = url.pathname;
    target.search = url.search;

    const headers = new Headers(request.headers);
    headers.delete('host');
    headers.set('X-Forwarded-Host', url.host);
    headers.set('X-Forwarded-Proto', url.protocol.replace(':', ''));

    try {
      const response = await fetch(target.toString(), {
        method: request.method,
        headers,
        redirect: 'manual',
        body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
      });
      const out = new Headers(response.headers);
      out.delete('content-encoding');
      out.set('Cache-Control', 'no-store');
      return new Response(response.body, { status: response.status, headers: out });
    } catch {
      return offline_page(tunnel);
    }
  },
};
