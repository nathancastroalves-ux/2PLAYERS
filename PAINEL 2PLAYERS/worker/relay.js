// 2PLAYERS relay permanente (Cloudflare Worker, plano free).
// Proxy HTTP + WebSocket para o backend fixo (BACKEND). Sem D1 e sem conta
// de dominio: use o subdominio workers.dev.
//
// Deploy: Workers & Pages -> Create Worker -> colar -> Settings -> Variables:
//   BACKEND = https://189-11-190-232.sslip.io
// Depois use a URL https://2players.<seu-sub>.workers.dev como endpoint publico.
export default {
  async fetch(request, env) {
    const backend = String((env && env.BACKEND) || '').replace(/\/+$/, '');
    if (!backend) {
      return new Response('BACKEND nao configurado', { status: 500 });
    }
    let target;
    try {
      target = new URL(backend);
    } catch {
      return new Response('BACKEND invalido', { status: 500 });
    }
    const incoming = new URL(request.url);
    target.pathname = incoming.pathname;
    target.search = incoming.search;

    const headers = new Headers(request.headers);
    headers.set('X-Forwarded-Host', incoming.host);
    headers.set('X-Forwarded-Proto', incoming.protocol.replace(':', ''));

    const init = {
      method: request.method,
      headers,
      redirect: 'manual',
    };
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      init.body = request.body;
    }
    try {
      // O fetch com Upgrade: websocket devolve a resposta 101 e o tunel de
      // WebSocket e devolvido direto (nao recriar Response).
      const response = await fetch(target.toString(), init);
      if (String(request.headers.get('Upgrade') || '').toLowerCase() === 'websocket' ||
          response.status === 101) {
        return response;
      }
      const output = new Headers(response.headers);
      output.set('Cache-Control', 'no-store');
      return new Response(response.body, { status: response.status, headers: output });
    } catch {
      return new Response('relay offline', { status: 502 });
    }
  },
};
