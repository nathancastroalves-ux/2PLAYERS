// cdp-probe.mjs — conversa com o Chrome que o painel abriu, para depurar o
// login por token sem relancar o navegador.
//   node cdp-probe.mjs <porta> <token> [--reset]
const port = Number(process.argv[2] || 9576);
const token = process.argv[3] || '';
const reset = process.argv.includes('--reset');

const base = `http://127.0.0.1:${port}`;

async function json(url, options) {
  const r = await fetch(url, options);
  return r.json();
}

async function main() {
  const list = await json(`${base}/json/list`);
  const page = list.find((row) => row.type === 'page' && /discord/.test(row.url || '')) || list[0];
  if (!page) {
    console.log('sem aba');
    return;
  }
  console.log('aba:', page.url);
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  let id = 0;
  const pending = new Map();
  ws.addEventListener('message', (event) => {
    const msg = JSON.parse(String(event.data));
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    entry(msg.result);
  });
  await new Promise((r) => ws.addEventListener('open', r, { once: true }));

  const send = (method, params = {}) => {
    const mid = ++id;
    ws.send(JSON.stringify({ id: mid, method, params }));
    return new Promise((resolve) => pending.set(mid, resolve));
  };
  const evaluate = async (expression) => {
    const res = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    return res && res.result ? res.result.value : undefined;
  };

  await send('Runtime.enable');
  console.log('url atual  :', await evaluate('location.href'));
  console.log('readyState :', await evaluate('document.readyState'));
  console.log('token local:', await evaluate('localStorage.getItem("token")'));
  console.log('chaves     :', await evaluate('JSON.stringify(Object.keys(localStorage))'));

  if (token) {
    const set = await evaluate(
      `localStorage.setItem('token', ${JSON.stringify(JSON.stringify(token))}); localStorage.getItem('token')`
    );
    console.log('gravado    :', set);
    await send('Page.enable');
    await send('Page.navigate', { url: 'https://discord.com/app' });
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 500));
      const href = await evaluate('location.href');
      const tok = await evaluate('localStorage.getItem("token")');
      if (i % 4 === 0) console.log(`  ${i * 0.5}s ->`, href, '| token:', tok ? tok.slice(0, 20) + '…' : 'null');
      if (String(href).includes('/channels')) {
        console.log('LOGADO:', href);
        break;
      }
      if (i === 39) console.log('parou em:', href);
    }
  }
  ws.close();
}

main().catch((error) => console.error(error.message));
