// cdp-diag.mjs — diagnostico do Chromium aberto pelo painel.
//   node cdp-diag.mjs <porta>
const port = Number(process.argv[2] || 9576);
const base = `http://127.0.0.1:${port}`;

async function main() {
  const list = await (await fetch(`${base}/json/list`)).json();
  const page = list.find((row) => row.type === 'page');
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
    const resolve = pending.get(msg.id);
    if (resolve) {
      pending.delete(msg.id);
      resolve(msg);
    }
  });
  await new Promise((resolve) => ws.addEventListener('open', resolve, { once: true }));

  const send = (method, params = {}) => {
    const mid = ++id;
    ws.send(JSON.stringify({ id: mid, method, params }));
    return new Promise((resolve) => pending.set(mid, resolve));
  };
  const show = async (label, expression) => {
    const reply = await send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    const value = reply.result && reply.result.result ? reply.result.result.value : undefined;
    const exc = reply.result && reply.result.exceptionDetails
      ? (reply.result.exceptionDetails.exception && reply.result.exceptionDetails.exception.description) ||
        reply.result.exceptionDetails.text
      : '';
    console.log(label, JSON.stringify(value), exc ? `EXC: ${String(exc).split('\n')[0]}` : '');
  };

  await send('Runtime.enable');
  await show('location      :', 'location.href');
  await show('typeof storage:', 'typeof localStorage');
  await show('setItem       :', '(function(){try{localStorage.setItem("probe","1");return "ok:"+localStorage.getItem("probe")}catch(e){return e.name+": "+e.message}})()');
  await show('cookies on    :', 'navigator.cookieEnabled');
  await show('origin        :', 'location.origin');
  await show('token atual   :', 'localStorage.getItem("token")');
  ws.close();
}

main().catch((error) => console.error(error.message));
