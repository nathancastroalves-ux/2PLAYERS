// language: JavaScript (ESM), file: painel/stream.mjs, runtime: Node 22+ (zero npm)
// Canal ao vivo do painel 2Players.
//
//   agente  --WebSocket(wss)-->  painel  --MJPEG(chunked)-->  navegador
//                    ^  |                     ^   |
//                    |  +--- input/qualidade --+   |
//                    +------- WebSocket do navegador (input + telemetria)
//
// Regra de ouro: nada aqui toca em banco, sync, backup ou boot. So transporte.
// Se qualquer coisa falhar, os caminhos antigos (/api/agent/frame,
// /api/client/screen, /api/client/command) continuam funcionando iguais.

import crypto from 'node:crypto';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_MESSAGE = 9 * 1024 * 1024; // 9 MB: 4K JPEG em q95 passa longe disso
const VIEW_KEEPALIVE_MS = 20_000;
const AGENT_SILENCE_MS = 60_000;

const OP_CONT = 0x0;
const OP_TEXT = 0x1;
const OP_BINARY = 0x2;
const OP_CLOSE = 0x8;
const OP_PING = 0x9;
const OP_PONG = 0xa;

// ------------------------------------------------------------------ websocket

function ws_accept(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}

function ws_frame(opcode, payload) {
  const length = payload.length;
  let header;
  if (length < 126) {
    header = Buffer.alloc(2);
    header[1] = length;
  } else if (length < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(length, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(length), 2);
  }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, payload]);
}

class WsPeer {
  constructor(socket, head, label) {
    this.socket = socket;
    this.label = label || 'ws';
    this.alive = true;
    this.closed = false;
    this.opened_at = Date.now();
    this.last_rx = Date.now();
    this._pending = head && head.length ? [Buffer.from(head)] : [];
    this._fragments = [];
    this._fragment_op = 0;
    this._on_message = () => {};
    this._on_close = () => {};

    try {
      socket.setNoDelay(true);
      socket.setTimeout(0);
      socket.setKeepAlive(true, 15000);
    } catch {
      /* socket ja morto */
    }

    socket.on('data', (chunk) => {
      this.last_rx = Date.now();
      this._pending.push(chunk);
      this._drain();
    });
    socket.on('error', () => this._die());
    socket.on('close', () => this._die());
    socket.on('end', () => this._die());
  }

  on_message(handler) {
    this._on_message = handler;
    return this;
  }

  on_close(handler) {
    this._on_close = handler;
    return this;
  }

  send_text(text) {
    return this._send(OP_TEXT, Buffer.from(String(text), 'utf8'));
  }

  send_binary(buffer) {
    return this._send(OP_BINARY, buffer);
  }

  ping() {
    return this._send(OP_PING, Buffer.alloc(0));
  }

  close(code = 1000, reason = '') {
    if (this.closed) return;
    const payload = Buffer.alloc(2 + Buffer.byteLength(reason));
    payload.writeUInt16BE(code, 0);
    payload.write(reason, 2);
    try {
      this.socket.write(ws_frame(OP_CLOSE, payload));
    } catch {
      /* ignora */
    }
    this.closed = true;
    setTimeout(() => this._die(), 250).unref();
  }

  _send(opcode, payload) {
    if (!this.alive || this.closed || this.socket.destroyed) return false;
    try {
      return this.socket.write(ws_frame(opcode, payload));
    } catch {
      this._die();
      return false;
    }
  }

  _die() {
    if (!this.alive) return;
    this.alive = false;
    this.closed = true;
    try {
      this.socket.destroy();
    } catch {
      /* ignora */
    }
    this._on_close();
  }

  _drain() {
    if (this._pending.length > 1) {
      this._pending = [Buffer.concat(this._pending)];
    }
    const chunk = this._pending[0];
    if (!chunk) return;

    let offset = 0;
    for (;;) {
      if (chunk.length - offset < 2) break;
      const b0 = chunk[offset];
      const b1 = chunk[offset + 1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let length = b1 & 0x7f;
      let cursor = offset + 2;

      if (length === 126) {
        if (chunk.length - cursor < 2) break;
        length = chunk.readUInt16BE(cursor);
        cursor += 2;
      } else if (length === 127) {
        if (chunk.length - cursor < 8) break;
        const big = chunk.readBigUInt64BE(cursor);
        if (big > BigInt(MAX_MESSAGE)) {
          this.close(1009, 'too big');
          return;
        }
        length = Number(big);
        cursor += 8;
      }
      if (length > MAX_MESSAGE) {
        this.close(1009, 'too big');
        return;
      }

      let mask = null;
      if (masked) {
        if (chunk.length - cursor < 4) break;
        mask = chunk.subarray(cursor, cursor + 4);
        cursor += 4;
      }
      if (chunk.length - cursor < length) break;

      const raw = chunk.subarray(cursor, cursor + length);
      offset = cursor + length;

      let payload;
      if (masked && mask) {
        payload = Buffer.allocUnsafe(length);
        for (let i = 0; i < length; i++) {
          payload[i] = raw[i] ^ mask[i & 3];
        }
      } else {
        payload = Buffer.from(raw);
      }

      if (opcode === OP_CLOSE) {
        this.close(1000, '');
        return;
      }
      if (opcode === OP_PING) {
        this._send(OP_PONG, payload);
        continue;
      }
      if (opcode === OP_PONG) continue;

      if (opcode === OP_CONT) {
        this._fragments.push(payload);
        if (!fin) continue;
        const joined = Buffer.concat(this._fragments);
        const op = this._fragment_op;
        this._fragments = [];
        this._fragment_op = 0;
        this._deliver(op, joined);
        continue;
      }
      if (!fin) {
        this._fragment_op = opcode;
        this._fragments = [payload];
        continue;
      }
      this._deliver(opcode, payload);
    }

    this._pending = offset >= chunk.length ? [] : [chunk.subarray(offset)];
  }

  _deliver(opcode, payload) {
    try {
      this._on_message(opcode, payload);
    } catch {
      /* handler nunca derruba o socket */
    }
  }
}

// ------------------------------------------------------------------ utilidades

function decode_json(payload) {
  try {
    const parsed = JSON.parse(payload.toString('utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function clamp(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

// cabecalho binario do frame do agente:
//   [0]    0x01
//   [1..4] seq  (u32 LE)
//   [5..6] w    (u16 LE)
//   [7..8] h    (u16 LE)
//   [9]    qualidade usada (0..100)
//   [10..13] tamanho do jpeg (u32 LE)
export function decode_frame(buffer) {
  if (!buffer || buffer.length < 14 || buffer[0] !== 0x01) return null;
  const seq = buffer.readUInt32LE(1);
  const width = buffer.readUInt16LE(5);
  const height = buffer.readUInt16LE(7);
  const quality = buffer[9];
  const size = buffer.readUInt32LE(10);
  if (size <= 0 || buffer.length < 14 + size) return null;
  return {
    seq,
    width,
    height,
    quality,
    data: buffer.subarray(14, 14 + size),
  };
}

// ------------------------------------------------------------------ hub

export function create_stream(options) {
  const token_ok = options.token_ok;
  const agent_token_ok = options.agent_token_ok || token_ok;
  // isolamento por assinante: o painel injeta a checagem de posse do alvo
  const owns = options.owns || (() => true);
  const log = options.log || (() => {});
  const enqueue = options.enqueue || (() => {});

  // id -> {peer, latest, viewers:Set<WsPeer>, streams:Set<res>, stats, state}
  const agents = new Map();
  // id do alvo -> ultimo frame (mesmo quando o agente esta em HTTP antigo)
  const latest = new Map();

  function agent_slot(id) {
    let slot = agents.get(id);
    if (!slot) {
      slot = {
        peer: null,
        ctrl: null,
        latest: null,
        viewers: new Set(),
        rtc_viewers: new Set(),
        streams: new Set(),
        stats: { fps: 0, kbps: 0, sent: 0, seq: 0, seq_delta: 0, since: Date.now() },
        state: 'ok',
        last_frame_at: 0,
        idle_sent: false,
        pinged_at: 0,
        want_fps: 0,
        want_quality: 0,
        want_scale: 0,
        want_monitor: 0,
      };
      agents.set(id, slot);
    }
    return slot;
  }

  function publish(id, frame) {
    const slot = agent_slot(id);
    slot.latest = frame;
    slot.last_frame_at = Date.now();
    latest.set(id, frame);
    slot.stats.sent += frame.data.length;

    const now = Date.now();
    slot.stats.seq_delta += 1;
    slot.stats.seq = frame.seq;
    const elapsed = now - slot.stats.since;
    if (elapsed >= 1000) {
      slot.stats.fps = Math.round((slot.stats.seq_delta * 1000) / elapsed);
      slot.stats.kbps = Math.round((slot.stats.sent * 8) / elapsed);
      slot.stats.sent = 0;
      slot.stats.seq_delta = 0;
      slot.stats.since = now;
    }

    // MJPEG para todo mundo que esta assistindo este alvo
    for (const res of slot.streams) {
      write_mjpeg(slot, res, frame);
    }
    // telemetria para as abas abertas
    const stat = {
      t: 'stat',
      fps: slot.stats.fps,
      kbps: slot.stats.kbps,
      w: frame.width,
      h: frame.height,
      q: frame.quality,
      state: slot.state,
    };
    for (const peer of slot.viewers) {
      peer.send_text(JSON.stringify(stat));
    }
    // viewers WebRTC: frames e telemetria pelo data channel
    for (const rtc of slot.rtc_viewers) {
      try {
        if (typeof rtc.onFrame === 'function') rtc.onFrame(frame);
        if (typeof rtc.onStat === 'function') rtc.onStat(stat);
      } catch { /* um viewer WebRTC nao derruba o stream */ }
    }
  }

  function write_mjpeg(slot, res, frame) {
    if (!res || res.writableEnded || res.destroyed) {
      slot.streams.delete(res);
      return;
    }
    // backpressure: nunca empilha frame atrasado, so perde o quadro
    if (res.writableLength > 3 * 1024 * 1024) return;
    const head = Buffer.from(
      `--nexusframe\r\nContent-Type: image/jpeg\r\nContent-Length: ${frame.data.length}\r\nX-Seq: ${frame.seq}\r\n\r\n`
    );
    try {
      res.write(head);
      res.write(frame.data);
      res.write('\r\n');
    } catch {
      slot.streams.delete(res);
    }
  }

  function drop_agent(slot, id) {
    if (slot.peer) {
      slot.state = 'off';
      for (const peer of slot.viewers) {
        peer.send_text(JSON.stringify({ t: 'stat', state: 'off', fps: 0, kbps: 0 }));
      }
      slot.peer = null;
    }
    log('stream_agent_offline', id, '');
  }

  function broadcast_config(id) {
    const slot = agents.get(id);
    if (!slot) return;
    const cfg = { t: 'cfg' };
    if (slot.want_fps) cfg.fps = slot.want_fps;
    if (slot.want_quality) cfg.quality = slot.want_quality;
    if (slot.want_scale) cfg.scale = slot.want_scale;
    if (slot.want_monitor) cfg.monitor = slot.want_monitor;
    cfg.watching = slot.streams.size > 0 || slot.viewers.size > 0 || slot.rtc_viewers.size > 0;
    // o canal de video do agente nunca le nada, entao o cfg vai pelo ctrl
    const link = slot.ctrl && slot.ctrl.alive ? slot.ctrl : slot.peer;
    if (link) link.send_text(JSON.stringify(cfg));
    slot.idle_sent = false;
  }

  function attach_agent(peer, id) {
    const slot = agent_slot(id);
    if (slot.peer && slot.peer.alive) {
      // agente reconectou sem o painel perceber: derruba o zumbi
      try {
        slot.peer.close(1000, 'replaced');
      } catch {
        /* ignora */
      }
    }
    slot.peer = peer;
    slot.state = 'ok';
    slot.opened_at = Date.now();
    log('stream_agent_online', id, '');

    peer.on_message((opcode, payload) => {
      if (opcode === OP_BINARY) {
        const frame = decode_frame(payload);
        if (frame) publish(id, frame);
        return;
      }
      const message = decode_json(payload);
      if (message.t === 'hello') {
        slot.state = message.state || 'ok';
        broadcast_config(id);
        for (const viewer of slot.viewers) {
          viewer.send_text(JSON.stringify({
            t: 'stat',
            state: slot.state,
            w: message.w || 0,
            h: message.h || 0,
            fps: 0,
            kbps: 0,
          }));
        }
        return;
      }
      if (message.t === 'state') {
        slot.state = String(message.value || 'ok');
        for (const viewer of slot.viewers) {
          viewer.send_text(JSON.stringify({ t: 'stat', state: slot.state }));
        }
        return;
      }
      if (message.t === 'pong') return;
    });

    peer.on_close(() => {
      if (slot.peer === peer) drop_agent(slot, id);
    });

    peer.send_text(JSON.stringify({ t: 'hello', server: '2players', version: 1 }));
    broadcast_config(id);
  }

  // canal de controle do agente: so input e cfg. O canal de video nunca le,
  // entao estes dois nunca disputam o mesmo handle no lado do agente.
  function attach_ctrl(peer, id) {
    const slot = agent_slot(id);
    if (slot.ctrl && slot.ctrl.alive) {
      try {
        slot.ctrl.close(1000, 'replaced');
      } catch {
        /* ignora */
      }
    }
    slot.ctrl = peer;
    peer.on_message((opcode, payload) => {
      if (opcode !== OP_TEXT) return;
      const message = decode_json(payload);
      if (message.t === 'state') {
        slot.state = String(message.value || 'ok');
        for (const viewer of slot.viewers) {
          viewer.send_text(JSON.stringify({ t: 'stat', state: slot.state }));
        }
        return;
      }
      // SOCKS5 reverso: dados do tunel chegam pelo canal de controle e vao
      // para o servidor SOCKS local do painel.
      if (typeof message.t === 'string' && message.t.startsWith('socks_')) {
        if (typeof options.on_socks === 'function') options.on_socks(id, message);
      }
    });
    peer.on_close(() => {
      if (slot.ctrl === peer) slot.ctrl = null;
    });
    peer.send_text(JSON.stringify({ t: 'hello', server: '2players', channel: 'ctrl' }));
    broadcast_config(id);
  }

  // Viewer WebRTC: o modulo RTC registra callbacks; o stream entrega quadros e
  // telemetria sem passar pelo WebSocket /ws/view.
  function attach_rtc(id, handlers) {
    const slot = agent_slot(id);
    const entry = {
      id,
      onFrame: handlers && handlers.onFrame,
      onStat: handlers && handlers.onStat,
    };
    slot.rtc_viewers.add(entry);
    broadcast_config(id);
    return () => {
      slot.rtc_viewers.delete(entry);
      broadcast_config(id);
    };
  }

  function set_viewer_config(id, message) {
    if (!message || typeof message !== 'object') return false;
    const slot = agent_slot(id);
    if (message.t === 'quality') {
      slot.want_quality = Math.round(clamp(message.v, 15, 95, 62));
    } else if (message.t === 'fps') {
      slot.want_fps = Math.round(clamp(message.v, 1, 60, 20));
    } else if (message.t === 'scale') {
      slot.want_scale = clamp(message.v, 0.1, 1, 1);
    } else if (message.t === 'monitor') {
      slot.want_monitor = Math.round(clamp(message.v, 0, 7, 0));
    } else {
      return false;
    }
    broadcast_config(id);
    return true;
  }

  function send_viewer_input(id, type, payload) {
    const slot = agent_slot(id);
    if (!slot || !type) return false;
    const link = slot.ctrl && slot.ctrl.alive ? slot.ctrl : slot.peer;
    if (link && link.alive) {
      return link.send_text(JSON.stringify({ t: 'in', type, payload: payload || {} }));
    }
    enqueue(id, type, payload || {});
    return true;
  }

  function attach_viewer(peer, id) {
    const slot = agent_slot(id);
    slot.viewers.add(peer);
    peer.send_text(JSON.stringify({
      t: 'stat',
      state: slot.peer ? slot.state : 'off',
      live: Boolean(slot.peer),
      fps: slot.stats.fps,
      kbps: slot.stats.kbps,
      w: slot.latest ? slot.latest.width : 0,
      h: slot.latest ? slot.latest.height : 0,
    }));
    broadcast_config(id);

    peer.on_message((opcode, payload) => {
      if (opcode !== OP_TEXT) return;
      const message = decode_json(payload);
      if (message.t === 'quality') {
        slot.want_quality = Math.round(clamp(message.v, 15, 95, 62));
        broadcast_config(id);
        return;
      }
      if (message.t === 'fps') {
        slot.want_fps = Math.round(clamp(message.v, 1, 60, 20));
        broadcast_config(id);
        return;
      }
      if (message.t === 'monitor') {
        slot.want_monitor = Math.round(clamp(message.v, 0, 7, 0));
        broadcast_config(id);
        return;
      }
      if (message.t === 'scale') {
        slot.want_scale = clamp(message.v, 0.1, 1, 1);
        broadcast_config(id);
        return;
      }
      if (message.t === 'in') {
        const type = String(message.type || '');
        const payload_in = message.payload && typeof message.payload === 'object'
          ? message.payload
          : {};
        if (!type) return;
        const link = slot.ctrl && slot.ctrl.alive ? slot.ctrl : slot.peer;
        if (link && link.alive) {
          link.send_text(JSON.stringify({ t: 'in', type, payload: payload_in }));
        } else {
          // agente em modo HTTP antigo: cai na fila normal do painel
          enqueue(id, type, payload_in);
        }
        return;
      }
      if (message.t === 'probe') {
        peer.send_text(JSON.stringify({
          t: 'stat',
          state: slot.peer ? slot.state : 'off',
          live: Boolean(slot.peer),
          fps: slot.stats.fps,
          kbps: slot.stats.kbps,
        }));
      }
    });

    peer.on_close(() => {
      slot.viewers.delete(peer);
      broadcast_config(id);
    });
  }

  // ---------------------------------------------------------------- upgrade

  function handle_upgrade(req, socket, head) {
    let url;
    try {
      url = new URL(req.url, 'http://127.0.0.1');
    } catch {
      socket.destroy();
      return;
    }
    const key = req.headers['sec-websocket-key'];
    if (!key || String(req.headers.upgrade || '').toLowerCase() !== 'websocket') {
      socket.destroy();
      return;
    }

    const is_agent = url.pathname === '/ws/agent';
    const is_ctrl = url.pathname === '/ws/ctrl';
    const is_view = url.pathname === '/ws/view';
    if (!is_agent && !is_ctrl && !is_view) {
      socket.destroy();
      return;
    }
    const authorized = (is_agent || is_ctrl)
      ? agent_token_ok(req, url)
      : token_ok(req, url);
    if (!authorized) {
      socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      return;
    }
    if (is_agent && !String(url.searchParams.get('id') || '').trim()) {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      return;
    }
    // ctrl/view carregam id do alvo: sem posse, nao abre. Sem isso um assinante
    // que soubesse o id de outro veria a tela dele.
    if (is_view) {
      const target = String(url.searchParams.get('client') || url.searchParams.get('id') || '').trim();
      if (target && !owns(req, target)) {
        socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        return;
      }
    }
    const headers = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${ws_accept(key)}`,
      '',
      '',
    ].join('\r\n');
    try {
      socket.write(headers);
    } catch {
      socket.destroy();
      return;
    }

    if (is_agent) {
      const id = String(url.searchParams.get('id') || '').trim();
      attach_agent(new WsPeer(socket, head, 'agent:' + id), id);
      return;
    }
    if (is_ctrl) {
      const id = String(url.searchParams.get('id') || '').trim();
      if (!id) {
        socket.destroy();
        return;
      }
      attach_ctrl(new WsPeer(socket, head, 'ctrl:' + id), id);
      return;
    }
    const client_id = String(url.searchParams.get('client') || '').trim();
    attach_viewer(new WsPeer(socket, head, 'view:' + client_id), client_id);
  }

  // ---------------------------------------------------------------- MJPEG

  function handle_mjpeg(req, res, url) {
    const id = String(url.searchParams.get('client') || '').trim();
    if (!id) {
      res.writeHead(400, { 'Content-Type': 'text/plain' }).end('missing client');
      return;
    }
    const slot = agent_slot(id);
    res.writeHead(200, {
      'Content-Type': 'multipart/x-mixed-replace; boundary=nexusframe',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
      Pragma: 'no-cache',
      Connection: 'close',
      'X-Accel-Buffering': 'no',
    });
    if (typeof res.flushHeaders === 'function') res.flushHeaders();
    res.write('\r\n');

    const current = slot.latest || latest.get(id);
    if (current) write_mjpeg(slot, res, current);

    slot.streams.add(res);
    broadcast_config(id);

    const done = () => {
      slot.streams.delete(res);
      broadcast_config(id);
    };
    req.on('close', done);
    req.on('aborted', done);
    res.on('error', done);
    res.on('close', done);
  }

  // ---------------------------------------------------------------- rotas

  // devolve true quando tratou o pedido
  async function handle_request(req, res, url) {
    const route = url.pathname;
    if (route === '/api/client/stream') {
      handle_mjpeg(req, res, url);
      return true;
    }
    if (route === '/api/client/live') {
      const id = String(url.searchParams.get('client') || '').trim();
      const slot = agents.get(id);
      const frame = latest.get(id) || (slot && slot.latest);
      const live = Boolean(slot && slot.peer && slot.peer.alive);
      const body = JSON.stringify({
        live,
        state: live ? slot.state : 'off',
        fps: slot ? slot.stats.fps : 0,
        kbps: slot ? slot.stats.kbps : 0,
        w: frame ? frame.width : 0,
        h: frame ? frame.height : 0,
        age_ms: frame ? Date.now() - slot.last_frame_at : -1,
        viewers: slot ? slot.streams.size : 0,
      });
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(body);
      return true;
    }
    if (route === '/api/client/stream/stop' && req.method === 'POST') {
      const id = String(url.searchParams.get('client') || '').trim();
      const slot = agents.get(id);
      if (slot) {
        for (const view of slot.streams) {
          try {
            view.end();
          } catch {
            /* ignora */
          }
        }
        slot.streams.clear();
        if (slot.peer && slot.peer.alive) {
          slot.peer.send_text(JSON.stringify({ t: 'cfg', watching: false }));
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"ok":true}');
      return true;
    }
    return false;
  }

  // o POST antigo do agente alimenta o mesmo cache em memoria
  function ingest_http_frame(id, buffer) {
    if (!id || !buffer || !buffer.length) return;
    // POST antigo manda o JPEG/PNG cru, sem cabecalho
    let width = 0;
    let height = 0;
    let quality = 62;
    if (buffer.length > 24 && buffer[0] === 0xff && buffer[1] === 0xd8) {
      // procura SOF0..SOF3 para descobrir a resolucao real
      for (let i = 2; i < buffer.length - 9; i++) {
        if (buffer[i] !== 0xff) continue;
        const marker = buffer[i + 1];
        if (marker >= 0xc0 && marker <= 0xc3) {
          height = buffer.readUInt16BE(i + 5);
          width = buffer.readUInt16BE(i + 7);
          break;
        }
      }
    }
    publish(id, {
      seq: (agents.get(id) ? agents.get(id).stats.seq : 0) + 1,
      width,
      height,
      quality,
      data: buffer,
    });
  }

  function agent_stats(id) {
    const slot = agents.get(id);
    if (!slot) return { live: false, state: 'off', fps: 0, kbps: 0 };
    return {
      live: Boolean(slot.peer && slot.peer.alive),
      state: slot.state,
      fps: slot.stats.fps,
      kbps: slot.stats.kbps,
      viewers: slot.streams.size,
    };
  }

  // limpeza: agente sumiu sem close, espectador travado, etc.
  const janitor = setInterval(() => {
    const now = Date.now();
    for (const [id, slot] of agents) {
      if (slot.peer && slot.peer.alive) {
        if (now - slot.peer.last_rx > AGENT_SILENCE_MS) {
          try {
            slot.peer.close(1001, 'silence');
          } catch {
            /* ignora */
          }
          drop_agent(slot, id);
        } else if (now - slot.peer.last_rx > VIEW_KEEPALIVE_MS) {
          slot.peer.ping();
        }
      }
      // ctrl: o agente fica parado esperando input; um "ka" a cada volta evita
      // que o WinHTTP dele estoure o timeout de recepcao e reconecte atoa
      if (slot.ctrl && slot.ctrl.alive) {
        slot.ctrl.send_text('{"t":"ka"}');
        if (now - slot.ctrl.last_rx > 180_000) {
          try {
            slot.ctrl.close(1001, 'silence');
          } catch {
            /* ignora */
          }
          slot.ctrl = null;
        }
      }
      for (const res of slot.streams) {
        if (res.destroyed || res.writableEnded) slot.streams.delete(res);
      }
    }
  }, 5000);
  if (typeof janitor.unref === 'function') janitor.unref();

  function send_ctrl(id, text) {
    const slot = agent_slot(id);
    if (!slot || !slot.ctrl || !slot.ctrl.alive) return false;
    return slot.ctrl.send_text(text);
  }

  return {
    send_ctrl,
    attach_rtc,
    send_viewer_input,
    set_viewer_config,
    handle_upgrade,
    handle_request,
    ingest_http_frame,
    agent_stats,
    latest_frame: (id) => latest.get(id) || null,
    close_agent: (id) => {
      const slot = agents.get(id);
      if (slot && slot.peer) {
        try {
          slot.peer.close(1000, 'closed by panel');
        } catch {
          /* ignora */
        }
      }
    },
    shutdown() {
      clearInterval(janitor);
      for (const slot of agents.values()) {
        for (const res of slot.streams) {
          try {
            res.end();
          } catch {
            /* ignora */
          }
        }
        if (slot.peer) slot.peer.close(1001, 'shutdown');
        if (slot.ctrl) slot.ctrl.close(1001, 'shutdown');
      }
    },
  };
}
