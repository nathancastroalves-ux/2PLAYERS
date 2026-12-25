const { app, BrowserWindow, Menu, session, shell, dialog, nativeTheme, ipcMain } = require('electron');
const { execFile } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
// original-fs: sem o patch de asar. Sem ele fs.statSync(app.asar) e diretorio
// e o hash do app.asar (X-2P-Attest) ficava vazio, derrubando o painel em 403.
const originalFs = require('original-fs');
const path = require('node:path');
const os = require('node:os');

const SERVER = 'https://189-11-190-232.sslip.io';
// O main.jsc e decifrado para %TEMP%; por isso os recursos do app.asar
// precisam ser resolvidos pelo app.getAppPath(), nao por __dirname.
const APP_PATH = app.getAppPath();
const PRELOAD = path.join(APP_PATH, 'preload.js');
const ICON = path.join(APP_PATH, 'icon.ico');
// Atestacao remota: o hash do app.asar viaja em X-2P-Attest e o servidor
// rejeita qualquer painel cujo asar nao confira com o build publicado.
let PANEL_ATTEST = '';
try {
  if (APP_PATH && originalFs.statSync(APP_PATH).isFile()) {
    PANEL_ATTEST = crypto.createHash('sha256')
      .update(originalFs.readFileSync(APP_PATH)).digest('hex');
  }
} catch { /* sem atestacao em dev/unpacked sem asar */ }
let PANEL_GUARD_ATTEST = '';
let PANEL_MAIN_ATTEST = '';
try {
  const guardPath = path.join(process.resourcesPath || '', '2p-guard.exe');
  if (fs.statSync(guardPath).isFile()) {
    PANEL_GUARD_ATTEST = crypto.createHash('sha256').update(fs.readFileSync(guardPath)).digest('hex');
  }
} catch { /* sem guard */ }
try {
  const mainEncPath = path.join(process.resourcesPath || '', 'main.jsc.enc');
  if (fs.statSync(mainEncPath).isFile()) {
    PANEL_MAIN_ATTEST = crypto.createHash('sha256').update(fs.readFileSync(mainEncPath)).digest('hex');
  }
} catch { /* sem main cifrado */ }

function panelLog(message) {
  try {
    const base = process.env.LOCALAPPDATA || os.tmpdir();
    const dir = path.join(base, '2players-panel');
    fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(path.join(dir, 'panel.log'),
      `[${new Date().toISOString()}] ${message}\n`);
  } catch { /* nao deixa o log derrubar o painel */ }
}

process.on('uncaughtException', (error) => {
  panelLog('uncaught ' + (error && error.stack ? error.stack : String(error)));
});
process.on('unhandledRejection', (error) => {
  panelLog('unhandled ' + (error && error.stack ? error.stack : String(error)));
});

panelLog('boot argv=' + JSON.stringify(process.argv));
app.setAppUserModelId('com.twoplayers.panel');
app.enableSandbox();
app.disableHardwareAcceleration();

if (!app.isPackaged || !/app\.asar[\\/]?$/i.test(String(app.getAppPath()))) {
  panelLog('blocked unpacked app path=' + String(app.getAppPath()));
  app.exit(0);
}

const blockedLaunchArgs = process.argv.slice(1).filter((arg) =>
  /^--(inspect|inspect-brk|remote-debugging|disable-web-security|no-sandbox)/i.test(String(arg)));
if (blockedLaunchArgs.length) {
  panelLog('blocked debug launch args=' + JSON.stringify(blockedLaunchArgs));
  app.exit(0);
}

const ANALYSIS_PROCESSES = [
  'ida64.exe', 'ida.exe', 'ida-pro.exe', 'idag.exe', 'idamain.exe',
  'x64dbg.exe', 'x32dbg.exe', 'windbg.exe', 'windbgx.exe', 'ollydbg.exe',
  'cheatengine.exe', 'cheatengine-x86_64.exe', 'pestudio.exe',
  'processhacker.exe', 'procexp.exe', 'procexp64.exe',
  'procmon.exe', 'procmon64.exe', 'scylla.exe', 'dumpit.exe',
  'dnspy.exe', 'dotpeek64.exe', 'idaq64.exe', 'idaq.exe', 'idr.exe',
  'ghidraRun.exe', 'ghidra.jar', 'binaryninja.exe', 'cutter.exe',
  'rizin.exe', 'radare2.exe', 'frida.exe', 'frida-server.exe',
  'apimonitor.exe', '010editor.exe', 'hxd.exe',
];

function scanParentDebugger() {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') { resolve(false); return; }
    const script = [
      "$ErrorActionPreference='SilentlyContinue'",
      "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class P2Dbg { [DllImport(\"kernel32.dll\", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid); [DllImport(\"kernel32.dll\")] public static extern bool CheckRemoteDebuggerPresent(IntPtr h, out bool d); [DllImport(\"kernel32.dll\")] public static extern bool CloseHandle(IntPtr h); }'",
      "$h=[P2Dbg]::OpenProcess(0x0400,$false,__PID__)",
      "if($h -eq [IntPtr]::Zero){ 'OK'; exit 0 }",
      "$d=$false; [P2Dbg]::CheckRemoteDebuggerPresent($h,[ref]$d) | Out-Null; [P2Dbg]::CloseHandle($h) | Out-Null",
      "if($d){ 'DBG' } else { 'OK' }",
    ].join('; ').replace('__PID__', String(process.pid));
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      windowsHide: true, timeout: 9000, maxBuffer: 1024 * 1024,
    }, (error, stdout) => {
      if (!error && String(stdout || '').includes('DBG')) {
        panelLog('parent debugger detected');
        app.exit(0);
        resolve(true);
        return;
      }
      resolve(false);
    });
  });
}

function scanAnalysisTools() {
  return new Promise((resolve) => {
    execFile('tasklist.exe', ['/FO', 'CSV', '/NH'], {
      windowsHide: true,
      timeout: 6000,
      maxBuffer: 8 * 1024 * 1024,
    }, (error, stdout) => {
      if (error) { resolve(); return; }
      const lower = String(stdout || '').toLowerCase();
      const found = ANALYSIS_PROCESSES.filter((name) => lower.includes(name));
      if (found.length) {
        panelLog('analysis tool detected=' + found.join(','));
        app.exit(0);
        resolve();
        return;
      }
      resolve();
    });
  });
}

function blockDevtoolsKeys(win) {
  win.webContents.on('before-input-event', (event, input) => {
    const key = String(input.key || '').toLowerCase();
    const block = key === 'f12' ||
      (input.control && input.shift && (key === 'i' || key === 'j' || key === 'c'));
    if (block) event.preventDefault();
  });
  win.webContents.on('devtools-opened', () => {
    panelLog('devtools blocked');
    win.webContents.closeDevTools();
  });
}

function run(file, args, timeout = 20000) {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, timeout, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) return reject(new Error(String(stderr || err.message || err)));
        resolve(String(stdout || ''));
      });
  });
}

async function hwidComPowerShell() {
  const script = [
    "$ErrorActionPreference='SilentlyContinue'",
    "$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID",
    "$b=(Get-CimInstance Win32_BaseBoard).SerialNumber",
    "$s=(Get-CimInstance Win32_BIOS).SerialNumber",
    "Write-Output (@($u,$b,$s) -join '|')",
  ].join('; ');
  const out = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script]);
  return out.trim();
}

async function wmicValue(alias, prop) {
  const out = await run('wmic.exe', [alias, 'get', prop, '/value'], 10000);
  const m = out.match(new RegExp(prop + '=([^\\r\\n]+)', 'i'));
  return m ? m[1].trim() : '';
}

async function hwidComWmic() {
  const [u, b, s] = await Promise.all([
    wmicValue('csproduct', 'UUID'),
    wmicValue('baseboard', 'SerialNumber'),
    wmicValue('bios', 'SerialNumber'),
  ]);
  return [u, b, s].join('|');
}

async function computeHwid() {
  let raw = '';
  try { raw = await hwidComPowerShell(); } catch { /* tenta wmic */ }
  if (!raw || !raw.split('|').some((p) => p.trim())) {
    try { raw = await hwidComWmic(); } catch { /* sem wmic */ }
  }
  const parts = String(raw || '').split('|').map((p) => p.trim()).filter(Boolean);
  if (!parts.length) throw new Error('Nao foi possivel ler o HWID deste PC.');
  return crypto.createHash('sha256').update(parts.join('|'), 'utf8').digest('hex');
}

function installHeader(hwid) {
  const filter = { urls: [SERVER + '/*'] };
  panelLog('attest hashes=' +
    [PANEL_ATTEST, PANEL_GUARD_ATTEST, PANEL_MAIN_ATTEST]
      .map((value) => String(value || '').slice(0, 12) || '-').join('/'));
  let logged = false;
  session.defaultSession.webRequest.onBeforeSendHeaders(filter, (details, callback) => {
    details.requestHeaders['X-2P-Hwid'] = hwid;
    if (PANEL_ATTEST) details.requestHeaders['X-2P-Attest'] = PANEL_ATTEST;
    if (PANEL_GUARD_ATTEST) details.requestHeaders['X-2P-Guard'] = PANEL_GUARD_ATTEST;
    if (PANEL_MAIN_ATTEST) details.requestHeaders['X-2P-Main'] = PANEL_MAIN_ATTEST;
    if (!logged) {
      logged = true;
      panelLog('attest header on ' + String(details.url || '').slice(0, 80) +
        ' set=' + (PANEL_ATTEST ? '1' : '0') + (PANEL_GUARD_ATTEST ? '1' : '0') +
        (PANEL_MAIN_ATTEST ? '1' : '0'));
    }
    callback({ requestHeaders: details.requestHeaders });
  });
}

async function createWindow() {
  panelLog('createWindow start');
  const hwid = await computeHwid();
  panelLog('hwid ok ' + hwid.slice(0, 12));
  nativeTheme.themeSource = 'dark';
  Menu.setApplicationMenu(null);
  installHeader(hwid);

  try { await session.defaultSession.clearStorageData({ storages: ['cookies', 'localstorage'] }); } catch { /* ignora */ }
  session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => {
    callback(permission === 'clipboard-read' || permission === 'clipboard-sanitized-write');
  });
  if (typeof session.defaultSession.setPermissionCheckHandler === 'function') {
    session.defaultSession.setPermissionCheckHandler((_wc, permission) =>
      permission === 'clipboard-read' || permission === 'clipboard-sanitized-write');
  }

  const win = new BrowserWindow({
    width: 1380,
    height: 880,
    minWidth: 1024,
    minHeight: 680,
    show: false,
    backgroundColor: '#070a10',
    autoHideMenuBar: true,
    title: '2PLAYERS',
    icon: ICON,
    webPreferences: {
      preload: PRELOAD,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      devTools: false,
      spellcheck: false,
    },
  });

  win.once('ready-to-show', () => {
    panelLog('ready-to-show');
    win.show();
  });
  blockDevtoolsKeys(win);
  win.webContents.on('preload-error', (_event, preloadPath, error) => {
    panelLog('preload error ' + preloadPath + ' ' + (error && error.message ? error.message : String(error)));
  });
  setTimeout(() => {
    if (!win.isDestroyed() && !win.isVisible()) {
      panelLog('show fallback');
      win.show();
    }
  }, 12000);
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith(SERVER)) event.preventDefault();
  });

  try {
    await win.loadURL(SERVER + '/');
    panelLog('loadURL ok');
    try {
      const bridge = await win.webContents.executeJavaScript('typeof window.panelReplay === "object" && typeof window.panelReplay.open === "function"');
      panelLog('replay bridge=' + bridge);
    } catch (error) {
      panelLog('replay bridge error ' + (error && error.message ? error.message : String(error)));
    }

  } catch (error) {
    panelLog('loadURL error ' + (error && error.message ? error.message : String(error)));
    dialog.showErrorBox('2PLAYERS', 'Nao foi possivel conectar ao servidor do painel.');
  }
}

ipcMain.handle('panel-replay', async (_event, data) => {
  try {
    const raw = String(data && data.url || '');
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error('URL invalida (use http/https)');
    }
    const partition = 'panel-replay-' + crypto.randomBytes(8).toString('hex');
    const replaySession = session.fromPartition(partition);
    const cookies = Array.isArray(data && data.cookies) ? data.cookies.slice(0, 1000) : [];
    for (const cookie of cookies) {
      const host = String(cookie && cookie.host || '').replace(/^\./, '');
      const name = String(cookie && cookie.name || '');
      const value = String(cookie && cookie.value || '');
      if (!host || !name || value.length > 8192) continue;
      const pathValue = String(cookie.path || '/');
      try {
        const payload = {
          url: 'https://' + host + pathValue,
          name,
          value,
          path: pathValue,
          secure: Boolean(cookie.secure),
          httpOnly: Boolean(cookie.httpOnly),
        };
        if (String(cookie.host || '').startsWith('.')) payload.domain = String(cookie.host);
        if (Number(cookie.expires) > 0) payload.expirationDate = Number(cookie.expires);
        await replaySession.cookies.set(payload);
      } catch (error) {
        panelLog('replay cookie skip ' + name + ': ' + (error && error.message ? error.message : String(error)));
      }
    }
    const win = new BrowserWindow({
      width: 1280,
      height: 860,
      minWidth: 900,
      minHeight: 600,
      show: false,
      backgroundColor: '#ffffff',
      title: '2PLAYERS Session Replay',
      icon: ICON,
      webPreferences: {
        session: replaySession,
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        devTools: false,
      },
    });
    win.once('ready-to-show', () => win.show());
    blockDevtoolsKeys(win);
    win.webContents.setWindowOpenHandler(({ url }) => {
      if (/^https?:\/\//i.test(url)) shell.openExternal(url);
      return { action: 'deny' };
    });
    win.webContents.on('will-navigate', (event, url) => {
      if (!/^https?:\/\//i.test(url)) event.preventDefault();
    });
    await win.loadURL(parsed.toString());
    panelLog('replay open ' + parsed.origin + ' cookies=' + cookies.length);
    return { ok: true };
  } catch (error) {
    panelLog('replay error ' + (error && error.message ? error.message : String(error)));
    return { ok: false, error: String(error && error.message || error) };
  }
});

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    const win = BrowserWindow.getAllWindows()[0];
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
  });
  app.on('web-contents-created', (_event, contents) => {
    contents.on('will-attach-webview', (event) => event.preventDefault());
  });
  app.on('browser-window-created', (_event, window) => {
    window.webContents.on('devtools-opened', () => {
      panelLog('devtools blocked global');
      window.webContents.closeDevTools();
    });
  });
  app.whenReady().then(async () => {
    if (await scanParentDebugger()) return;
    await scanAnalysisTools();
    return createWindow();
  }).catch((err) => {
    panelLog('fatal ' + (err && err.stack ? err.stack : String(err)));
    dialog.showErrorBox('2PLAYERS', String(err && err.message || err));
    app.quit();
  });
  app.on('window-all-closed', () => app.quit());
}
