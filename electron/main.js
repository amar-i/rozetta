'use strict';

const { app, BrowserWindow, ipcMain, dialog, shell, Menu, nativeTheme } = require('electron');
const path = require('path');
const fs = require('fs');
const { spawn } = require('child_process');
const http = require('http');
const net = require('net');

const token = require('crypto').randomBytes(32).toString('hex');
let mainWindow = null;
let backendProcess = null;
let backendPort = null;

// Set dock icon immediately so it shows in dev mode too
if (process.platform === 'darwin') {
  app.dock.setIcon(path.join(__dirname, 'assets', 'icon_dark_bg.png'));
}

// ── Port utilities ────────────────────────────────────────────────────────────

function findAvailablePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
    server.on('error', reject);
  });
}

function waitForBackend(port, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    function attempt() {
      const req = http.get(`http://127.0.0.1:${port}/health`, (res) => {
        if (res.statusCode === 200) {
          resolve(port);
        } else if (Date.now() < deadline) {
          setTimeout(attempt, 250);
        } else {
          reject(new Error('Backend did not become healthy in time'));
        }
        res.resume();
      });
      req.on('error', () => {
        if (Date.now() < deadline) setTimeout(attempt, 250);
        else reject(new Error('Backend connection refused (timeout)'));
      });
      req.end();
    }
    attempt();
  });
}

// ── Backend lifecycle ─────────────────────────────────────────────────────────

// Persistent venv stored in user's Application Support - survives app updates
const USER_VENV = path.join(
  app.getPath('userData'), 'rozetta_venv'
);

// Marker file written after a successful full install
const VENV_READY_MARKER = path.join(USER_VENV, '.rozetta_ready');

// Find a Python 3.11+ binary - checks Homebrew/pyenv locations before falling
// back to the system python3 (which on macOS is often 3.9 and too old).
async function findPython3() {
  const candidates = [
    '/opt/homebrew/bin/python3.13',
    '/opt/homebrew/bin/python3.12',
    '/opt/homebrew/bin/python3.11',
    '/usr/local/bin/python3.13',
    '/usr/local/bin/python3.12',
    '/usr/local/bin/python3.11',
    '/usr/bin/python3.11',
    'python3.13',
    'python3.12',
    'python3.11',
    'python3',
  ];
  for (const bin of candidates) {
    try {
      const ver = await new Promise((res, rej) => {
        const p = spawn(bin, ['--version'], { stdio: 'pipe' });
        let out = '';
        p.stdout.on('data', d => { out += d; });
        p.stderr.on('data', d => { out += d; });
        p.on('exit', c => c === 0 ? res(out.trim()) : rej());
        p.on('error', rej);
      });
      const m = ver.match(/Python (\d+)\.(\d+)/);
      if (m && (parseInt(m[1]) > 3 || (parseInt(m[1]) === 3 && parseInt(m[2]) >= 11))) {
        return bin;
      }
    } catch (_) {}
  }
  return 'python3'; // last resort - may fail with version error
}

async function ensureVenv(resourcesPath) {
  const venvPython = path.join(USER_VENV, 'bin', 'python');

  // If the venv exists AND the ready marker is present, skip setup
  if (fs.existsSync(venvPython) && fs.existsSync(VENV_READY_MARKER)
      && fs.readFileSync(VENV_READY_MARKER, 'utf8') === app.getVersion()) {
    return venvPython;
  }

  // Recreate incomplete or outdated installations.
  if (fs.existsSync(USER_VENV)) {
    fs.rmSync(USER_VENV, { recursive: true, force: true });
  }

  // Show setup splash
  const splash = new BrowserWindow({
    width: 480, height: 160,
    frame: false, resizable: false,
    backgroundColor: '#0f0f0f',
    alwaysOnTop: true,
  });
  await splash.loadURL("data:text/html," + encodeURIComponent(`<body style="font-family:-apple-system,monospace;color:#e5e5e5;background:#0f0f0f;display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;margin:0;gap:12px">
    <div style="font-size:22px;font-weight:600;letter-spacing:1px">rozetta</div>
    <div style="font-size:13px;color:#888">Setting up Python environment… (first launch only)</div>
    <div style="width:320px;height:2px;background:#222;border-radius:1px"><div id="bar" style="width:0%;height:2px;background:#dc2626;border-radius:1px;transition:width 0.4s"></div></div>
  </body>`));

  try {
    const pythonBin = await findPython3();

    // Create venv
    await new Promise((res, rej) => {
      const p = spawn(pythonBin, ['-m', 'venv', USER_VENV], { stdio: 'ignore' });
      p.on('exit', c => c === 0 ? res() : rej(new Error(`venv creation failed (exit ${c}) - tried ${pythonBin}`)));
      p.on('error', e => rej(new Error(`Could not run ${pythonBin}: ${e.message}`)));
    });
    splash.webContents.executeJavaScript(`document.getElementById('bar').style.width='30%'`).catch(()=>{});

    const pip = path.join(USER_VENV, 'bin', 'pip');

    const pkg = path.join(USER_VENV, 'source');
    fs.cpSync(path.join(resourcesPath, 'rozetta_pkg'), pkg, { recursive: true });
    await new Promise((resolve, reject) => {
      const p = spawn(pip, ['install', '--disable-pip-version-check', pkg + '[app,solve]']);
      let progress = 30;
      p.stdout.on('data', () => {
        progress = Math.min(95, progress + 2);
        splash.webContents.executeJavaScript(
          `document.getElementById('bar').style.width='${progress}%'`
        ).catch(() => {});
      });
      p.stderr.resume();
      p.on('error', () => reject(new Error('Could not start pip. Check your Python installation.')));
      p.on('exit', code => code === 0 ? resolve() : reject(new Error(
        `Python package setup failed (pip exit ${code}). Check your connection and Python 3.11+ installation, then reopen Rozetta.`)));
    });
    splash.webContents.executeJavaScript(`document.getElementById('bar').style.width='100%'`).catch(()=>{});

    // Write the ready marker so subsequent launches skip setup
    fs.writeFileSync(VENV_READY_MARKER, app.getVersion());

    await new Promise(r => setTimeout(r, 400));
  } finally {
    splash.close();
  }

  return venvPython;
}

async function startBackend() {
  const port = await findAvailablePort();

  let pythonBin, serverScript, rozettaRoot;

  if (app.isPackaged) {
    const resourcesPath = process.resourcesPath;
    serverScript = path.join(resourcesPath, 'backend', 'server.py');
    rozettaRoot = path.join(resourcesPath, 'rozetta_pkg');
    pythonBin = await ensureVenv(resourcesPath);
  } else {
    // Dev mode - use project venv
    rozettaRoot = path.join(__dirname, '..');
    serverScript = path.join(__dirname, 'backend', 'server.py');
    const venvPython = path.join(rozettaRoot, '.venv', 'bin', 'python');
    pythonBin = fs.existsSync(venvPython) ? venvPython : 'python3';
  }

  backendProcess = spawn(pythonBin, [serverScript, String(port)], {
    cwd: app.isPackaged ? path.join(process.resourcesPath, 'backend') : __dirname,
    env: {
      ...process.env,
      ROZETTA_TOKEN: token,
      PYTHONPATH: app.isPackaged ? '' : rozettaRoot,
      PYTHONNOUSERSITE: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  setupBackendProcess();
  await waitForBackend(port);
  backendPort = port;
  return port;
}

function setupBackendProcess() {
  backendProcess.on("error", () => { backendPort = null; });
  backendProcess.stdout.resume();
  backendProcess.stderr.resume();
  backendProcess.on('exit', (code, signal) => {
    backendPort = null;
    if (signal !== 'SIGTERM' && code !== 0 && mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('backend-error', `Backend exited with code ${code}`);
    }
  });
}

function stopBackend() {
  if (backendProcess) {
    backendProcess.kill('SIGTERM');
    backendProcess = null;
  }
}

// ── Window ────────────────────────────────────────────────────────────────────

function createWindow(port) {
  nativeTheme.themeSource = 'dark';

  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 860,
    minHeight: 580,
    titleBarStyle: 'hiddenInset',
    trafficLightPosition: { x: 16, y: 16 },
    backgroundColor: '#0f0f0f',
    icon: path.join(__dirname, 'assets', 'icon_dark_bg.icns'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  mainWindow.webContents.on('will-navigate', event => event.preventDefault());
  mainWindow.webContents.on('will-frame-navigate', event => event.preventDefault());
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.loadFile(path.join(__dirname, 'src', 'index.html'));

  mainWindow.webContents.once('did-finish-load', () => {
    mainWindow.webContents.send('backend-ready', port);
  });

  if (process.env.DEV) {
    mainWindow.webContents.openDevTools({ mode: 'detach' });
  }

  mainWindow.on('closed', () => { mainWindow = null; });
  return mainWindow;
}

function buildMenu() {
  const template = [
    {
      label: 'ROZETTA',
      submenu: [
        { role: 'about' },
        { type: 'separator' },
        { role: 'services' },
        { type: 'separator' },
        { role: 'hide' },
        { role: 'hideOthers' },
        { role: 'unhide' },
        { type: 'separator' },
        { role: 'quit' },
      ],
    },
    {
      label: 'Edit',
      submenu: [
        { role: 'undo' },
        { role: 'redo' },
        { type: 'separator' },
        { role: 'cut' },
        { role: 'copy' },
        { role: 'paste' },
        { role: 'selectAll' },
      ],
    },
    {
      label: 'View',
      submenu: [
        { role: 'reload' },
        { role: 'forceReload' },
        { type: 'separator' },
        { role: 'resetZoom' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { type: 'separator' },
        { role: 'togglefullscreen' },
      ],
    },
    {
      label: 'Window',
      submenu: [
        { role: 'minimize' },
        { role: 'zoom' },
        { type: 'separator' },
        { role: 'front' },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// ── App lifecycle ─────────────────────────────────────────────────────────────

app.whenReady().then(async () => {
  buildMenu();
  try {
    const port = await startBackend();
    createWindow(port);
  } catch (err) {
    dialog.showErrorBox('Rozetta could not start', err.message);
    app.quit();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0 && backendPort) {
    createWindow(backendPort);
  }
});

app.on('before-quit', stopBackend);

// ── IPC handlers ──────────────────────────────────────────────────────────────

ipcMain.handle('get-backend-port', () => backendPort);

ipcMain.on('backend-token', event => {
  event.returnValue = event.sender === mainWindow?.webContents &&
    event.senderFrame === mainWindow.webContents.mainFrame ? token : '';
});

ipcMain.handle('open-external', (_event, url) => {
  const parsed = new URL(url);
  if (parsed.protocol === 'https:') return shell.openExternal(parsed.href);
});
