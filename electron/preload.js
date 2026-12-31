'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('rozetta', {
  // Backend port (resolved after backend is ready)
  onBackendReady: (cb) => ipcRenderer.on('backend-ready', (_e, port) => cb(port)),
  onBackendError: (cb) => ipcRenderer.on('backend-error', (_e, msg) => cb(msg)),
  getBackendPort: () => ipcRenderer.invoke('get-backend-port'),

  token: ipcRenderer.sendSync('backend-token'),

  // Shell
  openExternal: (url) => ipcRenderer.invoke('open-external', url),

  // Platform info
  platform: process.platform,
});
