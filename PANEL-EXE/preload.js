const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('panelReplay', {
  available: true,
  open: (data) => ipcRenderer.invoke('panel-replay', data),
});
