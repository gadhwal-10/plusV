import { contextBridge, ipcRenderer } from 'electron';
import type { DesktopStateSnapshot, PlusVDesktopBridge } from './ipcTypes';

const bridge: PlusVDesktopBridge = {
  getState: (): Promise<DesktopStateSnapshot> => {
    return ipcRenderer.invoke('plusv:get-state') as Promise<DesktopStateSnapshot>;
  },
  startPairing: (hostOverride?: string): Promise<void> => {
    return ipcRenderer.invoke('plusv:start-pairing', hostOverride) as Promise<void>;
  },
  cancelPairing: (): Promise<void> => {
    return ipcRenderer.invoke('plusv:cancel-pairing') as Promise<void>;
  },
  onStateChange: (listener: (snapshot: DesktopStateSnapshot) => void): (() => void) => {
    const handler = (_event: Electron.IpcRendererEvent, snapshot: DesktopStateSnapshot): void => {
      listener(snapshot);
    };
    ipcRenderer.on('plusv:state-changed', handler);
    return () => {
      ipcRenderer.removeListener('plusv:state-changed', handler);
    };
  },
};

contextBridge.exposeInMainWorld('plusV', bridge);
