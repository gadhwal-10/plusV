import { BrowserWindow, Menu, Tray, app, dialog, ipcMain, safeStorage } from 'electron';
import * as path from 'node:path';
import QRCode from 'qrcode';
import { DEFAULT_PORT, SyncEngine, formatBytes, type SyncSettings } from '@plusv/core';
import {
  isClipboardConcealed,
  readDesktopClipboardText,
  writeDesktopClipboard,
} from './clipboardMonitor';
import type { DesktopStateSnapshot } from './ipcTypes';
import {
  deletePairingRecord,
  deleteSyncSettings,
  loadPairingRecord,
  loadSyncSettings,
  savePairingRecord,
  saveSyncSettings,
} from './secureStore';
import { EncryptedTcpServer, getLocalIpv4Addresses } from './tcpServer';
import { createTrayIcon } from './trayIcon';

const CLIPBOARD_POLL_MS = 200;

let tray: Tray | null = null;
let statusWindow: BrowserWindow | null = null;
let isQuitting = false;
let tcpServer: EncryptedTcpServer | null = null;
let pollTimer: NodeJS.Timeout | null = null;
let sendInFlight = false;

const syncEngine = new SyncEngine();

let state: DesktopStateSnapshot = {
  status: 'starting',
  isPaired: false,
  port: DEFAULT_PORT,
  localAddresses: [],
  peerAddress: null,
  confirmationCode: null,
  computerToPhone: false,
  phoneToComputer: false,
  settingsReady: false,
  pairingQrDataUrl: null,
  pairingQrRaw: null,
  pairingExpiresAtMs: null,
  lastEvent: 'Starting plusV...',
};

// Never log raw exception messages/stacks that might echo clipboard data or secrets.
process.on('uncaughtException', () => {
  updateState({
    status: 'error',
    lastEvent: 'Unexpected internal error. Restart plusV if syncing stops.',
  });
});

process.on('unhandledRejection', () => {
  updateState({
    lastEvent: 'Unexpected background error occurred.',
  });
});

function statusLabel(): string {
  switch (state.status) {
    case 'connected':
      return state.settingsReady
        ? 'Status: Connected (encrypted)'
        : 'Status: Waiting for phone settings...';
    case 'pairing':
      return 'Status: Waiting for QR scan...';
    case 'listening':
      return `Status: Waiting for phone on port ${state.port}`;
    case 'unpaired':
      return 'Status: Not paired';
    case 'error':
      return 'Status: Error — open Status and Pairing';
    case 'starting':
      return 'Status: Starting...';
  }
}

function syncSummaryLabel(): string {
  if (!state.isPaired) {
    return 'Sync: Not paired (controlled on phone)';
  }
  const c2p = state.computerToPhone ? 'On' : 'Off';
  const p2c = state.phoneToComputer ? 'On' : 'Off';
  return `Phone switches — C→P: ${c2p} · P→C: ${p2c}`;
}

function lanLabel(): string {
  const ip = state.localAddresses[0];
  return ip ? `LAN: ${ip}:${state.port}` : `Port: ${state.port} (no LAN IP found)`;
}

function updateState(patch: Partial<DesktopStateSnapshot>): void {
  state = { ...state, ...patch };
  updateTrayMenu();
  if (statusWindow !== null && !statusWindow.isDestroyed()) {
    statusWindow.webContents.send('plusv:state-changed', state);
  }
}

function stopClipboardPolling(): void {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function checkAndSendDesktopClipboard(): void {
  if (sendInFlight || tcpServer === null || !tcpServer.isConnected()) {
    return;
  }
  sendInFlight = true;
  void readDesktopClipboardText()
    .then(async (text) => {
      if (tcpServer === null || !tcpServer.isConnected()) {
        return;
      }
      // Fast path: skip OS concealed checks when text hasn't changed or is empty/disabled.
      const decision = syncEngine.evaluateOutbound('c2p', text, false);
      if (!decision.send) {
        if (decision.reason === 'too_large') {
          updateState({ lastEvent: 'Skipped clipboard item (exceeds 256 KB limit).' });
        }
        return;
      }

      const concealed = await isClipboardConcealed();
      if (concealed) {
        // Remember this hash? No — just mark skipped once so we don't spam state updates.
        if (state.lastEvent !== 'Skipped concealed clipboard item.') {
          updateState({ lastEvent: 'Skipped concealed clipboard item.' });
        }
        return;
      }

      const ok = await tcpServer.sendClipboardText(text);
      if (ok) {
        syncEngine.recordSent(decision.hash);
        updateState({
          lastEvent: `Synced ${formatBytes(decision.byteLength)} to phone (encrypted).`,
        });
      }
    })
    .finally(() => {
      sendInFlight = false;
    });
}

function syncPollingLifecycle(): void {
  const shouldPoll =
    tcpServer !== null &&
    tcpServer.isConnected() &&
    syncEngine.isSettingsReady() &&
    syncEngine.isDirectionEnabled('c2p');

  if (shouldPoll && pollTimer === null) {
    // On reconnect, send only the latest clipboard text immediately, then watch for changes.
    checkAndSendDesktopClipboard();
    pollTimer = setInterval(() => {
      checkAndSendDesktopClipboard();
    }, CLIPBOARD_POLL_MS);
  } else if (!shouldPoll) {
    stopClipboardPolling();
  }
}

async function beginPairing(hostOverride?: string): Promise<void> {
  if (tcpServer === null) {
    return;
  }
  if (!safeStorage.isEncryptionAvailable()) {
    updateState({
      status: 'error',
      lastEvent: 'OS secure storage (Keychain / Credential Manager) is unavailable. Cannot store keys safely.',
    });
    return;
  }

  const addresses = getLocalIpv4Addresses();
  const chosenHost =
    hostOverride && hostOverride.trim().length > 0
      ? hostOverride.trim()
      : (addresses[0] ?? '127.0.0.1');

  const payload = tcpServer.startPairing(chosenHost);
  const raw = JSON.stringify(payload);
  const qrDataUrl = await QRCode.toDataURL(raw, {
    width: 240,
    margin: 2,
    errorCorrectionLevel: 'M',
  });

  updateState({
    status: 'pairing',
    localAddresses: addresses,
    pairingQrDataUrl: qrDataUrl,
    pairingQrRaw: raw,
    pairingExpiresAtMs: payload.exp,
    lastEvent: `QR code ready for ${chosenHost}:${payload.port} (expires in 2 minutes).`,
  });
}

function showAboutDialog(): void {
  void dialog.showMessageBox({
    type: 'info',
    title: 'About plusV',
    message: `plusV ${app.getVersion()}`,
    detail:
      'Local-network encrypted clipboard sync (X25519 + HKDF-SHA256 + AES-256-GCM).\n\n' +
      '• No cloud, accounts, or telemetry.\n' +
      '• No clipboard text is logged or saved to disk.\n' +
      '• All sync switches and unpair controls are in the phone app.',
  });
}

function updateTrayMenu(): void {
  if (tray === null) {
    return;
  }
  // Controls live ONLY in the phone app — no sync switches here.
  // Use "and" instead of "&" so macOS/Windows never treat it as a mnemonic accelerator.
  const menu = Menu.buildFromTemplate([
    { label: statusLabel(), enabled: false },
    { label: syncSummaryLabel(), enabled: false },
    { label: lanLabel(), enabled: false },
    { type: 'separator' },
    {
      label: state.isPaired ? 'Status and Pairing' : 'Pair Phone...',
      click: () => {
        showWindow();
        if (!state.isPaired && state.status !== 'pairing') {
          void beginPairing();
        }
      },
    },
    {
      label: 'About plusV',
      click: () => {
        showAboutDialog();
      },
    },
    { type: 'separator' },
    {
      label: 'Quit plusV',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
  tray.setToolTip(`plusV — ${statusLabel()}`);
}

function showWindow(): void {
  if (statusWindow !== null && !statusWindow.isDestroyed()) {
    statusWindow.show();
    statusWindow.focus();
    return;
  }

  statusWindow = new BrowserWindow({
    width: 470,
    height: 660,
    resizable: true,
    title: 'plusV',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  statusWindow.on('close', (event) => {
    if (!isQuitting) {
      event.preventDefault();
      statusWindow?.hide();
    }
  });

  void statusWindow.loadFile(path.join(__dirname, 'index.html'));
}

function applyReceivedSettings(settings: SyncSettings): void {
  const wasReady = syncEngine.isSettingsReady();
  syncEngine.setSettings(settings);
  syncEngine.markSettingsReady();
  saveSyncSettings(settings);

  if (!wasReady) {
    // Allow sending the latest desktop clipboard text once right after reconnect handshake.
    syncEngine.clearLastHash();
  }

  const c2p = settings.computerToPhone ? 'on' : 'off';
  const p2c = settings.phoneToComputer ? 'on' : 'off';
  updateState({
    computerToPhone: settings.computerToPhone,
    phoneToComputer: settings.phoneToComputer,
    settingsReady: true,
    lastEvent: `Synced switches from phone (C→P: ${c2p}, P→C: ${p2c}).`,
  });

  syncPollingLifecycle();
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    showWindow();
  });

  app.on('before-quit', () => {
    isQuitting = true;
    stopClipboardPolling();
    tcpServer?.stop();
  });

  app.on('window-all-closed', () => {
    // Tray-only lifecycle.
  });

  void app.whenReady().then(() => {
    if (process.platform === 'darwin' && app.dock) {
      app.dock.hide();
    }

    const storageReady = safeStorage.isEncryptionAvailable();
    const initialRecord = storageReady ? loadPairingRecord() : null;
    const initialSettings = loadSyncSettings();
    syncEngine.setSettings(initialSettings);

    state = {
      ...state,
      isPaired: initialRecord !== null,
      confirmationCode: initialRecord?.confirmationCode ?? null,
      computerToPhone: initialSettings.computerToPhone,
      phoneToComputer: initialSettings.phoneToComputer,
      localAddresses: getLocalIpv4Addresses(),
    };

    tcpServer = new EncryptedTcpServer(
      {
        onListening: (port) => {
          if (!storageReady) {
            updateState({
              status: 'error',
              port,
              lastEvent: 'OS secure storage is unavailable. Pairing disabled to protect keys.',
            });
            return;
          }
          updateState({
            status: state.isPaired ? 'listening' : 'unpaired',
            port,
            localAddresses: getLocalIpv4Addresses(),
            peerAddress: null,
            settingsReady: false,
            lastEvent: state.isPaired
              ? `Listening on port ${port} for paired phone.`
              : `Not paired. Generate a pairing QR code to connect your phone.`,
          });
        },
        onPaired: (record) => {
          savePairingRecord(record);
          const freshSettings: SyncSettings = { computerToPhone: false, phoneToComputer: false };
          syncEngine.resetAll();
          saveSyncSettings(freshSettings);
          updateState({
            isPaired: true,
            confirmationCode: record.confirmationCode,
            computerToPhone: false,
            phoneToComputer: false,
            settingsReady: false,
            pairingQrDataUrl: null,
            pairingQrRaw: null,
            pairingExpiresAtMs: null,
            lastEvent: `Paired! Code ${record.confirmationCode}. Waiting for consent on phone.`,
          });
        },
        onPairingExpired: () => {
          updateState({
            status: state.isPaired ? 'listening' : 'unpaired',
            pairingQrDataUrl: null,
            pairingQrRaw: null,
            pairingExpiresAtMs: null,
            lastEvent: 'Pairing QR expired or was invalidated.',
          });
        },
        onClientConnected: (peerAddress) => {
          // Do NOT send or accept clipboard text until phone sends current settings.
          syncEngine.resetSession();
          stopClipboardPolling();
          updateState({
            status: 'connected',
            peerAddress,
            settingsReady: false,
            lastEvent: `Encrypted session with ${peerAddress}. Waiting for phone settings...`,
          });
        },
        onClientDisconnected: (reason) => {
          syncEngine.resetSession();
          stopClipboardPolling();
          updateState({
            status: state.isPaired ? 'listening' : 'unpaired',
            peerAddress: null,
            settingsReady: false,
            lastEvent: reason,
          });
        },
        onSettingsReceived: (settings) => {
          applyReceivedSettings(settings);
        },
        onTextReceived: (text, byteLength) => {
          const decision = syncEngine.evaluateInbound('p2c', text, true);
          if (!decision.accept) {
            return;
          }
          // Record hash before writing so concurrent poll cannot bounce it back as an echo.
          syncEngine.recordReceived(decision.hash);
          void writeDesktopClipboard(text).then(() => {
            updateState({
              lastEvent: `Updated desktop clipboard (${formatBytes(byteLength)}, encrypted).`,
            });
          });
        },
        onRemoteUnpair: () => {
          stopClipboardPolling();
          syncEngine.resetAll();
          deletePairingRecord();
          deleteSyncSettings();
          tcpServer?.clearPairingRecord();
          updateState({
            status: 'unpaired',
            isPaired: false,
            peerAddress: null,
            confirmationCode: null,
            computerToPhone: false,
            phoneToComputer: false,
            settingsReady: false,
            pairingQrDataUrl: null,
            pairingQrRaw: null,
            pairingExpiresAtMs: null,
            lastEvent: 'Unpaired by phone. Keys deleted from secure storage.',
          });
        },
        onServerError: (message) => {
          updateState({
            status: 'error',
            lastEvent: `${message} Close any other copy of plusV and restart.`,
          });
        },
      },
      initialRecord,
      DEFAULT_PORT,
    );

    ipcMain.handle('plusv:get-state', (): DesktopStateSnapshot => {
      return {
        ...state,
        localAddresses: getLocalIpv4Addresses(),
      };
    });

    ipcMain.handle(
      'plusv:start-pairing',
      async (_event, hostOverride: unknown): Promise<void> => {
        const host = typeof hostOverride === 'string' ? hostOverride : undefined;
        await beginPairing(host);
      },
    );

    ipcMain.handle('plusv:cancel-pairing', (): void => {
      tcpServer?.cancelPairing();
      updateState({
        status: state.isPaired ? 'listening' : 'unpaired',
        pairingQrDataUrl: null,
        pairingQrRaw: null,
        pairingExpiresAtMs: null,
        lastEvent: 'Pairing cancelled.',
      });
    });

    tray = new Tray(createTrayIcon());
    if (process.platform === 'darwin') {
      tray.setTitle('');
    }
    tray.on('click', () => {
      showWindow();
    });
    updateTrayMenu();

    tcpServer.start();
    // Show window on launch only if unpaired or there is a startup error.
    if (initialRecord === null || !storageReady) {
      showWindow();
    }
  });
}
