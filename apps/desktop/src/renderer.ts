import type { DesktopStateSnapshot, PlusVDesktopBridge } from './ipcTypes';

declare global {
  interface Window {
    plusV: PlusVDesktopBridge;
  }
}

function getElement<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (el === null) {
    throw new Error(`Missing DOM element: ${id}`);
  }
  return el as T;
}

const statusPill = getElement<HTMLSpanElement>('status-pill');
const addressLine = getElement<HTMLDivElement>('address-line');
const eventLine = getElement<HTMLDivElement>('event-line');
const codeBox = getElement<HTMLDivElement>('code-box');
const codeValue = getElement<HTMLDivElement>('code-value');
const c2pValue = getElement<HTMLDivElement>('c2p-value');
const p2cValue = getElement<HTMLDivElement>('p2c-value');
const hostInput = getElement<HTMLInputElement>('host-input');
const pairBtn = getElement<HTMLButtonElement>('pair-btn');
const cancelPairBtn = getElement<HTMLButtonElement>('cancel-pair-btn');
const expiryBadge = getElement<HTMLSpanElement>('expiry-badge');
const qrBox = getElement<HTMLDivElement>('qr-box');
const qrImg = getElement<HTMLImageElement>('qr-img');
const copyQrBtn = getElement<HTMLButtonElement>('copy-qr-btn');

let currentState: DesktopStateSnapshot | null = null;

function updateExpiryBadge(): void {
  const exp = currentState?.pairingExpiresAtMs ?? null;
  if (exp === null) {
    expiryBadge.textContent = '';
    return;
  }
  const remainingSec = Math.max(0, Math.ceil((exp - Date.now()) / 1000));
  expiryBadge.textContent = remainingSec > 0 ? `Expires in ${remainingSec}s` : 'Expired';
}

function render(snapshot: DesktopStateSnapshot): void {
  currentState = snapshot;

  statusPill.className = 'status-pill';
  if (snapshot.status === 'connected') {
    statusPill.classList.add('status-connected');
    statusPill.textContent = snapshot.settingsReady ? 'Encrypted' : 'Handshaking...';
  } else if (snapshot.status === 'error') {
    statusPill.classList.add('status-error');
    statusPill.textContent = 'Error';
  } else if (snapshot.status === 'pairing') {
    statusPill.classList.add('status-neutral');
    statusPill.textContent = 'Pairing...';
  } else if (snapshot.status === 'listening') {
    statusPill.classList.add('status-neutral');
    statusPill.textContent = 'Waiting for phone';
  } else {
    statusPill.classList.add('status-neutral');
    statusPill.textContent = snapshot.status === 'unpaired' ? 'Unpaired' : 'Starting...';
  }

  const ips =
    snapshot.localAddresses.length > 0 ? snapshot.localAddresses.join(', ') : 'No LAN IPv4 found';
  addressLine.textContent = `LAN IP: ${ips} · Port: ${snapshot.port}`;
  eventLine.textContent = snapshot.lastEvent;

  c2pValue.textContent = snapshot.computerToPhone ? 'On' : 'Off';
  p2cValue.textContent = snapshot.phoneToComputer ? 'On' : 'Off';

  if (snapshot.confirmationCode !== null) {
    codeBox.classList.add('visible');
    codeValue.textContent = snapshot.confirmationCode;
  } else {
    codeBox.classList.remove('visible');
    codeValue.textContent = '--- ---';
  }

  if (snapshot.pairingQrDataUrl !== null) {
    qrBox.classList.add('visible');
    qrImg.src = snapshot.pairingQrDataUrl;
    cancelPairBtn.hidden = false;
  } else {
    qrBox.classList.remove('visible');
    qrImg.removeAttribute('src');
    cancelPairBtn.hidden = true;
  }

  updateExpiryBadge();
}

pairBtn.addEventListener('click', () => {
  void window.plusV.startPairing(hostInput.value.trim() || undefined);
});

cancelPairBtn.addEventListener('click', () => {
  void window.plusV.cancelPairing();
});

copyQrBtn.addEventListener('click', () => {
  const raw = currentState?.pairingQrRaw ?? null;
  if (raw === null) {
    return;
  }
  void navigator.clipboard.writeText(raw).then(() => {
    eventLine.textContent = 'Copied pairing QR JSON (expires in 2 min). Paste it in the emulator app.';
  });
});

setInterval(() => {
  updateExpiryBadge();
}, 1000);

window.plusV.onStateChange((snapshot) => {
  render(snapshot);
});

void window.plusV.getState().then((snapshot) => {
  render(snapshot);
});
