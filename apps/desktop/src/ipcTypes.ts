export type DesktopConnectionStatus =
  | 'starting'
  | 'unpaired'
  | 'pairing'
  | 'listening'
  | 'connected'
  | 'error';

export interface DesktopStateSnapshot {
  readonly status: DesktopConnectionStatus;
  readonly isPaired: boolean;
  readonly port: number;
  readonly localAddresses: readonly string[];
  readonly peerAddress: string | null;
  readonly confirmationCode: string | null;
  readonly computerToPhone: boolean;
  readonly phoneToComputer: boolean;
  readonly settingsReady: boolean;
  readonly pairingQrDataUrl: string | null;
  readonly pairingQrRaw: string | null;
  readonly pairingExpiresAtMs: number | null;
  readonly lastEvent: string;
}

export interface PlusVDesktopBridge {
  getState: () => Promise<DesktopStateSnapshot>;
  startPairing: (hostOverride?: string) => Promise<void>;
  cancelPairing: () => Promise<void>;
  onStateChange: (listener: (snapshot: DesktopStateSnapshot) => void) => () => void;
}
