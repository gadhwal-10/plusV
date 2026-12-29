import { sha256 } from '@noble/hashes/sha2';
import { MAX_CLIPBOARD_BYTES, bytesToHex, utf8ByteLength, utf8Encode } from './utf8';

export interface SyncSettings {
  readonly computerToPhone: boolean;
  readonly phoneToComputer: boolean;
}

export type OutboundSkipReason =
  | 'settings_not_ready'
  | 'switch_off'
  | 'empty'
  | 'concealed'
  | 'too_large'
  | 'echo';

export type InboundSkipReason =
  | 'settings_not_ready'
  | 'switch_off'
  | 'background'
  | 'empty'
  | 'too_large'
  | 'echo';

export type OutboundDecision =
  | { readonly send: true; readonly hash: string; readonly byteLength: number }
  | { readonly send: false; readonly reason: OutboundSkipReason };

export type InboundDecision =
  | { readonly accept: true; readonly hash: string; readonly byteLength: number }
  | { readonly accept: false; readonly reason: InboundSkipReason };

/**
 * Returns the SHA-256 hex digest of clipboard text encoded as UTF-8.
 * Only the hash is retained in memory for echo-loop prevention — never clipboard history.
 */
export function hashClipboardText(text: string): string {
  return bytesToHex(sha256(utf8Encode(text)));
}

/**
 * Shared directional sync policy engine for both phone and desktop.
 * Enforces:
 * - Neither side sends or accepts text until settings are exchanged on this connection.
 * - Direction switches (computerToPhone / phoneToComputer); both off = no text sent or received.
 * - Echo-loop suppression using the SHA-256 hash of the last text sent or received.
 * - Concealed content skipping where the platform exposes it.
 * - 256 KB UTF-8 size limit.
 * - Foreground-only writes on Android.
 */
export class SyncEngine {
  private settings: SyncSettings;
  private settingsReady = false;
  private lastHash: string | null = null;

  constructor(initialSettings: SyncSettings = { computerToPhone: false, phoneToComputer: false }) {
    this.settings = { ...initialSettings };
  }

  public getSettings(): SyncSettings {
    return this.settings;
  }

  public isSettingsReady(): boolean {
    return this.settingsReady;
  }

  public getLastHash(): string | null {
    return this.lastHash;
  }

  public setSettings(next: SyncSettings): void {
    this.settings = {
      computerToPhone: next.computerToPhone,
      phoneToComputer: next.phoneToComputer,
    };
  }

  public markSettingsReady(): void {
    this.settingsReady = true;
  }

  public resetSession(): void {
    this.settingsReady = false;
  }

  public resetAll(): void {
    this.settings = { computerToPhone: false, phoneToComputer: false };
    this.settingsReady = false;
    this.lastHash = null;
  }

  public clearLastHash(): void {
    this.lastHash = null;
  }

  public isDirectionEnabled(direction: 'c2p' | 'p2c'): boolean {
    return direction === 'c2p' ? this.settings.computerToPhone : this.settings.phoneToComputer;
  }

  public evaluateOutbound(
    direction: 'c2p' | 'p2c',
    text: string,
    concealed = false,
  ): OutboundDecision {
    if (!this.settingsReady) {
      return { send: false, reason: 'settings_not_ready' };
    }
    if (!this.isDirectionEnabled(direction)) {
      return { send: false, reason: 'switch_off' };
    }
    if (concealed) {
      return { send: false, reason: 'concealed' };
    }
    if (text.length === 0) {
      return { send: false, reason: 'empty' };
    }
    const byteLength = utf8ByteLength(text);
    if (byteLength > MAX_CLIPBOARD_BYTES) {
      return { send: false, reason: 'too_large' };
    }
    const hash = hashClipboardText(text);
    if (hash === this.lastHash) {
      return { send: false, reason: 'echo' };
    }
    return { send: true, hash, byteLength };
  }

  public recordSent(hash: string): void {
    this.lastHash = hash;
  }

  public evaluateInbound(
    direction: 'c2p' | 'p2c',
    text: string,
    appInForeground = true,
  ): InboundDecision {
    if (!this.settingsReady) {
      return { accept: false, reason: 'settings_not_ready' };
    }
    if (!this.isDirectionEnabled(direction)) {
      return { accept: false, reason: 'switch_off' };
    }
    if (!appInForeground) {
      return { accept: false, reason: 'background' };
    }
    if (text.length === 0) {
      return { accept: false, reason: 'empty' };
    }
    const byteLength = utf8ByteLength(text);
    if (byteLength > MAX_CLIPBOARD_BYTES) {
      return { accept: false, reason: 'too_large' };
    }
    const hash = hashClipboardText(text);
    if (hash === this.lastHash) {
      return { accept: false, reason: 'echo' };
    }
    return { accept: true, hash, byteLength };
  }

  public recordReceived(hash: string): void {
    this.lastHash = hash;
  }
}
