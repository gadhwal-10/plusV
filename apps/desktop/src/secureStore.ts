import { app, safeStorage } from 'electron';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { PROTOCOL_VERSION, type StoredPairingRecord, type SyncSettings } from '@plusv/core';

function pairingFilePath(): string {
  return path.join(app.getPath('userData'), 'pairing.enc');
}

function settingsFilePath(): string {
  return path.join(app.getPath('userData'), 'settings.json');
}

function isValidRecord(value: unknown): value is StoredPairingRecord {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const r = value as Record<string, unknown>;
  return (
    r['version'] === PROTOCOL_VERSION &&
    typeof r['pairIdBase64'] === 'string' &&
    typeof r['desktopToPhoneKeyBase64'] === 'string' &&
    typeof r['phoneToDesktopKeyBase64'] === 'string' &&
    typeof r['confirmationCode'] === 'string' &&
    typeof r['host'] === 'string' &&
    typeof r['port'] === 'number' &&
    typeof r['pairedAtMs'] === 'number'
  );
}

/**
 * Persists pairing keys using Electron safeStorage (OS Keychain / DPAPI).
 * Refuses to write keys in plaintext if OS secure storage is unavailable.
 */
export function savePairingRecord(record: StoredPairingRecord): void {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error('OS secure storage (safeStorage) is unavailable.');
  }
  const encrypted = safeStorage.encryptString(JSON.stringify(record));
  const target = pairingFilePath();
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, encrypted, { mode: 0o600 });
}

export function loadPairingRecord(): StoredPairingRecord | null {
  const target = pairingFilePath();
  if (!fs.existsSync(target)) {
    return null;
  }
  if (!safeStorage.isEncryptionAvailable()) {
    return null;
  }
  try {
    const encrypted = fs.readFileSync(target);
    const decrypted = safeStorage.decryptString(encrypted);
    const parsed: unknown = JSON.parse(decrypted) as unknown;
    return isValidRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function deletePairingRecord(): void {
  const target = pairingFilePath();
  if (fs.existsSync(target)) {
    fs.unlinkSync(target);
  }
}

/** Stores non-secret sync direction flags only (never clipboard text or history). */
export function saveSyncSettings(settings: SyncSettings): void {
  const target = settingsFilePath();
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(
    target,
    JSON.stringify({
      computerToPhone: settings.computerToPhone,
      phoneToComputer: settings.phoneToComputer,
    }),
    { mode: 0o600 },
  );
}

export function loadSyncSettings(): SyncSettings {
  const target = settingsFilePath();
  if (!fs.existsSync(target)) {
    return { computerToPhone: false, phoneToComputer: false };
  }
  try {
    const raw = fs.readFileSync(target, 'utf8');
    const parsed: unknown = JSON.parse(raw) as unknown;
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      const r = parsed as Record<string, unknown>;
      return {
        computerToPhone: r['computerToPhone'] === true,
        phoneToComputer: r['phoneToComputer'] === true,
      };
    }
  } catch {
    // Default safely to both switches off.
  }
  return { computerToPhone: false, phoneToComputer: false };
}

export function deleteSyncSettings(): void {
  const target = settingsFilePath();
  if (fs.existsSync(target)) {
    fs.unlinkSync(target);
  }
}
