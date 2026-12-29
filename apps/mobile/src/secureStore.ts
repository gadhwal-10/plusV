import * as SecureStore from 'expo-secure-store';
import {
  PROTOCOL_VERSION,
  type StoredPairingRecord,
  type SyncSettings,
} from '@plusv/core';

const PAIRING_STORAGE_KEY = 'plusv.pairing.v1';
const CONSENT_STORAGE_KEY = 'plusv.consent.v1';

const STORE_OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

export interface StoredConsentState extends SyncSettings {
  readonly consentAnswered: boolean;
}

const DEFAULT_CONSENT: StoredConsentState = {
  consentAnswered: false,
  computerToPhone: false,
  phoneToComputer: false,
};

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

function isValidConsent(value: unknown): value is StoredConsentState {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const r = value as Record<string, unknown>;
  return (
    typeof r['consentAnswered'] === 'boolean' &&
    typeof r['computerToPhone'] === 'boolean' &&
    typeof r['phoneToComputer'] === 'boolean'
  );
}

/** Stores pairing keys in Android Keystore-backed expo-secure-store. Never logs keys. */
export async function savePairingRecord(record: StoredPairingRecord): Promise<void> {
  await SecureStore.setItemAsync(PAIRING_STORAGE_KEY, JSON.stringify(record), STORE_OPTIONS);
}

export async function loadPairingRecord(): Promise<StoredPairingRecord | null> {
  try {
    const raw = await SecureStore.getItemAsync(PAIRING_STORAGE_KEY, STORE_OPTIONS);
    if (raw === null) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw) as unknown;
    return isValidRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export async function saveConsentState(consent: StoredConsentState): Promise<void> {
  await SecureStore.setItemAsync(CONSENT_STORAGE_KEY, JSON.stringify(consent), STORE_OPTIONS);
}

export async function loadConsentState(): Promise<StoredConsentState> {
  try {
    const raw = await SecureStore.getItemAsync(CONSENT_STORAGE_KEY, STORE_OPTIONS);
    if (raw === null) {
      return { ...DEFAULT_CONSENT };
    }
    const parsed: unknown = JSON.parse(raw) as unknown;
    return isValidConsent(parsed) ? parsed : { ...DEFAULT_CONSENT };
  } catch {
    return { ...DEFAULT_CONSENT };
  }
}

/** Deletes pairing keys AND consent/switch settings (called on Unpair). */
export async function deleteAllPairedState(): Promise<void> {
  await Promise.all([
    SecureStore.deleteItemAsync(PAIRING_STORAGE_KEY, STORE_OPTIONS),
    SecureStore.deleteItemAsync(CONSENT_STORAGE_KEY, STORE_OPTIONS),
  ]);
}
