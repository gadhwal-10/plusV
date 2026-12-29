import { encodeFrame } from './framing';
import {
  KEY_BYTES,
  NONCE_BYTES,
  PAIR_ID_BYTES,
  SESSION_NONCE_BYTES,
  type Direction,
} from './crypto';
import {
  MAX_CLIPBOARD_BYTES,
  base64ToBytes,
  bytesToBase64,
  utf8ByteLength,
  utf8Decode,
  utf8Encode,
} from './utf8';

export const PROTOCOL_VERSION = 1;
export const DEFAULT_PORT = 45873;
export const PAIRING_TTL_MS = 2 * 60 * 1000;
export const ACK_TIMEOUT_MS = 5000;
export const HANDSHAKE_TIMEOUT_MS = 5000;
export const RECONNECT_BACKOFF_MS: readonly number[] = [1000, 2000, 4000, 8000, 16000];

const MAX_MESSAGE_ID_LEN = 64;
const MAX_HOST_LEN = 253;
const MAC_BYTES = 32;

export type ProtocolErrorCode =
  | 'invalid_utf8'
  | 'invalid_json'
  | 'invalid_base64'
  | 'invalid_message'
  | 'unsupported_version'
  | 'expired_pairing'
  | 'text_too_large';

export class ProtocolError extends Error {
  public readonly code: ProtocolErrorCode;

  constructor(code: ProtocolErrorCode, message: string) {
    super(message);
    this.name = 'ProtocolError';
    this.code = code;
  }
}

/** QR payload rendered on desktop and scanned (or pasted on emulator) by phone. */
export interface PairingQrPayload {
  readonly v: typeof PROTOCOL_VERSION;
  readonly pk: string; // desktop X25519 public key (32 B base64)
  readonly secret: string; // one-time pairing secret (32 B base64)
  readonly host: string;
  readonly port: number;
  readonly exp: number; // epoch ms (2 minutes from creation)
}

export interface ParsedPairingQr {
  readonly version: typeof PROTOCOL_VERSION;
  readonly desktopPublicKey: Uint8Array;
  readonly pairingSecret: Uint8Array;
  readonly host: string;
  readonly port: number;
  readonly expiresAtMs: number;
}

/** Stored securely on both devices (expo-secure-store / Electron safeStorage). */
export interface StoredPairingRecord {
  readonly version: typeof PROTOCOL_VERSION;
  readonly pairIdBase64: string;
  readonly desktopToPhoneKeyBase64: string;
  readonly phoneToDesktopKeyBase64: string;
  readonly confirmationCode: string;
  readonly host: string;
  readonly port: number;
  readonly pairedAtMs: number;
}

export interface PairInitWireMessage {
  readonly v: typeof PROTOCOL_VERSION;
  readonly type: 'pair_init';
  readonly phonePk: string;
  readonly mac: string;
}

export interface PairAckWireMessage {
  readonly v: typeof PROTOCOL_VERSION;
  readonly type: 'pair_ack';
  readonly pairId: string;
  readonly mac: string;
}

export interface PairErrorWireMessage {
  readonly v: typeof PROTOCOL_VERSION;
  readonly type: 'pair_error';
  readonly reason: string;
}

export interface HelloWireMessage {
  readonly v: typeof PROTOCOL_VERSION;
  readonly type: 'hello';
  readonly pairId: string;
  readonly clientNonce: string;
  readonly mac: string;
}

export interface HelloAckWireMessage {
  readonly v: typeof PROTOCOL_VERSION;
  readonly type: 'hello_ack';
  readonly serverNonce: string;
  readonly mac: string;
}

export interface EncryptedWireMessage {
  readonly v: typeof PROTOCOL_VERSION;
  readonly type: 'enc';
  readonly dir: Direction;
  readonly counter: number;
  readonly nonce: string;
  readonly ct: string;
}

export type WireMessage =
  | PairInitWireMessage
  | PairAckWireMessage
  | PairErrorWireMessage
  | HelloWireMessage
  | HelloAckWireMessage
  | EncryptedWireMessage;

/** Inner plaintext messages protected by AES-256-GCM inside EncryptedWireMessage. */
export interface InnerTextMessage {
  readonly type: 'text';
  readonly id: string;
  readonly text: string;
}

export interface InnerAckMessage {
  readonly type: 'ack';
  readonly id: string;
}

export interface InnerSettingsMessage {
  readonly type: 'settings';
  readonly id: string;
  readonly c2p: boolean;
  readonly p2c: boolean;
}

export interface InnerUnpairMessage {
  readonly type: 'unpair';
  readonly id: string;
}

export type InnerMessage =
  | InnerTextMessage
  | InnerAckMessage
  | InnerSettingsMessage
  | InnerUnpairMessage;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidId(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_MESSAGE_ID_LEN;
}

function isValidHost(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.trim().length <= MAX_HOST_LEN;
}

function isValidPort(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535;
}

function decodeExactBase64(value: unknown, expectedBytes: number, fieldName: string): Uint8Array {
  if (typeof value !== 'string') {
    throw new ProtocolError('invalid_message', `${fieldName} must be a base64 string`);
  }
  let bytes: Uint8Array;
  try {
    bytes = base64ToBytes(value);
  } catch {
    throw new ProtocolError('invalid_base64', `${fieldName} is not valid base64`);
  }
  if (bytes.byteLength !== expectedBytes) {
    throw new ProtocolError('invalid_message', `${fieldName} must be ${expectedBytes} bytes`);
  }
  return bytes;
}

export function createPairingQrPayload(
  desktopPublicKey: Uint8Array,
  pairingSecret: Uint8Array,
  host: string,
  port: number,
  nowMs: number,
): PairingQrPayload {
  return {
    v: PROTOCOL_VERSION,
    pk: bytesToBase64(desktopPublicKey),
    secret: bytesToBase64(pairingSecret),
    host: host.trim(),
    port,
    exp: nowMs + PAIRING_TTL_MS,
  };
}

export function parsePairingQrPayload(raw: string, nowMs: number): ParsedPairingQr {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.trim()) as unknown;
  } catch {
    throw new ProtocolError('invalid_json', 'QR code is not valid JSON');
  }
  if (!isPlainRecord(parsed)) {
    throw new ProtocolError('invalid_message', 'QR payload must be an object');
  }
  if (parsed['v'] !== PROTOCOL_VERSION) {
    throw new ProtocolError('unsupported_version', 'Unsupported pairing protocol version');
  }
  const desktopPublicKey = decodeExactBase64(parsed['pk'], KEY_BYTES, 'pk');
  const pairingSecret = decodeExactBase64(parsed['secret'], KEY_BYTES, 'secret');
  const host = parsed['host'];
  const port = parsed['port'];
  const exp = parsed['exp'];

  if (!isValidHost(host)) {
    throw new ProtocolError('invalid_message', 'QR host is invalid');
  }
  if (!isValidPort(port)) {
    throw new ProtocolError('invalid_message', 'QR port is invalid');
  }
  if (typeof exp !== 'number' || !Number.isFinite(exp)) {
    throw new ProtocolError('invalid_message', 'QR expiry is invalid');
  }
  if (nowMs > exp) {
    throw new ProtocolError('expired_pairing', 'Pairing QR code has expired');
  }
  if (exp > nowMs + PAIRING_TTL_MS + 30_000) {
    throw new ProtocolError('invalid_message', 'QR expiry window is too far in the future');
  }

  return {
    version: PROTOCOL_VERSION,
    desktopPublicKey,
    pairingSecret,
    host: host.trim(),
    port,
    expiresAtMs: exp,
  };
}

export function encodeWireMessage(message: WireMessage): Uint8Array {
  return encodeFrame(utf8Encode(JSON.stringify(message)));
}

export function decodeWireMessage(frameBytes: Uint8Array): WireMessage {
  let raw: string;
  try {
    raw = utf8Decode(frameBytes);
  } catch {
    throw new ProtocolError('invalid_utf8', 'Wire frame is not valid UTF-8');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new ProtocolError('invalid_json', 'Wire frame is not valid JSON');
  }

  if (!isPlainRecord(parsed)) {
    throw new ProtocolError('invalid_message', 'Wire message must be an object');
  }
  if (parsed['v'] !== PROTOCOL_VERSION) {
    throw new ProtocolError('unsupported_version', 'Unsupported protocol version');
  }

  const msgType = parsed['type'];

  if (msgType === 'pair_init') {
    decodeExactBase64(parsed['phonePk'], KEY_BYTES, 'phonePk');
    decodeExactBase64(parsed['mac'], MAC_BYTES, 'mac');
    return {
      v: PROTOCOL_VERSION,
      type: 'pair_init',
      phonePk: parsed['phonePk'] as string,
      mac: parsed['mac'] as string,
    };
  }

  if (msgType === 'pair_ack') {
    decodeExactBase64(parsed['pairId'], PAIR_ID_BYTES, 'pairId');
    decodeExactBase64(parsed['mac'], MAC_BYTES, 'mac');
    return {
      v: PROTOCOL_VERSION,
      type: 'pair_ack',
      pairId: parsed['pairId'] as string,
      mac: parsed['mac'] as string,
    };
  }

  if (msgType === 'pair_error') {
    const reason = parsed['reason'];
    if (typeof reason !== 'string' || reason.length === 0 || reason.length > 160) {
      throw new ProtocolError('invalid_message', 'pair_error.reason is invalid');
    }
    return { v: PROTOCOL_VERSION, type: 'pair_error', reason };
  }

  if (msgType === 'hello') {
    decodeExactBase64(parsed['pairId'], PAIR_ID_BYTES, 'pairId');
    decodeExactBase64(parsed['clientNonce'], SESSION_NONCE_BYTES, 'clientNonce');
    decodeExactBase64(parsed['mac'], MAC_BYTES, 'mac');
    return {
      v: PROTOCOL_VERSION,
      type: 'hello',
      pairId: parsed['pairId'] as string,
      clientNonce: parsed['clientNonce'] as string,
      mac: parsed['mac'] as string,
    };
  }

  if (msgType === 'hello_ack') {
    decodeExactBase64(parsed['serverNonce'], SESSION_NONCE_BYTES, 'serverNonce');
    decodeExactBase64(parsed['mac'], MAC_BYTES, 'mac');
    return {
      v: PROTOCOL_VERSION,
      type: 'hello_ack',
      serverNonce: parsed['serverNonce'] as string,
      mac: parsed['mac'] as string,
    };
  }

  if (msgType === 'enc') {
    const dir = parsed['dir'];
    const counter = parsed['counter'];
    const ct = parsed['ct'];
    if (dir !== 'd2p' && dir !== 'p2d') {
      throw new ProtocolError('invalid_message', 'enc.dir must be d2p or p2d');
    }
    if (typeof counter !== 'number' || !Number.isSafeInteger(counter) || counter < 1) {
      throw new ProtocolError('invalid_message', 'enc.counter must be a positive safe integer');
    }
    decodeExactBase64(parsed['nonce'], NONCE_BYTES, 'nonce');
    if (typeof ct !== 'string' || ct.length === 0) {
      throw new ProtocolError('invalid_message', 'enc.ct must be a non-empty base64 string');
    }
    return {
      v: PROTOCOL_VERSION,
      type: 'enc',
      dir,
      counter,
      nonce: parsed['nonce'] as string,
      ct,
    };
  }

  throw new ProtocolError('invalid_message', 'Unknown wire message type');
}

export function encodeInnerMessage(message: InnerMessage): Uint8Array {
  if (message.type === 'text') {
    const byteLen = utf8ByteLength(message.text);
    if (byteLen > MAX_CLIPBOARD_BYTES) {
      throw new ProtocolError(
        'text_too_large',
        `Text (${byteLen} B) exceeds maximum (${MAX_CLIPBOARD_BYTES} B)`,
      );
    }
  }
  return utf8Encode(JSON.stringify(message));
}

export function decodeInnerMessage(plaintextBytes: Uint8Array): InnerMessage {
  let raw: string;
  try {
    raw = utf8Decode(plaintextBytes);
  } catch {
    throw new ProtocolError('invalid_utf8', 'Decrypted payload is not valid UTF-8');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new ProtocolError('invalid_json', 'Decrypted payload is not valid JSON');
  }

  if (!isPlainRecord(parsed)) {
    throw new ProtocolError('invalid_message', 'Inner message must be an object');
  }

  const msgType = parsed['type'];
  const id = parsed['id'];
  if (!isValidId(id)) {
    throw new ProtocolError('invalid_message', 'Inner message id is invalid');
  }

  if (msgType === 'ack') {
    return { type: 'ack', id };
  }

  if (msgType === 'settings') {
    const c2p = parsed['c2p'];
    const p2c = parsed['p2c'];
    if (typeof c2p !== 'boolean' || typeof p2c !== 'boolean') {
      throw new ProtocolError('invalid_message', 'settings flags must be booleans');
    }
    return { type: 'settings', id, c2p, p2c };
  }

  if (msgType === 'unpair') {
    return { type: 'unpair', id };
  }

  if (msgType === 'text') {
    const text = parsed['text'];
    if (typeof text !== 'string') {
      throw new ProtocolError('invalid_message', 'text payload must be a string');
    }
    const byteLen = utf8ByteLength(text);
    if (byteLen > MAX_CLIPBOARD_BYTES) {
      throw new ProtocolError(
        'text_too_large',
        `Text (${byteLen} B) exceeds maximum (${MAX_CLIPBOARD_BYTES} B)`,
      );
    }
    return { type: 'text', id, text };
  }

  throw new ProtocolError('invalid_message', 'Unknown inner message type');
}
