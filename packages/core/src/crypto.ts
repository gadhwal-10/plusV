import { gcm } from '@noble/ciphers/aes';
import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha2';
import { concatBytes, constantTimeEqual, utf8Encode } from './utf8';

export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const PAIR_ID_BYTES = 16;
export const SESSION_NONCE_BYTES = 32;

export type Direction = 'd2p' | 'p2d';

/**
 * Cryptographically secure random byte generator injected by each platform:
 * - Desktop (Electron/Node): node:crypto randomBytes
 * - Mobile (React Native/Expo): expo-crypto getRandomBytes
 */
export type RandomBytesFn = (length: number) => Uint8Array;

export type CryptoErrorCode =
  | 'invalid_key_length'
  | 'invalid_nonce_length'
  | 'weak_shared_secret'
  | 'invalid_counter'
  | 'replay_detected'
  | 'wrong_direction'
  | 'decryption_failed';

export class CryptoError extends Error {
  public readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, message: string) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}

export interface KeyPair {
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

export interface DerivedPairingKeys {
  readonly desktopToPhoneKey: Uint8Array;
  readonly phoneToDesktopKey: Uint8Array;
  readonly pairId: Uint8Array;
  readonly confirmationCode: string;
}

export interface SessionKeys {
  readonly desktopToPhoneKey: Uint8Array;
  readonly phoneToDesktopKey: Uint8Array;
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i] ?? 0;
  }
  return acc === 0;
}

function assertLength(bytes: Uint8Array, expected: number, code: CryptoErrorCode, label: string): void {
  if (bytes.byteLength !== expected) {
    throw new CryptoError(code, `${label} must be ${expected} bytes`);
  }
}

export function generateX25519KeyPair(randomBytes: RandomBytesFn): KeyPair {
  const secretKey = randomBytes(KEY_BYTES);
  assertLength(secretKey, KEY_BYTES, 'invalid_key_length', 'X25519 secret key');
  const publicKey = x25519.getPublicKey(secretKey);
  return { secretKey, publicKey };
}

export function computeX25519SharedSecret(secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  assertLength(secretKey, KEY_BYTES, 'invalid_key_length', 'X25519 secret key');
  assertLength(peerPublicKey, KEY_BYTES, 'invalid_key_length', 'X25519 peer public key');
  if (isAllZero(peerPublicKey)) {
    throw new CryptoError('weak_shared_secret', 'Rejected zero public key');
  }
  const shared = x25519.getSharedSecret(secretKey, peerPublicKey);
  if (isAllZero(shared)) {
    throw new CryptoError('weak_shared_secret', 'Rejected weak X25519 shared secret');
  }
  return shared;
}

export function computePairInitMac(
  pairingSecret: Uint8Array,
  desktopPublicKey: Uint8Array,
  phonePublicKey: Uint8Array,
): Uint8Array {
  assertLength(pairingSecret, KEY_BYTES, 'invalid_key_length', 'Pairing secret');
  assertLength(desktopPublicKey, KEY_BYTES, 'invalid_key_length', 'Desktop public key');
  assertLength(phonePublicKey, KEY_BYTES, 'invalid_key_length', 'Phone public key');
  return hmac(
    sha256,
    pairingSecret,
    concatBytes(utf8Encode('plusV-pair-init-v1'), desktopPublicKey, phonePublicKey),
  );
}

export function computePairAckMac(
  pairingSecret: Uint8Array,
  desktopPublicKey: Uint8Array,
  phonePublicKey: Uint8Array,
  pairId: Uint8Array,
): Uint8Array {
  assertLength(pairingSecret, KEY_BYTES, 'invalid_key_length', 'Pairing secret');
  assertLength(desktopPublicKey, KEY_BYTES, 'invalid_key_length', 'Desktop public key');
  assertLength(phonePublicKey, KEY_BYTES, 'invalid_key_length', 'Phone public key');
  assertLength(pairId, PAIR_ID_BYTES, 'invalid_key_length', 'Pair ID');
  return hmac(
    sha256,
    pairingSecret,
    concatBytes(utf8Encode('plusV-pair-ack-v1'), desktopPublicKey, phonePublicKey, pairId),
  );
}

export function verifyMac(expected: Uint8Array, received: Uint8Array): boolean {
  return constantTimeEqual(expected, received);
}

/**
 * Derives separate directional root keys, a pair ID, and a 6-digit visual
 * confirmation code (SAS) using HKDF-SHA256 bound to both public keys and the pairing secret.
 */
export function derivePairingKeys(
  sharedSecret: Uint8Array,
  desktopPublicKey: Uint8Array,
  phonePublicKey: Uint8Array,
  pairingSecret: Uint8Array,
): DerivedPairingKeys {
  assertLength(sharedSecret, KEY_BYTES, 'invalid_key_length', 'Shared secret');
  assertLength(desktopPublicKey, KEY_BYTES, 'invalid_key_length', 'Desktop public key');
  assertLength(phonePublicKey, KEY_BYTES, 'invalid_key_length', 'Phone public key');
  assertLength(pairingSecret, KEY_BYTES, 'invalid_key_length', 'Pairing secret');

  const transcript = concatBytes(desktopPublicKey, phonePublicKey, pairingSecret);
  const salt = sha256(concatBytes(utf8Encode('plusV-pair-salt-v1'), transcript));

  const desktopToPhoneKey = hkdf(sha256, sharedSecret, salt, utf8Encode('plusV-root-d2p-v1'), KEY_BYTES);
  const phoneToDesktopKey = hkdf(sha256, sharedSecret, salt, utf8Encode('plusV-root-p2d-v1'), KEY_BYTES);
  const pairId = hkdf(sha256, sharedSecret, salt, utf8Encode('plusV-pair-id-v1'), PAIR_ID_BYTES);
  const sasBytes = hkdf(sha256, sharedSecret, salt, utf8Encode('plusV-sas-v1'), 4);

  const view = new DataView(sasBytes.buffer, sasBytes.byteOffset, sasBytes.byteLength);
  const codeNum = view.getUint32(0, false) % 1_000_000;
  const codeStr = codeNum.toString(10).padStart(6, '0');
  const confirmationCode = `${codeStr.slice(0, 3)} ${codeStr.slice(3)}`;

  return { desktopToPhoneKey, phoneToDesktopKey, pairId, confirmationCode };
}

export function computeHelloMac(
  phoneToDesktopRootKey: Uint8Array,
  pairId: Uint8Array,
  clientNonce: Uint8Array,
): Uint8Array {
  assertLength(phoneToDesktopRootKey, KEY_BYTES, 'invalid_key_length', 'Root p2d key');
  assertLength(pairId, PAIR_ID_BYTES, 'invalid_key_length', 'Pair ID');
  assertLength(clientNonce, SESSION_NONCE_BYTES, 'invalid_nonce_length', 'Client nonce');
  return hmac(
    sha256,
    phoneToDesktopRootKey,
    concatBytes(utf8Encode('plusV-hello-v1'), pairId, clientNonce),
  );
}

export function computeHelloAckMac(
  desktopToPhoneRootKey: Uint8Array,
  pairId: Uint8Array,
  clientNonce: Uint8Array,
  serverNonce: Uint8Array,
): Uint8Array {
  assertLength(desktopToPhoneRootKey, KEY_BYTES, 'invalid_key_length', 'Root d2p key');
  assertLength(pairId, PAIR_ID_BYTES, 'invalid_key_length', 'Pair ID');
  assertLength(clientNonce, SESSION_NONCE_BYTES, 'invalid_nonce_length', 'Client nonce');
  assertLength(serverNonce, SESSION_NONCE_BYTES, 'invalid_nonce_length', 'Server nonce');
  return hmac(
    sha256,
    desktopToPhoneRootKey,
    concatBytes(utf8Encode('plusV-hello-ack-v1'), pairId, clientNonce, serverNonce),
  );
}

/**
 * Derives fresh per-connection directional AES-256-GCM keys from the stored
 * directional root keys and fresh random client/server nonces.
 */
export function deriveSessionKeys(
  desktopToPhoneRootKey: Uint8Array,
  phoneToDesktopRootKey: Uint8Array,
  clientNonce: Uint8Array,
  serverNonce: Uint8Array,
): SessionKeys {
  assertLength(desktopToPhoneRootKey, KEY_BYTES, 'invalid_key_length', 'Root d2p key');
  assertLength(phoneToDesktopRootKey, KEY_BYTES, 'invalid_key_length', 'Root p2d key');
  assertLength(clientNonce, SESSION_NONCE_BYTES, 'invalid_nonce_length', 'Client nonce');
  assertLength(serverNonce, SESSION_NONCE_BYTES, 'invalid_nonce_length', 'Server nonce');

  const salt = concatBytes(clientNonce, serverNonce);
  const desktopToPhoneKey = hkdf(
    sha256,
    desktopToPhoneRootKey,
    salt,
    utf8Encode('plusV-session-d2p-v1'),
    KEY_BYTES,
  );
  const phoneToDesktopKey = hkdf(
    sha256,
    phoneToDesktopRootKey,
    salt,
    utf8Encode('plusV-session-p2d-v1'),
    KEY_BYTES,
  );

  return { desktopToPhoneKey, phoneToDesktopKey };
}

function buildAad(direction: Direction, counter: number): Uint8Array {
  const prefix = utf8Encode('plusV-enc-v1');
  const out = new Uint8Array(prefix.byteLength + 1 + 8);
  out.set(prefix, 0);
  out[prefix.byteLength] = direction === 'd2p' ? 0x01 : 0x02;
  const view = new DataView(out.buffer, out.byteOffset + prefix.byteLength + 1, 8);
  view.setBigUint64(0, BigInt(counter), false);
  return out;
}

export interface EncryptedChunk {
  readonly dir: Direction;
  readonly counter: number;
  readonly nonce: Uint8Array;
  readonly ciphertext: Uint8Array;
}

/**
 * Stateful AES-256-GCM directional session cipher with fresh random 12-byte nonces
 * and strict monotonic counter replay protection.
 *
 * Updates the receive counter ONLY after AEAD authentication succeeds so an
 * attacker cannot poison the window with forged high counters.
 */
export class DirectionalSessionCipher {
  private readonly sendKey: Uint8Array;
  private readonly recvKey: Uint8Array;
  private readonly sendDirection: Direction;
  private readonly recvDirection: Direction;
  private readonly randomBytes: RandomBytesFn;
  private sendCounter = 0;
  private lastRecvCounter = 0;

  constructor(
    sendKey: Uint8Array,
    recvKey: Uint8Array,
    sendDirection: Direction,
    randomBytes: RandomBytesFn,
  ) {
    assertLength(sendKey, KEY_BYTES, 'invalid_key_length', 'Send key');
    assertLength(recvKey, KEY_BYTES, 'invalid_key_length', 'Receive key');
    this.sendKey = sendKey;
    this.recvKey = recvKey;
    this.sendDirection = sendDirection;
    this.recvDirection = sendDirection === 'd2p' ? 'p2d' : 'd2p';
    this.randomBytes = randomBytes;
  }

  public encrypt(plaintext: Uint8Array): EncryptedChunk {
    const nextCounter = this.sendCounter + 1;
    if (!Number.isSafeInteger(nextCounter)) {
      throw new CryptoError('invalid_counter', 'Send counter exhausted');
    }

    const nonce = this.randomBytes(NONCE_BYTES);
    assertLength(nonce, NONCE_BYTES, 'invalid_nonce_length', 'GCM nonce');

    const aad = buildAad(this.sendDirection, nextCounter);
    const cipher = gcm(this.sendKey, nonce, aad);
    const ciphertext = cipher.encrypt(plaintext);

    this.sendCounter = nextCounter;
    return {
      dir: this.sendDirection,
      counter: nextCounter,
      nonce,
      ciphertext,
    };
  }

  public decrypt(chunk: EncryptedChunk): Uint8Array {
    if (chunk.dir !== this.recvDirection) {
      throw new CryptoError('wrong_direction', 'Message direction mismatch');
    }
    if (!Number.isSafeInteger(chunk.counter) || chunk.counter < 1) {
      throw new CryptoError('invalid_counter', 'Invalid message counter');
    }
    if (chunk.counter <= this.lastRecvCounter) {
      throw new CryptoError('replay_detected', 'Rejected replayed or out-of-order message');
    }
    assertLength(chunk.nonce, NONCE_BYTES, 'invalid_nonce_length', 'GCM nonce');
    if (chunk.ciphertext.byteLength < TAG_BYTES) {
      throw new CryptoError('decryption_failed', 'Ciphertext too short');
    }

    const aad = buildAad(chunk.dir, chunk.counter);
    let plaintext: Uint8Array;
    try {
      const decipher = gcm(this.recvKey, chunk.nonce, aad);
      plaintext = decipher.decrypt(chunk.ciphertext);
    } catch {
      throw new CryptoError('decryption_failed', 'AES-GCM authentication failed');
    }

    // Advance replay counter only after authentication succeeds.
    this.lastRecvCounter = chunk.counter;
    return plaintext;
  }
}
