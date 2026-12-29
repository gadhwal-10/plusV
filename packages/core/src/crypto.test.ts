import assert from 'node:assert/strict';
import { randomBytes as nodeRandomBytes } from 'node:crypto';
import { test } from 'node:test';
import {
  CryptoError,
  DirectionalSessionCipher,
  FrameDecoder,
  FrameError,
  MAX_CLIPBOARD_BYTES,
  MAX_FRAME_BYTES,
  PAIRING_TTL_MS,
  ProtocolError,
  base64ToBytes,
  bytesToBase64,
  computeHelloAckMac,
  computeHelloMac,
  computePairAckMac,
  computePairInitMac,
  computeX25519SharedSecret,
  createPairingQrPayload,
  decodeInnerMessage,
  decodeWireMessage,
  derivePairingKeys,
  deriveSessionKeys,
  encodeFrame,
  encodeInnerMessage,
  encodeWireMessage,
  generateX25519KeyPair,
  parsePairingQrPayload,
  utf8ByteLength,
  utf8Decode,
  utf8Encode,
  verifyMac,
} from './index';

const secureRandom = (length: number): Uint8Array => new Uint8Array(nodeRandomBytes(length));

test('X25519 + HKDF pairing produces matching directional keys and confirmation code', () => {
  const desktop = generateX25519KeyPair(secureRandom);
  const phone = generateX25519KeyPair(secureRandom);
  const secret = secureRandom(32);

  const phoneMac = computePairInitMac(secret, desktop.publicKey, phone.publicKey);
  assert.equal(verifyMac(computePairInitMac(secret, desktop.publicKey, phone.publicKey), phoneMac), true);
  assert.equal(verifyMac(computePairInitMac(secureRandom(32), desktop.publicKey, phone.publicKey), phoneMac), false);

  const desktopShared = computeX25519SharedSecret(desktop.secretKey, phone.publicKey);
  const phoneShared = computeX25519SharedSecret(phone.secretKey, desktop.publicKey);
  assert.deepEqual(desktopShared, phoneShared);

  const dKeys = derivePairingKeys(desktopShared, desktop.publicKey, phone.publicKey, secret);
  const pKeys = derivePairingKeys(phoneShared, desktop.publicKey, phone.publicKey, secret);

  assert.deepEqual(dKeys.desktopToPhoneKey, pKeys.desktopToPhoneKey);
  assert.deepEqual(dKeys.phoneToDesktopKey, pKeys.phoneToDesktopKey);
  assert.deepEqual(dKeys.pairId, pKeys.pairId);
  assert.equal(dKeys.confirmationCode, pKeys.confirmationCode);
  assert.match(dKeys.confirmationCode, /^\d{3} \d{3}$/);
  assert.notDeepEqual(dKeys.desktopToPhoneKey, dKeys.phoneToDesktopKey);

  const ackMac = computePairAckMac(secret, desktop.publicKey, phone.publicKey, dKeys.pairId);
  assert.equal(
    verifyMac(computePairAckMac(secret, desktop.publicKey, phone.publicKey, pKeys.pairId), ackMac),
    true,
  );
});

test('AES-256-GCM directional encryption round-trips and uses distinct nonces', () => {
  const desktop = generateX25519KeyPair(secureRandom);
  const phone = generateX25519KeyPair(secureRandom);
  const secret = secureRandom(32);
  const dPair = derivePairingKeys(
    computeX25519SharedSecret(desktop.secretKey, phone.publicKey),
    desktop.publicKey,
    phone.publicKey,
    secret,
  );

  const clientNonce = secureRandom(32);
  const serverNonce = secureRandom(32);
  assert.equal(
    verifyMac(
      computeHelloMac(dPair.phoneToDesktopKey, dPair.pairId, clientNonce),
      computeHelloMac(dPair.phoneToDesktopKey, dPair.pairId, clientNonce),
    ),
    true,
  );
  assert.equal(
    verifyMac(
      computeHelloAckMac(dPair.desktopToPhoneKey, dPair.pairId, clientNonce, serverNonce),
      computeHelloAckMac(dPair.desktopToPhoneKey, dPair.pairId, clientNonce, serverNonce),
    ),
    true,
  );

  const session = deriveSessionKeys(
    dPair.desktopToPhoneKey,
    dPair.phoneToDesktopKey,
    clientNonce,
    serverNonce,
  );

  const desktopCipher = new DirectionalSessionCipher(
    session.desktopToPhoneKey,
    session.phoneToDesktopKey,
    'd2p',
    secureRandom,
  );
  const phoneCipher = new DirectionalSessionCipher(
    session.phoneToDesktopKey,
    session.desktopToPhoneKey,
    'p2d',
    secureRandom,
  );

  const msg1 = desktopCipher.encrypt(encodeInnerMessage({ type: 'text', id: '1', text: 'secret café 😀' }));
  const msg2 = desktopCipher.encrypt(encodeInnerMessage({ type: 'text', id: '2', text: 'secret café 😀' }));
  assert.notDeepEqual(msg1.nonce, msg2.nonce);
  assert.equal(msg1.counter, 1);
  assert.equal(msg2.counter, 2);

  const dec1 = decodeInnerMessage(phoneCipher.decrypt(msg1));
  const dec2 = decodeInnerMessage(phoneCipher.decrypt(msg2));
  assert.deepEqual(dec1, { type: 'text', id: '1', text: 'secret café 😀' });
  assert.deepEqual(dec2, { type: 'text', id: '2', text: 'secret café 😀' });

  const reply = phoneCipher.encrypt(encodeInnerMessage({ type: 'ack', id: '1' }));
  assert.deepEqual(decodeInnerMessage(desktopCipher.decrypt(reply)), { type: 'ack', id: '1' });
});

test('tampering with ciphertext, nonce, counter, or direction is rejected', () => {
  const rootD2P = secureRandom(32);
  const rootP2D = secureRandom(32);
  const session = deriveSessionKeys(rootD2P, rootP2D, secureRandom(32), secureRandom(32));

  const sender = new DirectionalSessionCipher(session.desktopToPhoneKey, session.phoneToDesktopKey, 'd2p', secureRandom);
  const receiver = new DirectionalSessionCipher(session.phoneToDesktopKey, session.desktopToPhoneKey, 'p2d', secureRandom);

  const enc = sender.encrypt(utf8Encode('tamper check'));

  // Tamper ciphertext byte
  const badCt = enc.ciphertext.slice();
  badCt[0] = (badCt[0] ?? 0) ^ 0x01;
  assert.throws(
    () => receiver.decrypt({ ...enc, ciphertext: badCt }),
    (err: unknown) => err instanceof CryptoError && err.code === 'decryption_failed',
  );

  // Tamper nonce byte
  const badNonce = enc.nonce.slice();
  badNonce[0] = (badNonce[0] ?? 0) ^ 0x01;
  assert.throws(
    () => receiver.decrypt({ ...enc, nonce: badNonce }),
    (err: unknown) => err instanceof CryptoError && err.code === 'decryption_failed',
  );

  // Tamper counter (AAD bound) — also must not poison lastRecvCounter!
  assert.throws(
    () => receiver.decrypt({ ...enc, counter: 99 }),
    (err: unknown) => err instanceof CryptoError && err.code === 'decryption_failed',
  );

  // Wrong direction
  assert.throws(
    () => receiver.decrypt({ ...enc, dir: 'p2d' }),
    (err: unknown) => err instanceof CryptoError && err.code === 'wrong_direction',
  );

  // Original untampered message still decrypts cleanly (counter was NOT poisoned).
  assert.equal(utf8Decode(receiver.decrypt(enc)), 'tamper check');
});

test('replayed and out-of-order counters are rejected', () => {
  const session = deriveSessionKeys(secureRandom(32), secureRandom(32), secureRandom(32), secureRandom(32));
  const sender = new DirectionalSessionCipher(session.desktopToPhoneKey, session.phoneToDesktopKey, 'd2p', secureRandom);
  const receiver = new DirectionalSessionCipher(session.phoneToDesktopKey, session.desktopToPhoneKey, 'p2d', secureRandom);

  const m1 = sender.encrypt(utf8Encode('first'));
  const m2 = sender.encrypt(utf8Encode('second'));

  // Deliver m2 first, then replay m2 and old m1.
  assert.equal(utf8Decode(receiver.decrypt(m2)), 'second');
  assert.throws(
    () => receiver.decrypt(m2),
    (err: unknown) => err instanceof CryptoError && err.code === 'replay_detected',
  );
  assert.throws(
    () => receiver.decrypt(m1),
    (err: unknown) => err instanceof CryptoError && err.code === 'replay_detected',
  );
});

test('QR payload enforces 2 minute expiry and strict validation', () => {
  const desktop = generateX25519KeyPair(secureRandom);
  const secret = secureRandom(32);
  const now = 1_700_000_000_000;
  const qr = createPairingQrPayload(desktop.publicKey, secret, '192.168.1.10', 45873, now);
  const raw = JSON.stringify(qr);

  const parsed = parsePairingQrPayload(raw, now + PAIRING_TTL_MS - 1);
  assert.deepEqual(parsed.desktopPublicKey, desktop.publicKey);
  assert.deepEqual(parsed.pairingSecret, secret);
  assert.equal(parsed.host, '192.168.1.10');
  assert.equal(parsed.port, 45873);

  assert.throws(
    () => parsePairingQrPayload(raw, now + PAIRING_TTL_MS + 1),
    (err: unknown) => err instanceof ProtocolError && err.code === 'expired_pairing',
  );
});

test('oversized clipboard text and oversized TCP frames are rejected', () => {
  const tooLargeText = 'a'.repeat(MAX_CLIPBOARD_BYTES + 1);
  assert.equal(utf8ByteLength(tooLargeText), MAX_CLIPBOARD_BYTES + 1);
  assert.throws(
    () => encodeInnerMessage({ type: 'text', id: 'big', text: tooLargeText }),
    (err: unknown) => err instanceof ProtocolError && err.code === 'text_too_large',
  );

  const decoder = new FrameDecoder();
  const oversizedHeader = new Uint8Array(4);
  new DataView(oversizedHeader.buffer).setUint32(0, MAX_FRAME_BYTES + 1, false);
  assert.throws(
    () => decoder.push(oversizedHeader),
    (err: unknown) => err instanceof FrameError && err.code === 'frame_too_large',
  );

  // Split framing round-trip works.
  const frame = encodeWireMessage({
    v: 1,
    type: 'enc',
    dir: 'd2p',
    counter: 1,
    nonce: bytesToBase64(secureRandom(12)),
    ct: bytesToBase64(secureRandom(24)),
  });
  const part1 = frame.slice(0, 7);
  const part2 = frame.slice(7);
  assert.equal(decoder.push(part1).length, 0);
  const decodedFrames = decoder.push(part2);
  assert.equal(decodedFrames.length, 1);
  const wire = decodeWireMessage(decodedFrames[0]!);
  assert.equal(wire.type, 'enc');
  assert.deepEqual(base64ToBytes(encodeFrame(new Uint8Array([1, 2, 3])).byteLength === 7 ? 'AQID' : ''), new Uint8Array([1, 2, 3]));
});

test('rejects legacy plaintext dummy_text wire messages after Milestone 3', () => {
  const legacy = encodeFrame(
    utf8Encode(JSON.stringify({ v: 1, type: 'dummy_text', id: 'old', text: 'hello' })),
  );
  const decoder = new FrameDecoder();
  const [frame] = decoder.push(legacy);
  assert.ok(frame);
  assert.throws(
    () => decodeWireMessage(frame),
    (err: unknown) => err instanceof ProtocolError && err.code === 'invalid_message',
  );
});
