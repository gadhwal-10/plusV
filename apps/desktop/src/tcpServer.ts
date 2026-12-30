import { randomBytes as nodeRandomBytes } from 'node:crypto';
import * as net from 'node:net';
import * as os from 'node:os';
import {
  CryptoError,
  DEFAULT_PORT,
  DirectionalSessionCipher,
  FrameDecoder,
  FrameError,
  HANDSHAKE_TIMEOUT_MS,
  KEY_BYTES,
  MAX_CLIPBOARD_BYTES,
  PROTOCOL_VERSION,
  ProtocolError,
  SESSION_NONCE_BYTES,
  base64ToBytes,
  bytesToBase64,
  computeHelloAckMac,
  computeHelloMac,
  computePairAckMac,
  computePairInitMac,
  computeX25519SharedSecret,
  constantTimeEqual,
  createPairingQrPayload,
  decodeInnerMessage,
  decodeWireMessage,
  derivePairingKeys,
  deriveSessionKeys,
  encodeInnerMessage,
  encodeWireMessage,
  generateX25519KeyPair,
  utf8ByteLength,
  verifyMac,
  type KeyPair,
  type PairingQrPayload,
  type StoredPairingRecord,
  type SyncSettings,
} from '@plusv/core';

const ACK_WAIT_MS = 3000;

const secureRandom = (length: number): Uint8Array => new Uint8Array(nodeRandomBytes(length));

export interface TcpServerCallbacks {
  readonly onListening: (port: number) => void;
  readonly onPaired: (record: StoredPairingRecord) => void;
  readonly onPairingExpired: () => void;
  readonly onClientConnected: (peerAddress: string) => void;
  readonly onClientDisconnected: (reason: string) => void;
  readonly onSettingsReceived: (settings: SyncSettings) => void;
  readonly onTextReceived: (text: string, byteLength: number) => void;
  readonly onRemoteUnpair: () => void;
  readonly onServerError: (message: string) => void;
}

interface ActivePairingSession {
  readonly keyPair: KeyPair;
  readonly secret: Uint8Array;
  readonly expiresAtMs: number;
  readonly host: string;
  readonly timer: NodeJS.Timeout;
  used: boolean;
}

interface PendingAck {
  readonly timer: NodeJS.Timeout;
  readonly resolve: (ok: boolean) => void;
}

export function getLocalIpv4Addresses(): string[] {
  const interfaces = os.networkInterfaces();
  const addresses: string[] = [];

  for (const entries of Object.values(interfaces)) {
    if (!entries) {
      continue;
    }
    for (const entry of entries) {
      if (entry.family === 'IPv4' && !entry.internal) {
        addresses.push(entry.address);
      }
    }
  }

  return addresses;
}

/**
 * Authenticated, AES-256-GCM encrypted TCP server.
 * Obeys sync settings pushed by the phone and never logs clipboard text or keys.
 */
export class EncryptedTcpServer {
  private readonly callbacks: TcpServerCallbacks;
  private readonly port: number;
  private server: net.Server | null = null;
  private activeSocket: net.Socket | null = null;
  private handshakeTimer: NodeJS.Timeout | null = null;
  private sessionCipher: DirectionalSessionCipher | null = null;
  private pairingRecord: StoredPairingRecord | null;
  private activePairing: ActivePairingSession | null = null;
  private readonly decoder = new FrameDecoder();
  private readonly pendingAcks = new Map<string, PendingAck>();
  private lastSettings: SyncSettings | null = null;
  private unsentText: string | null = null;
  private textSequence = 0;
  private readonly seenNonces = new Set<string>();

  constructor(
    callbacks: TcpServerCallbacks,
    initialRecord: StoredPairingRecord | null,
    port: number = DEFAULT_PORT,
  ) {
    this.callbacks = callbacks;
    this.pairingRecord = initialRecord;
    this.port = port;
  }

  public start(): void {
    if (this.server !== null) {
      return;
    }

    const server = net.createServer((socket) => {
      this.gateConnection(socket);
    });

    server.on('error', (err: NodeJS.ErrnoException) => {
      const msg =
        err.code === 'EADDRINUSE'
          ? `Port ${this.port} is already in use.`
          : `TCP server error (${err.code ?? 'unknown'}).`;
      this.callbacks.onServerError(msg);
    });

    server.listen(this.port, '0.0.0.0', () => {
      this.callbacks.onListening(this.port);
    });

    this.server = server;
  }

  public stop(): void {
    this.cancelPairing();
    this.forgetUnsent();
    this.closeActiveSocket('Server stopped.');
    if (this.server !== null) {
      this.server.close();
      this.server = null;
    }
  }

  public isConnected(): boolean {
    return this.activeSocket !== null && !this.activeSocket.destroyed && this.sessionCipher !== null;
  }

  public startPairing(host: string): PairingQrPayload {
    this.cancelPairing();

    const keyPair = generateX25519KeyPair(secureRandom);
    const secret = secureRandom(KEY_BYTES);
    const now = Date.now();
    const payload = createPairingQrPayload(keyPair.publicKey, secret, host, this.port, now);

    const timer = setTimeout(() => {
      if (this.activePairing !== null && !this.activePairing.used) {
        this.activePairing = null;
        this.callbacks.onPairingExpired();
      }
    }, payload.exp - now);

    this.activePairing = {
      keyPair,
      secret,
      expiresAtMs: payload.exp,
      host: payload.host,
      timer,
      used: false,
    };

    return payload;
  }

  public cancelPairing(): void {
    if (this.activePairing !== null) {
      clearTimeout(this.activePairing.timer);
      this.activePairing = null;
    }
  }

  public clearPairingRecord(): void {
    this.pairingRecord = null;
    this.cancelPairing();
    this.forgetUnsent();
    this.closeActiveSocket('Unpaired by phone.');
  }

  public async sendClipboardText(text: string): Promise<boolean> {
    this.textSequence += 1;
    const sequence = this.textSequence;
    this.unsentText = null;
    const ok = await this.writeText(text);
    // Keep only the newest failed copy, in memory, to resend after reconnecting.
    if (!ok && sequence === this.textSequence) {
      this.unsentText = text;
    }
    return ok;
  }

  private writeText(text: string): Promise<boolean> {
    if (text.length === 0 || utf8ByteLength(text) > MAX_CLIPBOARD_BYTES) {
      return Promise.resolve(false);
    }

    const socket = this.activeSocket;
    const cipher = this.sessionCipher;
    if (socket === null || socket.destroyed || cipher === null) {
      return Promise.resolve(false);
    }

    const id = Buffer.from(secureRandom(8)).toString('hex');
    let frame: Uint8Array;
    try {
      const inner = encodeInnerMessage({ type: 'text', id, text });
      const encrypted = cipher.encrypt(inner);
      frame = encodeWireMessage({
        v: PROTOCOL_VERSION,
        type: 'enc',
        dir: encrypted.dir,
        counter: encrypted.counter,
        nonce: bytesToBase64(encrypted.nonce),
        ct: bytesToBase64(encrypted.ciphertext),
      });
    } catch {
      return Promise.resolve(false);
    }

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingAcks.delete(id);
        resolve(false);
        if (this.activeSocket === socket) {
          this.closeActiveSocket('Phone stopped responding.');
          this.callbacks.onClientDisconnected('Phone stopped responding.');
        }
      }, ACK_WAIT_MS);

      this.pendingAcks.set(id, { timer, resolve });

      socket.write(frame, (err) => {
        if (err) {
          const pending = this.pendingAcks.get(id);
          if (pending) {
            clearTimeout(pending.timer);
            this.pendingAcks.delete(id);
            pending.resolve(false);
          }
        }
      });
    });
  }

  /** Holds a new connection aside until its first message is authenticated. */
  private gateConnection(socket: net.Socket): void {
    const decoder = new FrameDecoder();
    const chunks: Buffer[] = [];
    const timer = setTimeout(() => socket.destroy(), HANDSHAKE_TIMEOUT_MS);
    const ignore = (): void => {};
    const clear = (): void => clearTimeout(timer);
    const onData = (chunk: Buffer): void => {
      chunks.push(chunk);
      try {
        const [first] = decoder.push(chunk);
        if (first === undefined) {
          return;
        }
        if (!this.isGenuine(socket, decodeWireMessage(first))) {
          socket.off('data', onData);
          socket.end();
          return;
        }
      } catch {
        socket.destroy();
        return;
      }
      clear();
      socket.off('data', onData);
      socket.off('error', ignore);
      socket.off('close', clear);
      this.handleConnection(socket);
      this.handleChunk(socket, Buffer.concat(chunks));
    };
    socket.on('data', onData);
    socket.on('error', ignore);
    socket.on('close', clear);
  }

  private isGenuine(socket: net.Socket, wire: ReturnType<typeof decodeWireMessage>): boolean {
    if (wire.type === 'pair_init') {
      const pairing = this.activePairing;
      const ok =
        pairing !== null &&
        !pairing.used &&
        Date.now() <= pairing.expiresAtMs &&
        verifyMac(
          computePairInitMac(pairing.secret, pairing.keyPair.publicKey, base64ToBytes(wire.phonePk)),
          base64ToBytes(wire.mac),
        );
      if (!ok) {
        this.sendPairError(socket, 'Pairing failed. Generate a new QR code on desktop.');
      }
      return ok;
    }
    if (wire.type !== 'hello') {
      return false;
    }
    const record = this.pairingRecord;
    if (record === null || wire.pairId !== record.pairIdBase64) {
      this.sendPairError(socket, 'Unknown paired device.');
      return false;
    }
    const expected = computeHelloMac(
      base64ToBytes(record.phoneToDesktopKeyBase64),
      base64ToBytes(record.pairIdBase64),
      base64ToBytes(wire.clientNonce),
    );
    if (!verifyMac(expected, base64ToBytes(wire.mac)) || this.seenNonces.has(wire.clientNonce)) {
      return false;
    }
    this.seenNonces.add(wire.clientNonce); // Rejects a replayed hello.
    return true;
  }

  private handleConnection(socket: net.Socket): void {
    this.closeActiveSocket('Replaced by a new connection.');

    this.decoder.reset();
    this.sessionCipher = null;
    this.activeSocket = socket;
    this.lastSettings = null;
    socket.setNoDelay(true);

    this.handshakeTimer = setTimeout(() => {
      if (this.activeSocket === socket && this.sessionCipher === null) {
        this.callbacks.onClientDisconnected('Handshake timed out.');
        socket.destroy();
      }
    }, HANDSHAKE_TIMEOUT_MS);

    socket.on('data', (chunk: Buffer) => {
      if (this.activeSocket !== socket) {
        return;
      }
      this.handleChunk(socket, chunk);
    });

    socket.on('error', () => {
      if (this.activeSocket === socket) {
        this.callbacks.onClientDisconnected('Connection error.');
      }
    });

    socket.on('close', () => {
      if (this.activeSocket === socket) {
        this.clearHandshakeTimer();
        this.activeSocket = null;
        this.sessionCipher = null;
        this.decoder.reset();
        this.failAllPendingAcks();
        this.callbacks.onClientDisconnected('Phone disconnected.');
      }
    });
  }

  private handleChunk(socket: net.Socket, chunk: Buffer): void {
    let frames: Uint8Array[];
    try {
      frames = this.decoder.push(chunk);
    } catch (err: unknown) {
      const reason =
        err instanceof FrameError ? `Framing error (${err.code}).` : 'Framing error.';
      this.callbacks.onClientDisconnected(reason);
      socket.destroy();
      return;
    }

    for (const frameBytes of frames) {
      try {
        const wire = decodeWireMessage(frameBytes);

        if (wire.type === 'pair_init') {
          this.handlePairInit(socket, wire.phonePk, wire.mac);
          continue;
        }
        if (wire.type === 'hello') {
          this.handleHello(socket, wire.pairId, wire.clientNonce, wire.mac);
          continue;
        }
        if (wire.type === 'enc') {
          this.handleEncrypted(socket, wire);
          continue;
        }

        this.callbacks.onClientDisconnected('Unexpected protocol message.');
        socket.destroy();
        return;
      } catch (err: unknown) {
        const reason =
          err instanceof ProtocolError
            ? `Protocol error (${err.code}).`
            : err instanceof CryptoError
              ? `Security check failed (${err.code}).`
              : 'Malformed or unauthorized message.';
        this.callbacks.onClientDisconnected(reason);
        socket.destroy();
        return;
      }
    }
  }

  private handlePairInit(socket: net.Socket, phonePkBase64: string, macBase64: string): void {
    const pairing = this.activePairing;
    if (pairing === null || pairing.used || Date.now() > pairing.expiresAtMs) {
      this.sendPairError(socket, 'No active pairing code. Generate a new QR code on desktop.');
      socket.destroy();
      return;
    }

    const phonePk = base64ToBytes(phonePkBase64);
    const receivedMac = base64ToBytes(macBase64);
    const expectedMac = computePairInitMac(pairing.secret, pairing.keyPair.publicKey, phonePk);

    if (!verifyMac(expectedMac, receivedMac)) {
      this.cancelPairing();
      this.sendPairError(socket, 'Pairing authentication failed.');
      this.callbacks.onPairingExpired();
      socket.destroy();
      return;
    }

    const shared = computeX25519SharedSecret(pairing.keyPair.secretKey, phonePk);
    const derived = derivePairingKeys(shared, pairing.keyPair.publicKey, phonePk, pairing.secret);
    const ackMac = computePairAckMac(
      pairing.secret,
      pairing.keyPair.publicKey,
      phonePk,
      derived.pairId,
    );

    pairing.used = true;
    this.cancelPairing();

    const record: StoredPairingRecord = {
      version: PROTOCOL_VERSION,
      pairIdBase64: bytesToBase64(derived.pairId),
      desktopToPhoneKeyBase64: bytesToBase64(derived.desktopToPhoneKey),
      phoneToDesktopKeyBase64: bytesToBase64(derived.phoneToDesktopKey),
      confirmationCode: derived.confirmationCode,
      host: pairing.host,
      port: this.port,
      pairedAtMs: Date.now(),
    };

    try {
      this.callbacks.onPaired(record);
    } catch {
      this.sendPairError(socket, 'Desktop could not save pairing keys securely.');
      socket.destroy();
      return;
    }

    this.pairingRecord = record;
    this.forgetUnsent();

    this.clearHandshakeTimer();
    this.handshakeTimer = setTimeout(() => {
      if (this.activeSocket === socket && this.sessionCipher === null) {
        this.callbacks.onClientDisconnected('Session handshake timed out after pairing.');
        socket.destroy();
      }
    }, HANDSHAKE_TIMEOUT_MS);

    socket.write(
      encodeWireMessage({
        v: PROTOCOL_VERSION,
        type: 'pair_ack',
        pairId: record.pairIdBase64,
        mac: bytesToBase64(ackMac),
      }),
    );
  }

  private handleHello(
    socket: net.Socket,
    pairIdBase64: string,
    clientNonceBase64: string,
    macBase64: string,
  ): void {
    const record = this.pairingRecord;
    if (record === null) {
      this.sendPairError(socket, 'Desktop is not paired.');
      socket.destroy();
      return;
    }

    const expectedPairId = base64ToBytes(record.pairIdBase64);
    const receivedPairId = base64ToBytes(pairIdBase64);
    if (!constantTimeEqual(expectedPairId, receivedPairId)) {
      this.sendPairError(socket, 'Unknown paired device.');
      socket.destroy();
      return;
    }

    const rootD2P = base64ToBytes(record.desktopToPhoneKeyBase64);
    const rootP2D = base64ToBytes(record.phoneToDesktopKeyBase64);
    const clientNonce = base64ToBytes(clientNonceBase64);
    const receivedMac = base64ToBytes(macBase64);

    const expectedMac = computeHelloMac(rootP2D, expectedPairId, clientNonce);
    if (!verifyMac(expectedMac, receivedMac)) {
      this.callbacks.onClientDisconnected('Session authentication failed.');
      socket.destroy();
      return;
    }

    const serverNonce = secureRandom(SESSION_NONCE_BYTES);
    const ackMac = computeHelloAckMac(rootD2P, expectedPairId, clientNonce, serverNonce);
    const sessionKeys = deriveSessionKeys(rootD2P, rootP2D, clientNonce, serverNonce);

    this.clearHandshakeTimer();
    this.sessionCipher = new DirectionalSessionCipher(
      sessionKeys.desktopToPhoneKey,
      sessionKeys.phoneToDesktopKey,
      'd2p',
      secureRandom,
    );

    socket.write(
      encodeWireMessage({
        v: PROTOCOL_VERSION,
        type: 'hello_ack',
        serverNonce: bytesToBase64(serverNonce),
        mac: bytesToBase64(ackMac),
      }),
    );

    this.callbacks.onClientConnected(socket.remoteAddress ?? 'unknown');
  }

  private handleEncrypted(
    socket: net.Socket,
    wire: {
      readonly dir: 'd2p' | 'p2d';
      readonly counter: number;
      readonly nonce: string;
      readonly ct: string;
    },
  ): void {
    const cipher = this.sessionCipher;
    if (cipher === null) {
      this.callbacks.onClientDisconnected('Rejected encrypted frame before authentication.');
      socket.destroy();
      return;
    }

    const plaintext = cipher.decrypt({
      dir: wire.dir,
      counter: wire.counter,
      nonce: base64ToBytes(wire.nonce),
      ciphertext: base64ToBytes(wire.ct),
    });

    const message = decodeInnerMessage(plaintext);

    if (message.type === 'ack') {
      const pending = this.pendingAcks.get(message.id);
      if (pending) {
        clearTimeout(pending.timer);
        this.pendingAcks.delete(message.id);
        pending.resolve(true);
      }
      return;
    }

    if (message.type === 'settings') {
      this.sendEncryptedAck(socket, cipher, message.id);
      this.applySettings({ computerToPhone: message.c2p, phoneToComputer: message.p2c });
      return;
    }

    if (message.type === 'unpair') {
      this.sendEncryptedAck(socket, cipher, message.id);
      this.callbacks.onRemoteUnpair();
      return;
    }

    // Never log message.text.
    const byteLen = utf8ByteLength(message.text);
    this.callbacks.onTextReceived(message.text, byteLen);
    this.sendEncryptedAck(socket, cipher, message.id);
  }

  private applySettings(settings: SyncSettings): void {
    const previous = this.lastSettings;
    this.lastSettings = settings;
    // The phone repeats settings as a heartbeat, so only report changes.
    if (
      previous === null ||
      previous.computerToPhone !== settings.computerToPhone ||
      previous.phoneToComputer !== settings.phoneToComputer
    ) {
      this.callbacks.onSettingsReceived(settings);
    }
    if (!settings.computerToPhone) {
      this.forgetUnsent();
    } else if (this.unsentText !== null) {
      void this.sendClipboardText(this.unsentText);
    }
  }

  private forgetUnsent(): void {
    this.unsentText = null;
    this.textSequence += 1;
  }

  private sendEncryptedAck(
    socket: net.Socket,
    cipher: DirectionalSessionCipher,
    id: string,
  ): void {
    if (socket.destroyed) {
      return;
    }
    const ackPlaintext = encodeInnerMessage({ type: 'ack', id });
    const encryptedAck = cipher.encrypt(ackPlaintext);
    socket.write(
      encodeWireMessage({
        v: PROTOCOL_VERSION,
        type: 'enc',
        dir: encryptedAck.dir,
        counter: encryptedAck.counter,
        nonce: bytesToBase64(encryptedAck.nonce),
        ct: bytesToBase64(encryptedAck.ciphertext),
      }),
    );
  }

  private sendPairError(socket: net.Socket, reason: string): void {
    if (!socket.destroyed) {
      socket.write(encodeWireMessage({ v: PROTOCOL_VERSION, type: 'pair_error', reason }));
    }
  }

  private closeActiveSocket(reason: string): void {
    this.clearHandshakeTimer();
    this.sessionCipher = null;
    if (this.activeSocket !== null) {
      const old = this.activeSocket;
      this.activeSocket = null;
      old.removeAllListeners();
      old.destroy();
    }
    this.decoder.reset();
    this.failAllPendingAcks();
    if (reason === 'Unpaired by phone.') {
      this.callbacks.onClientDisconnected(reason);
    }
  }

  private clearHandshakeTimer(): void {
    if (this.handshakeTimer !== null) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
  }

  private failAllPendingAcks(): void {
    for (const pending of this.pendingAcks.values()) {
      clearTimeout(pending.timer);
      pending.resolve(false);
    }
    this.pendingAcks.clear();
  }
}
