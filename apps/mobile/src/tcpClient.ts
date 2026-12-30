import { AppState } from 'react-native';
import * as Crypto from 'expo-crypto';
import TcpSocket from 'react-native-tcp-socket';
import {
  CryptoError,
  DirectionalSessionCipher,
  FrameDecoder,
  FrameError,
  HANDSHAKE_TIMEOUT_MS,
  MAX_CLIPBOARD_BYTES,
  PROTOCOL_VERSION,
  ProtocolError,
  SESSION_NONCE_BYTES,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  computeHelloAckMac,
  computeHelloMac,
  computePairAckMac,
  computePairInitMac,
  computeX25519SharedSecret,
  constantTimeEqual,
  decodeInnerMessage,
  decodeWireMessage,
  derivePairingKeys,
  deriveSessionKeys,
  encodeInnerMessage,
  encodeWireMessage,
  generateX25519KeyPair,
  parsePairingQrPayload,
  utf8ByteLength,
  utf8Encode,
  verifyMac,
  type InnerMessage,
  type KeyPair,
  type ParsedPairingQr,
  type StoredPairingRecord,
  type SyncSettings,
} from '@plusv/core';

const ACK_WAIT_MS = 3000;
const CONNECT_TIMEOUT_MS = 3000;
const PAIR_CONNECT_TIMEOUT_MS = 5000;
const HEARTBEAT_MS = 5000;
const BACKOFF_MS = [250, 500, 1000, 2000, 3000];

const secureRandom = (length: number): Uint8Array => Crypto.getRandomBytes(length);

export type TcpClientState =
  | 'disconnected'
  | 'pairing'
  | 'connecting'
  | 'connected'
  | 'reconnecting';

export interface TcpClientCallbacks {
  readonly onStateChange: (state: TcpClientState, detail: string) => void;
  readonly onPaired: (record: StoredPairingRecord) => void;
  readonly onTextReceived: (text: string, byteLength: number) => void;
}

interface PendingPairing {
  readonly parsedQr: ParsedPairingQr;
  readonly phoneKeyPair: KeyPair;
  readonly host: string;
  readonly port: number;
}

interface PendingHello {
  readonly record: StoredPairingRecord;
  readonly clientNonce: Uint8Array;
}

interface PendingAck {
  readonly timer: ReturnType<typeof setTimeout>;
  readonly resolve: (ok: boolean) => void;
}

function toUint8Array(chunk: string | Uint8Array): Uint8Array {
  if (typeof chunk === 'string') {
    return utf8Encode(chunk);
  }
  return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
}

/**
 * Authenticated, AES-256-GCM encrypted TCP client.
 * Never logs clipboard text or keys.
 */
export class EncryptedTcpClient {
  private readonly callbacks: TcpClientCallbacks;
  private socket: TcpSocket.Socket | null = null;
  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;
  private sessionCipher: DirectionalSessionCipher | null = null;
  private pendingPairing: PendingPairing | null = null;
  private pendingHello: PendingHello | null = null;
  private activeRecord: StoredPairingRecord | null = null;
  private readonly decoder = new FrameDecoder();
  private readonly pendingAcks = new Map<string, PendingAck>();
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectAttempt = 0;
  private shouldStayConnected = false;
  private targetHost = '';
  private targetPort = 0;
  private lastSettings: SyncSettings | null = null;
  private unsentText: string | null = null;
  private textSequence = 0;

  constructor(callbacks: TcpClientCallbacks) {
    this.callbacks = callbacks;
    // Retry at once when the app returns to the foreground.
    AppState.addEventListener('change', (state) => {
      if (state === 'active' && this.shouldStayConnected && this.reconnectTimer !== null) {
        this.clearReconnectTimer();
        this.reconnectAttempt = 0;
        this.openSocket('reconnecting');
      }
    });
  }

  public isConnected(): boolean {
    return this.socket !== null && !this.socket.destroyed && this.sessionCipher !== null;
  }

  public pairWithQr(
    rawQr: string,
    hostOverride?: string,
  ): { ok: true } | { ok: false; error: string } {
    let parsedQr: ParsedPairingQr;
    try {
      parsedQr = parsePairingQrPayload(rawQr, Date.now());
    } catch (err: unknown) {
      if (err instanceof ProtocolError) {
        return { ok: false, error: err.message };
      }
      return { ok: false, error: 'Could not read pairing QR code.' };
    }

    const host = hostOverride?.trim() || parsedQr.host;
    const phoneKeyPair = generateX25519KeyPair(secureRandom);

    this.disconnect();
    this.pendingPairing = { parsedQr, phoneKeyPair, host, port: parsedQr.port };
    this.targetHost = host;
    this.targetPort = parsedQr.port;
    this.openSocket('pairing');
    return { ok: true };
  }

  public connect(record: StoredPairingRecord, hostOverride?: string): void {
    this.disconnect();
    this.activeRecord = record;
    this.shouldStayConnected = true;
    this.targetHost = hostOverride?.trim() || record.host;
    this.targetPort = record.port;
    this.reconnectAttempt = 0;
    this.openSocket('connecting');
  }

  public disconnect(): void {
    this.shouldStayConnected = false;
    this.clearReconnectTimer();
    this.clearHandshakeTimer();
    this.stopHeartbeat();
    this.pendingPairing = null;
    this.pendingHello = null;
    this.sessionCipher = null;
    this.lastSettings = null;
    this.unsentText = null;
    this.textSequence += 1;
    this.failAllPendingAcks();

    if (this.socket !== null) {
      const old = this.socket;
      this.socket = null;
      old.removeAllListeners();
      old.on('error', () => {});
      old.destroy();
    }

    this.decoder.reset();
    this.callbacks.onStateChange('disconnected', 'Disconnected.');
  }

  public sendSettings(settings: SyncSettings): Promise<boolean> {
    this.lastSettings = settings;
    if (!settings.phoneToComputer) {
      this.unsentText = null;
      this.textSequence += 1;
    }
    const id = bytesToHex(secureRandom(8));
    return this.sendInnerWithAck(
      id,
      { type: 'settings', id, c2p: settings.computerToPhone, p2c: settings.phoneToComputer },
      ACK_WAIT_MS,
    );
  }

  public sendUnpair(): Promise<boolean> {
    const id = bytesToHex(secureRandom(8));
    return this.sendInnerWithAck(id, { type: 'unpair', id }, 1500);
  }

  public async sendClipboardText(text: string): Promise<boolean> {
    if (text.length === 0 || utf8ByteLength(text) > MAX_CLIPBOARD_BYTES) {
      return false;
    }
    this.textSequence += 1;
    const sequence = this.textSequence;
    this.unsentText = null;
    const id = bytesToHex(secureRandom(8));
    const ok = await this.sendInnerWithAck(id, { type: 'text', id, text }, ACK_WAIT_MS);
    // Keep only the newest failed copy, in memory, to resend after reconnecting.
    if (!ok && sequence === this.textSequence) {
      this.unsentText = text;
    }
    return ok;
  }

  private sendInnerWithAck(id: string, message: InnerMessage, timeoutMs: number): Promise<boolean> {
    const socket = this.socket;
    const cipher = this.sessionCipher;
    if (socket === null || socket.destroyed || cipher === null) {
      return Promise.resolve(false);
    }

    let frame: Uint8Array;
    try {
      const encrypted = cipher.encrypt(encodeInnerMessage(message));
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
      const fail = (): void => {
        const pending = this.pendingAcks.get(id);
        if (pending) {
          clearTimeout(pending.timer);
          this.pendingAcks.delete(id);
          pending.resolve(false);
        }
        // No ACK or a failed write means the link is dead.
        this.dropSocket(socket);
      };
      const timer = setTimeout(fail, timeoutMs);
      this.pendingAcks.set(id, { timer, resolve });

      try {
        socket.write(bytesToBase64(frame), 'base64', (err) => {
          if (err) {
            fail();
          }
        });
      } catch {
        fail();
      }
    });
  }

  private openSocket(mode: 'pairing' | 'connecting' | 'reconnecting'): void {
    this.decoder.reset();
    this.sessionCipher = null;
    this.pendingHello = null;
    this.clearHandshakeTimer();

    this.callbacks.onStateChange(
      mode,
      mode === 'pairing'
        ? `Pairing with ${this.targetHost}:${this.targetPort}...`
        : `Connecting to ${this.targetHost}:${this.targetPort}...`,
    );

    const socket = TcpSocket.createConnection(
      { host: this.targetHost, port: this.targetPort, reuseAddress: true },
      () => {
        if (this.socket !== socket) {
          return;
        }
        socket.setNoDelay(true);
        this.startHandshakeTimer(socket, HANDSHAKE_TIMEOUT_MS);
        if (this.pendingPairing !== null) {
          this.sendPairInit(socket, this.pendingPairing);
        } else if (this.activeRecord !== null) {
          this.sendHello(socket, this.activeRecord);
        }
      },
    );

    this.socket = socket;
    this.startHandshakeTimer(
      socket,
      mode === 'pairing' ? PAIR_CONNECT_TIMEOUT_MS : CONNECT_TIMEOUT_MS,
    );

    socket.on('data', (raw: string | Uint8Array) => {
      if (this.socket === socket) {
        this.handleChunk(socket, toUint8Array(raw));
      }
    });

    socket.on('error', () => {
      // 'close' event handles cleanup and backoff.
    });

    socket.on('close', () => {
      if (this.socket === socket) {
        this.handleClose();
      }
    });
  }

  private dropSocket(socket: TcpSocket.Socket): void {
    if (this.socket !== socket) {
      return;
    }
    socket.removeAllListeners();
    socket.on('error', () => {});
    socket.destroy();
    this.handleClose(); // Don't wait for a 'close' event.
  }

  private handleClose(): void {
    this.clearHandshakeTimer();
    this.stopHeartbeat();
    this.socket = null;
    this.sessionCipher = null;
    this.pendingHello = null;
    this.decoder.reset();
    this.failAllPendingAcks();

    if (this.pendingPairing !== null) {
      this.pendingPairing = null;
      this.callbacks.onStateChange(
        'disconnected',
        'Pairing connection closed. Check IP/port and generate a new QR code.',
      );
      return;
    }

    if (this.shouldStayConnected && this.activeRecord !== null) {
      this.scheduleReconnect();
    } else {
      this.callbacks.onStateChange('disconnected', 'Disconnected.');
    }
  }

  private sendPairInit(socket: TcpSocket.Socket, pairing: PendingPairing): void {
    const mac = computePairInitMac(
      pairing.parsedQr.pairingSecret,
      pairing.parsedQr.desktopPublicKey,
      pairing.phoneKeyPair.publicKey,
    );
    const frame = encodeWireMessage({
      v: PROTOCOL_VERSION,
      type: 'pair_init',
      phonePk: bytesToBase64(pairing.phoneKeyPair.publicKey),
      mac: bytesToBase64(mac),
    });
    socket.write(bytesToBase64(frame), 'base64');
  }

  private sendHello(socket: TcpSocket.Socket, record: StoredPairingRecord): void {
    const clientNonce = secureRandom(SESSION_NONCE_BYTES);
    const mac = computeHelloMac(
      base64ToBytes(record.phoneToDesktopKeyBase64),
      base64ToBytes(record.pairIdBase64),
      clientNonce,
    );
    this.pendingHello = { record, clientNonce };
    const frame = encodeWireMessage({
      v: PROTOCOL_VERSION,
      type: 'hello',
      pairId: record.pairIdBase64,
      clientNonce: bytesToBase64(clientNonce),
      mac: bytesToBase64(mac),
    });
    socket.write(bytesToBase64(frame), 'base64');
  }

  private handleChunk(socket: TcpSocket.Socket, chunk: Uint8Array): void {
    let frames: Uint8Array[];
    try {
      frames = this.decoder.push(chunk);
    } catch (err: unknown) {
      const msg = err instanceof FrameError ? `Framing error (${err.code}).` : 'Framing error.';
      this.callbacks.onStateChange('reconnecting', msg);
      socket.destroy();
      return;
    }

    for (const frameBytes of frames) {
      try {
        const wire = decodeWireMessage(frameBytes);

        if (wire.type === 'pair_error') {
          this.shouldStayConnected = false;
          this.pendingPairing = null;
          this.pendingHello = null;
          this.callbacks.onStateChange('disconnected', wire.reason);
          socket.destroy();
          return;
        }
        if (wire.type === 'pair_ack') {
          this.handlePairAck(socket, wire.pairId, wire.mac);
          continue;
        }
        if (wire.type === 'hello_ack') {
          this.handleHelloAck(socket, wire.serverNonce, wire.mac);
          continue;
        }
        if (wire.type === 'enc') {
          this.handleEncrypted(socket, wire);
          continue;
        }

        this.callbacks.onStateChange('reconnecting', 'Unexpected protocol message.');
        socket.destroy();
        return;
      } catch (err: unknown) {
        const msg =
          err instanceof ProtocolError
            ? `Protocol error (${err.code}).`
            : err instanceof CryptoError
              ? `Security error (${err.code}).`
              : 'Malformed or unauthorized message.';
        this.callbacks.onStateChange(
          this.shouldStayConnected ? 'reconnecting' : 'disconnected',
          msg,
        );
        socket.destroy();
        return;
      }
    }
  }

  private handlePairAck(socket: TcpSocket.Socket, pairIdBase64: string, macBase64: string): void {
    const pairing = this.pendingPairing;
    if (pairing === null) {
      socket.destroy();
      return;
    }

    const shared = computeX25519SharedSecret(
      pairing.phoneKeyPair.secretKey,
      pairing.parsedQr.desktopPublicKey,
    );
    const derived = derivePairingKeys(
      shared,
      pairing.parsedQr.desktopPublicKey,
      pairing.phoneKeyPair.publicKey,
      pairing.parsedQr.pairingSecret,
    );
    const expectedMac = computePairAckMac(
      pairing.parsedQr.pairingSecret,
      pairing.parsedQr.desktopPublicKey,
      pairing.phoneKeyPair.publicKey,
      derived.pairId,
    );

    if (
      !constantTimeEqual(derived.pairId, base64ToBytes(pairIdBase64)) ||
      !verifyMac(expectedMac, base64ToBytes(macBase64))
    ) {
      this.pendingPairing = null;
      this.callbacks.onStateChange('disconnected', 'Desktop authentication failed during pairing.');
      socket.destroy();
      return;
    }

    const record: StoredPairingRecord = {
      version: PROTOCOL_VERSION,
      pairIdBase64: bytesToBase64(derived.pairId),
      desktopToPhoneKeyBase64: bytesToBase64(derived.desktopToPhoneKey),
      phoneToDesktopKeyBase64: bytesToBase64(derived.phoneToDesktopKey),
      confirmationCode: derived.confirmationCode,
      host: pairing.host,
      port: pairing.port,
      pairedAtMs: Date.now(),
    };

    this.pendingPairing = null;
    this.activeRecord = record;
    this.shouldStayConnected = true;
    this.callbacks.onPaired(record);

    this.startHandshakeTimer(socket, HANDSHAKE_TIMEOUT_MS);
    this.sendHello(socket, record);
  }

  private handleHelloAck(
    socket: TcpSocket.Socket,
    serverNonceBase64: string,
    macBase64: string,
  ): void {
    const hello = this.pendingHello;
    if (hello === null) {
      socket.destroy();
      return;
    }

    const pairId = base64ToBytes(hello.record.pairIdBase64);
    const rootD2P = base64ToBytes(hello.record.desktopToPhoneKeyBase64);
    const rootP2D = base64ToBytes(hello.record.phoneToDesktopKeyBase64);
    const serverNonce = base64ToBytes(serverNonceBase64);

    const expectedMac = computeHelloAckMac(rootD2P, pairId, hello.clientNonce, serverNonce);
    if (!verifyMac(expectedMac, base64ToBytes(macBase64))) {
      this.pendingHello = null;
      this.callbacks.onStateChange('reconnecting', 'Desktop session authentication failed.');
      socket.destroy();
      return;
    }

    const sessionKeys = deriveSessionKeys(rootD2P, rootP2D, hello.clientNonce, serverNonce);
    this.clearHandshakeTimer();
    this.pendingHello = null;
    this.reconnectAttempt = 0;
    this.sessionCipher = new DirectionalSessionCipher(
      sessionKeys.phoneToDesktopKey,
      sessionKeys.desktopToPhoneKey,
      'p2d',
      secureRandom,
    );

    this.callbacks.onStateChange(
      'connected',
      `Encrypted session with ${this.targetHost}:${this.targetPort}.`,
    );
    this.startHeartbeat();
    this.resendUnsent();
  }

  private resendUnsent(): void {
    const text = this.unsentText;
    if (text === null) {
      return;
    }
    // Settings go first so the desktop applies the switches before the text.
    if (this.lastSettings !== null) {
      void this.sendSettings(this.lastSettings);
    }
    if (this.unsentText !== null) {
      void this.sendClipboardText(text);
    }
  }

  private handleEncrypted(
    socket: TcpSocket.Socket,
    wire: {
      readonly dir: 'd2p' | 'p2d';
      readonly counter: number;
      readonly nonce: string;
      readonly ct: string;
    },
  ): void {
    const cipher = this.sessionCipher;
    if (cipher === null) {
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

    if (message.type !== 'text') {
      return;
    }

    // ACK first so slow clipboard work can't delay it. Never log message.text.
    const encryptedAck = cipher.encrypt(encodeInnerMessage({ type: 'ack', id: message.id }));
    if (!socket.destroyed) {
      socket.write(
        bytesToBase64(
          encodeWireMessage({
            v: PROTOCOL_VERSION,
            type: 'enc',
            dir: encryptedAck.dir,
            counter: encryptedAck.counter,
            nonce: bytesToBase64(encryptedAck.nonce),
            ct: bytesToBase64(encryptedAck.ciphertext),
          }),
        ),
        'base64',
      );
    }
    this.callbacks.onTextReceived(message.text, utf8ByteLength(message.text));
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    // Resending the current settings doubles as a ping (no protocol change).
    this.heartbeatTimer = setInterval(() => {
      if (this.lastSettings !== null) {
        void this.sendSettings(this.lastSettings);
      }
    }, HEARTBEAT_MS);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private startHandshakeTimer(socket: TcpSocket.Socket, ms: number): void {
    this.clearHandshakeTimer();
    this.handshakeTimer = setTimeout(() => {
      if (this.sessionCipher === null) {
        this.dropSocket(socket);
      }
    }, ms);
  }

  private clearHandshakeTimer(): void {
    if (this.handshakeTimer !== null) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
  }

  private scheduleReconnect(): void {
    this.clearReconnectTimer();
    const index = Math.min(this.reconnectAttempt, BACKOFF_MS.length - 1);
    const delayMs = BACKOFF_MS[index] ?? 1000;
    this.reconnectAttempt += 1;

    this.callbacks.onStateChange('reconnecting', 'Connection lost. Retrying...');

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.shouldStayConnected && this.activeRecord !== null) {
        this.openSocket('reconnecting');
      }
    }, delayMs);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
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