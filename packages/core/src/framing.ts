import { MAX_CLIPBOARD_BYTES } from './utf8';

/** Length prefix size in bytes (unsigned 32-bit big-endian). */
export const FRAME_HEADER_BYTES = 4;

/**
 * Maximum permitted TCP frame payload size (256 KB clipboard + 4 KB framing/JSON/crypto overhead).
 * Oversized frames are rejected immediately before buffering their body.
 */
export const MAX_FRAME_BYTES = MAX_CLIPBOARD_BYTES + 4096;

export type FrameErrorCode = 'empty_frame' | 'frame_too_large' | 'buffer_overflow';

export class FrameError extends Error {
  public readonly code: FrameErrorCode;

  constructor(code: FrameErrorCode, message: string) {
    super(message);
    this.name = 'FrameError';
    this.code = code;
  }
}

/**
 * Prepends a 4-byte unsigned big-endian length prefix to payload bytes.
 */
export function encodeFrame(payload: Uint8Array): Uint8Array {
  if (payload.byteLength === 0) {
    throw new FrameError('empty_frame', 'Frame payload must not be empty');
  }
  if (payload.byteLength > MAX_FRAME_BYTES) {
    throw new FrameError(
      'frame_too_large',
      `Frame payload (${payload.byteLength} B) exceeds maximum (${MAX_FRAME_BYTES} B)`,
    );
  }

  const out = new Uint8Array(FRAME_HEADER_BYTES + payload.byteLength);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(0, payload.byteLength, false);
  out.set(payload, FRAME_HEADER_BYTES);
  return out;
}

/**
 * Stateful TCP stream decoder for 4-byte big-endian length-prefixed frames.
 * Handles arbitrary chunk fragmentation and coalescing while enforcing MAX_FRAME_BYTES.
 */
export class FrameDecoder {
  private readonly maxFrameBytes: number;
  private buffer: Uint8Array = new Uint8Array(0);

  constructor(maxFrameBytes: number = MAX_FRAME_BYTES) {
    this.maxFrameBytes = maxFrameBytes;
  }

  public push(chunk: Uint8Array): Uint8Array[] {
    if (chunk.byteLength === 0) {
      return [];
    }

    const maxBuffered = FRAME_HEADER_BYTES + this.maxFrameBytes * 2;
    if (this.buffer.byteLength + chunk.byteLength > maxBuffered && this.buffer.byteLength > FRAME_HEADER_BYTES) {
      // Allow legitimate back-to-back small frames, but guard against unbounded growth.
      const view = new DataView(this.buffer.buffer, this.buffer.byteOffset, FRAME_HEADER_BYTES);
      const pendingLength = view.getUint32(0, false);
      if (pendingLength > this.maxFrameBytes) {
        this.reset();
        throw new FrameError('frame_too_large', 'Incoming frame exceeds maximum size limit');
      }
    }

    const merged = new Uint8Array(this.buffer.byteLength + chunk.byteLength);
    merged.set(this.buffer, 0);
    merged.set(chunk, this.buffer.byteLength);
    this.buffer = merged;

    const frames: Uint8Array[] = [];
    let offset = 0;

    while (this.buffer.byteLength - offset >= FRAME_HEADER_BYTES) {
      const view = new DataView(
        this.buffer.buffer,
        this.buffer.byteOffset + offset,
        FRAME_HEADER_BYTES,
      );
      const length = view.getUint32(0, false);

      if (length === 0) {
        this.reset();
        throw new FrameError('empty_frame', 'Received empty frame');
      }
      if (length > this.maxFrameBytes) {
        this.reset();
        throw new FrameError(
          'frame_too_large',
          `Incoming frame (${length} B) exceeds maximum (${this.maxFrameBytes} B)`,
        );
      }

      const totalLength = FRAME_HEADER_BYTES + length;
      if (this.buffer.byteLength - offset < totalLength) {
        break;
      }

      const frame = this.buffer.slice(offset + FRAME_HEADER_BYTES, offset + totalLength);
      frames.push(frame);
      offset += totalLength;
    }

    if (offset > 0) {
      this.buffer = this.buffer.slice(offset);
    }

    return frames;
  }

  public reset(): void {
    this.buffer = new Uint8Array(0);
  }
}
