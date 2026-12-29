/** Maximum allowed clipboard text payload size in UTF-8 bytes (256 KB). */
export const MAX_CLIPBOARD_BYTES = 256 * 1024;

/**
 * Returns the UTF-8 byte length of a string without relying on
 * Node Buffer or TextEncoder globals (safe in Hermes, Electron, and Node).
 */
export function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/** Encodes a JS string into UTF-8 bytes (no Buffer or TextEncoder dependency). */
export function utf8Encode(value: string): Uint8Array {
  const out = new Uint8Array(utf8ByteLength(value));
  let offset = 0;
  for (let i = 0; i < value.length; i += 1) {
    let code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      } else {
        code = 0xfffd;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      code = 0xfffd;
    }

    if (code <= 0x7f) {
      out[offset] = code;
      offset += 1;
    } else if (code <= 0x7ff) {
      out[offset] = 0xc0 | (code >> 6);
      out[offset + 1] = 0x80 | (code & 0x3f);
      offset += 2;
    } else if (code <= 0xffff) {
      out[offset] = 0xe0 | (code >> 12);
      out[offset + 1] = 0x80 | ((code >> 6) & 0x3f);
      out[offset + 2] = 0x80 | (code & 0x3f);
      offset += 3;
    } else {
      out[offset] = 0xf0 | (code >> 18);
      out[offset + 1] = 0x80 | ((code >> 12) & 0x3f);
      out[offset + 2] = 0x80 | ((code >> 6) & 0x3f);
      out[offset + 3] = 0x80 | (code & 0x3f);
      offset += 4;
    }
  }
  return out;
}

/** Decodes UTF-8 bytes strictly into a JS string (throws on invalid UTF-8). */
export function utf8Decode(bytes: Uint8Array): string {
  const chunks: string[] = [];
  let codePoints: number[] = [];
  let i = 0;

  const flush = (): void => {
    if (codePoints.length > 0) {
      chunks.push(String.fromCodePoint(...codePoints));
      codePoints = [];
    }
  };

  while (i < bytes.length) {
    const b0 = bytes[i] ?? 0;
    let codePoint = 0;

    if (b0 <= 0x7f) {
      codePoint = b0;
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 >= bytes.length) {
        throw new Error('Invalid UTF-8: truncated 2-byte sequence');
      }
      const b1 = bytes[i + 1] ?? 0;
      if ((b1 & 0xc0) !== 0x80) {
        throw new Error('Invalid UTF-8: bad continuation byte');
      }
      codePoint = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 2 >= bytes.length) {
        throw new Error('Invalid UTF-8: truncated 3-byte sequence');
      }
      const b1 = bytes[i + 1] ?? 0;
      const b2 = bytes[i + 2] ?? 0;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        throw new Error('Invalid UTF-8: bad continuation byte');
      }
      if (b0 === 0xe0 && b1 < 0xa0) {
        throw new Error('Invalid UTF-8: overlong 3-byte sequence');
      }
      if (b0 === 0xed && b1 >= 0xa0) {
        throw new Error('Invalid UTF-8: surrogate code point');
      }
      codePoint = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 3 >= bytes.length) {
        throw new Error('Invalid UTF-8: truncated 4-byte sequence');
      }
      const b1 = bytes[i + 1] ?? 0;
      const b2 = bytes[i + 2] ?? 0;
      const b3 = bytes[i + 3] ?? 0;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        throw new Error('Invalid UTF-8: bad continuation byte');
      }
      if (b0 === 0xf0 && b1 < 0x90) {
        throw new Error('Invalid UTF-8: overlong 4-byte sequence');
      }
      if (b0 === 0xf4 && b1 >= 0x90) {
        throw new Error('Invalid UTF-8: code point above U+10FFFF');
      }
      codePoint =
        ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      i += 4;
    } else {
      throw new Error('Invalid UTF-8: invalid leading byte');
    }

    codePoints.push(codePoint);
    if (codePoints.length >= 4096) {
      flush();
    }
  }

  flush();
  return chunks.join('');
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

const BASE64_LOOKUP = ((): Int16Array => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE64_ALPHABET.length; i += 1) {
    const code = BASE64_ALPHABET.charCodeAt(i);
    table[code] = i;
  }
  return table;
})();

export function bytesToBase64(bytes: Uint8Array): string {
  let result = '';
  const len = bytes.length;
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = i + 1 < len ? (bytes[i + 1] ?? 0) : 0;
    const b2 = i + 2 < len ? (bytes[i + 2] ?? 0) : 0;

    result += BASE64_ALPHABET[b0 >> 2] ?? '';
    result += BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)] ?? '';
    result += i + 1 < len ? (BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] ?? '') : '=';
    result += i + 2 < len ? (BASE64_ALPHABET[b2 & 0x3f] ?? '') : '=';
  }
  return result;
}

/** Strict base64 decoder (throws on malformed length, invalid chars, or bad padding). */
export function base64ToBytes(encoded: string): Uint8Array {
  if (encoded.length === 0) {
    return new Uint8Array(0);
  }
  if (encoded.length % 4 !== 0) {
    throw new Error('Invalid base64 length');
  }

  let padding = 0;
  if (encoded.endsWith('==')) {
    padding = 2;
  } else if (encoded.endsWith('=')) {
    padding = 1;
  }

  const outLen = (encoded.length / 4) * 3 - padding;
  const out = new Uint8Array(outLen);
  let outOffset = 0;

  const decodeChar = (idx: number): number => {
    const code = encoded.charCodeAt(idx);
    if (code >= 128) {
      throw new Error('Invalid base64 character');
    }
    const val = BASE64_LOOKUP[code] ?? -1;
    if (val < 0) {
      throw new Error('Invalid base64 character');
    }
    return val;
  };

  for (let i = 0; i < encoded.length; i += 4) {
    const isLast = i + 4 === encoded.length;
    const c0 = decodeChar(i);
    const c1 = decodeChar(i + 1);
    const c2 = isLast && padding >= 2 ? 0 : decodeChar(i + 2);
    const c3 = isLast && padding >= 1 ? 0 : decodeChar(i + 3);

    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outOffset] = (triple >> 16) & 0xff;
    outOffset += 1;
    if (outOffset < outLen) {
      out[outOffset] = (triple >> 8) & 0xff;
      outOffset += 1;
    }
    if (outOffset < outLen) {
      out[outOffset] = triple & 0xff;
      outOffset += 1;
    }
  }

  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i] ?? 0;
    out += b.toString(16).padStart(2, '0');
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const arr of arrays) {
    total += arr.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

/** Constant-time byte array equality check. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function isWithinClipboardLimit(value: string): boolean {
  return utf8ByteLength(value) <= MAX_CLIPBOARD_BYTES;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const kb = bytes / 1024;
  return `${kb.toFixed(kb >= 10 ? 0 : 1)} KB`;
}
