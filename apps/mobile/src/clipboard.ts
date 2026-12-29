import * as Clipboard from 'expo-clipboard';
import { MAX_CLIPBOARD_BYTES, utf8ByteLength } from '@plusv/core';

export type ClipboardReadResult =
  | { readonly ok: true; readonly kind: 'empty'; readonly text: ''; readonly byteLength: 0 }
  | { readonly ok: true; readonly kind: 'text'; readonly text: string; readonly byteLength: number }
  | { readonly ok: false; readonly reason: 'too_large'; readonly byteLength: number; readonly maxBytes: number }
  | { readonly ok: false; readonly reason: 'error'; readonly message: string };

export type ClipboardWriteResult =
  | { readonly ok: true; readonly byteLength: number }
  | { readonly ok: false; readonly reason: 'empty' }
  | { readonly ok: false; readonly reason: 'too_large'; readonly byteLength: number; readonly maxBytes: number }
  | { readonly ok: false; readonly reason: 'write_failed'; readonly message: string }
  | { readonly ok: false; readonly reason: 'error'; readonly message: string };

/**
 * Reads plain text from the system clipboard while the app is in the foreground.
 * Never logs clipboard text and never persists it to disk.
 * Rejects text exceeding MAX_CLIPBOARD_BYTES without returning the payload.
 */
export async function readClipboardText(): Promise<ClipboardReadResult> {
  try {
    const hasText = await Clipboard.hasStringAsync();
    if (!hasText) {
      return { ok: true, kind: 'empty', text: '', byteLength: 0 };
    }

    const text = await Clipboard.getStringAsync();
    if (text.length === 0) {
      return { ok: true, kind: 'empty', text: '', byteLength: 0 };
    }

    const byteLength = utf8ByteLength(text);
    if (byteLength > MAX_CLIPBOARD_BYTES) {
      return {
        ok: false,
        reason: 'too_large',
        byteLength,
        maxBytes: MAX_CLIPBOARD_BYTES,
      };
    }

    return { ok: true, kind: 'text', text, byteLength };
  } catch {
    // Do not include raw exception details in case a platform bridge echoes content.
    return {
      ok: false,
      reason: 'error',
      message: 'Could not read the clipboard. Ensure plusV is in the foreground and try again.',
    };
  }
}

/**
 * Writes plain text to the system clipboard.
 * Never logs clipboard text and never persists it to disk.
 */
export async function writeClipboardText(text: string): Promise<ClipboardWriteResult> {
  if (text.length === 0) {
    return { ok: false, reason: 'empty' };
  }

  const byteLength = utf8ByteLength(text);
  if (byteLength > MAX_CLIPBOARD_BYTES) {
    return {
      ok: false,
      reason: 'too_large',
      byteLength,
      maxBytes: MAX_CLIPBOARD_BYTES,
    };
  }

  try {
    const wrote = await Clipboard.setStringAsync(text);
    if (!wrote) {
      return {
        ok: false,
        reason: 'write_failed',
        message: 'Android declined the clipboard write.',
      };
    }
    return { ok: true, byteLength };
  } catch {
    return {
      ok: false,
      reason: 'error',
      message: 'Could not write to the clipboard.',
    };
  }
}
