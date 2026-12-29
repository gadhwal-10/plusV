import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  MAX_CLIPBOARD_BYTES,
  ProtocolError,
  SyncEngine,
  decodeInnerMessage,
  encodeInnerMessage,
  hashClipboardText,
} from './index';

test('echo loop prevention suppresses re-sending received text and re-applying sent text', () => {
  const engine = new SyncEngine({ computerToPhone: true, phoneToComputer: true });
  engine.markSettingsReady();

  // Receive text from peer -> write to clipboard -> reading it back must be suppressed as echo.
  const inbound = engine.evaluateInbound('c2p', 'shared value', true);
  assert.equal(inbound.accept, true);
  if (inbound.accept) {
    engine.recordReceived(inbound.hash);
  }

  const outboundAfterReceive = engine.evaluateOutbound('p2c', 'shared value', false);
  assert.deepEqual(outboundAfterReceive, { send: false, reason: 'echo' });

  // New text sends cleanly, and immediately reading it back is also suppressed.
  const outboundNew = engine.evaluateOutbound('p2c', 'new phone copy', false);
  assert.equal(outboundNew.send, true);
  if (outboundNew.send) {
    engine.recordSent(outboundNew.hash);
  }
  assert.deepEqual(engine.evaluateOutbound('p2c', 'new phone copy', false), {
    send: false,
    reason: 'echo',
  });
  assert.equal(hashClipboardText('new phone copy').length, 64);
});

test('off switches block both sending and receiving independently and when both are off', () => {
  const engine = new SyncEngine({ computerToPhone: false, phoneToComputer: false });
  engine.markSettingsReady();

  assert.deepEqual(engine.evaluateOutbound('c2p', 'hello'), { send: false, reason: 'switch_off' });
  assert.deepEqual(engine.evaluateOutbound('p2c', 'hello'), { send: false, reason: 'switch_off' });
  assert.deepEqual(engine.evaluateInbound('c2p', 'hello', true), {
    accept: false,
    reason: 'switch_off',
  });
  assert.deepEqual(engine.evaluateInbound('p2c', 'hello', true), {
    accept: false,
    reason: 'switch_off',
  });

  engine.setSettings({ computerToPhone: true, phoneToComputer: false });
  assert.equal(engine.evaluateOutbound('c2p', 'allowed').send, true);
  assert.deepEqual(engine.evaluateOutbound('p2c', 'blocked'), { send: false, reason: 'switch_off' });
  assert.equal(engine.evaluateInbound('c2p', 'allowed', true).accept, true);
  assert.deepEqual(engine.evaluateInbound('p2c', 'blocked', true), {
    accept: false,
    reason: 'switch_off',
  });
});

test('blocks all sync until settings are received/acknowledged after reconnect', () => {
  const engine = new SyncEngine({ computerToPhone: true, phoneToComputer: true });
  assert.deepEqual(engine.evaluateOutbound('c2p', 'too early'), {
    send: false,
    reason: 'settings_not_ready',
  });
  assert.deepEqual(engine.evaluateInbound('c2p', 'too early', true), {
    accept: false,
    reason: 'settings_not_ready',
  });

  engine.markSettingsReady();
  assert.equal(engine.evaluateOutbound('c2p', 'ready now').send, true);

  engine.resetSession();
  assert.deepEqual(engine.evaluateOutbound('c2p', 'after reconnect'), {
    send: false,
    reason: 'settings_not_ready',
  });
});

test('rejects oversized text, concealed content, and background writes', () => {
  const engine = new SyncEngine({ computerToPhone: true, phoneToComputer: true });
  engine.markSettingsReady();

  const huge = 'x'.repeat(MAX_CLIPBOARD_BYTES + 1);
  assert.deepEqual(engine.evaluateOutbound('c2p', huge), { send: false, reason: 'too_large' });
  assert.deepEqual(engine.evaluateInbound('c2p', huge, true), {
    accept: false,
    reason: 'too_large',
  });
  assert.deepEqual(engine.evaluateOutbound('c2p', 'pw123', true), {
    send: false,
    reason: 'concealed',
  });
  assert.deepEqual(engine.evaluateInbound('c2p', 'from pc', false), {
    accept: false,
    reason: 'background',
  });
});

test('inner settings and unpair messages round-trip with strict validation', () => {
  const settingsBytes = encodeInnerMessage({
    type: 'settings',
    id: 's1',
    c2p: true,
    p2c: false,
  });
  assert.deepEqual(decodeInnerMessage(settingsBytes), {
    type: 'settings',
    id: 's1',
    c2p: true,
    p2c: false,
  });

  const unpairBytes = encodeInnerMessage({ type: 'unpair', id: 'u1' });
  assert.deepEqual(decodeInnerMessage(unpairBytes), { type: 'unpair', id: 'u1' });

  const badSettings = new TextEncoder().encode(
    JSON.stringify({ type: 'settings', id: 's2', c2p: 'yes', p2c: false }),
  );
  assert.throws(
    () => decodeInnerMessage(badSettings),
    (err: unknown) => err instanceof ProtocolError && err.code === 'invalid_message',
  );
});
