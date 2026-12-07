import { test } from 'node:test';
import assert from 'node:assert/strict';
import { migrateLegacyKeys } from '../src/lib/keyStore.js';

test('migrateLegacyKeys wraps the old RSA key and creates no identity', () => {
  const state = migrateLegacyKeys({ privateKey: 'p', publicKey: 's' });
  assert.deepEqual(state.messageKeys, { privateKey: 'p', publicKey: 's' });
  assert.equal(state.identityKeys, null);
});

test('migrateLegacyKeys leaves the new device slots empty', () => {
  const state = migrateLegacyKeys({ privateKey: 'p', publicKey: 's' });
  assert.equal(state.deviceId, null);
  assert.equal(state.status, null);
  assert.equal(state.signKeys, null);
  assert.equal(state.deviceList, null);
  assert.equal(state.certifiedEpoch, null);
});
