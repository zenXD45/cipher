import { test } from 'node:test';
import assert from 'node:assert/strict';
import { safetyNumber } from '../../frontend/src/lib/safetyNumber.js';

const ALICE = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
const BOB = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0';
const MALLORY = '1111111111111111111111111111111111111111111111111111111111111111';

test('safety number is deterministic', async () => {
  assert.equal(await safetyNumber(ALICE, BOB), await safetyNumber(ALICE, BOB));
});

test('safety number is order-independent', async () => {
  assert.equal(await safetyNumber(ALICE, BOB), await safetyNumber(BOB, ALICE));
});

test('safety number changes when either fingerprint changes', async () => {
  const base = await safetyNumber(ALICE, BOB);
  assert.notEqual(base, await safetyNumber(MALLORY, BOB));
  assert.notEqual(base, await safetyNumber(ALICE, MALLORY));
});

test('safety number is 12 groups of 5 digits', async () => {
  assert.match(await safetyNumber(ALICE, BOB), /^(\d{5} ){11}\d{5}$/);
});
