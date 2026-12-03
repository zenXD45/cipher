import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPair,
  fingerprint,
  sealMessage,
  openMessage,
  buildAad,
  toB64,
  fromB64
} from '../../frontend/src/lib/crypto.js';

const senderId = '64b000000000000000000001';
const recipientId = '64b000000000000000000002';

let alice;
let bob;
let sealed;

before(async () => {
  alice = await generateKeyPair();
  bob = await generateKeyPair();
  sealed = await sealMessage('hello over the wire', alice.publicKey, bob.publicKey, { senderId, recipientId });
});

function aadFor(overrides = {}) {
  return buildAad({
    senderId,
    recipientId,
    keyId: sealed.keyId,
    nonce: sealed.nonce,
    ...overrides
  });
}

test('sealMessage returns a nonce and the recipient key id', async () => {
  assert.equal(Buffer.from(sealed.nonce, 'base64').length, 16);
  assert.equal(sealed.keyId, await fingerprint(bob.publicKey));
  await assert.rejects(
    () => sealMessage('x', alice.publicKey, bob.publicKey),
    /sender and recipient are required/
  );
});

test('both copies decrypt with the right key and report authenticated', async () => {
  const aad = aadFor();
  assert.deepEqual(await openMessage(sealed.forSender, alice.privateKey, aad), {
    text: 'hello over the wire',
    authenticated: true
  });
  assert.deepEqual(await openMessage(sealed.forRecipient, bob.privateKey, aad), {
    text: 'hello over the wire',
    authenticated: true
  });
});

test('a re-attributed sender fails authentication', async () => {
  const other = aadFor({ senderId: '64b000000000000000000003' });
  const res = await openMessage(sealed.forRecipient, bob.privateKey, other);
  assert.equal(res.text, undefined);
  assert.equal(res.locked, 'different-device');
});

test('a tampered ciphertext fails authentication', async () => {
  const bytes = fromB64(sealed.forRecipient.ct);
  bytes[bytes.length - 1] ^= 0x01;
  const tampered = { ...sealed.forRecipient, ct: toB64(bytes) };
  const res = await openMessage(tampered, bob.privateKey, aadFor());
  assert.equal(res.text, undefined);
});

test('an AAD-sealed copy cannot be opened without its AAD', async () => {
  const res = await openMessage(sealed.forRecipient, bob.privateKey);
  assert.equal(res.text, undefined);
  assert.equal(res.locked, 'different-device');
});
