import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  EMOJI,
  createEcdhPair,
  deriveEcdhSecret,
  pairingCode,
  encryptIdentityBundle,
  decryptIdentityBundle,
  signKeyAck,
  verifyKeyAck
} from '../src/lib/pairing.js';
import { generateDeviceKeys, signCanonical } from '../src/lib/deviceCrypto.js';

test('EMOJI is exactly 64 unique entries', () => {
  assert.equal(EMOJI.length, 64);
  assert.equal(new Set(EMOJI).size, 64);
});

test('two ECDH peers derive the same secret and the same 7-emoji code', async () => {
  const a = await createEcdhPair();
  const b = await createEcdhPair();
  const sa = await deriveEcdhSecret(a.privateKey, b.publicKey);
  const sb = await deriveEcdhSecret(b.privateKey, a.publicKey);
  assert.equal(sa, sb);
  assert.deepEqual(
    await pairingCode(sa, 'afp', 'bfp', 'nonce', 'pair1'),
    await pairingCode(sb, 'afp', 'bfp', 'nonce', 'pair1')
  );
  assert.equal((await pairingCode(sa, 'afp', 'bfp', 'nonce', 'pair1')).length, 7);
});

test('a substituted ephemeral key produces a different code', async () => {
  const a = await createEcdhPair();
  const b = await createEcdhPair();
  const c = await createEcdhPair();
  const sab = await deriveEcdhSecret(a.privateKey, b.publicKey);
  const sac = await deriveEcdhSecret(a.privateKey, c.publicKey);
  assert.notDeepEqual(
    await pairingCode(sab, 'afp', 'bfp', 'nonce', 'pair1'),
    await pairingCode(sac, 'afp', 'bfp', 'nonce', 'pair1')
  );
});

test('bundle round-trips and rejects a wrong pair/device or tampered signature', async () => {
  const a = await createEcdhPair();
  const b = await createEcdhPair();
  const secret = await deriveEcdhSecret(a.privateKey, b.publicKey);
  const { signKeys } = await generateDeviceKeys();
  const bundle = { master: 'priv-msk', selfSigning: 'priv-ssk', userSigning: 'priv-usk' };
  const params = {
    secret,
    pairId: 'pair1',
    newDeviceId: 'new-device',
    approverDeviceId: 'approver-device',
    masterFingerprint: 'ab'.repeat(32),
    epoch: 3,
    bundle
  };

  const encrypted = await encryptIdentityBundle({ ...params, signPrivateKey: signKeys.privateKey });
  assert.deepEqual(await decryptIdentityBundle({ ...params, ...encrypted }, signKeys.publicKey), bundle);

  // a wrong pairId breaks the signature binding (pairId is in the signed string)
  await assert.rejects(
    decryptIdentityBundle({ ...params, ...encrypted, pairId: 'pair2' }, signKeys.publicKey)
  );

  // a different approver device key cannot verify the signature
  const { signKeys: other } = await generateDeviceKeys();
  await assert.rejects(decryptIdentityBundle({ ...params, ...encrypted }, other.publicKey));

  // a tampered signature is rejected
  const badSig = await signCanonical(signKeys.privateKey, 'not-the-bundle-sig');
  await assert.rejects(
    decryptIdentityBundle({ ...params, ...encrypted, signature: badSig }, signKeys.publicKey)
  );
});

test('key ack signs and verifies pairId + newDeviceId', async () => {
  const { signKeys } = await generateDeviceKeys();
  const sig = await signKeyAck('pair1', 'new-device', signKeys.privateKey);
  assert.equal(await verifyKeyAck('pair1', 'new-device', sig, signKeys.publicKey), true);
  assert.equal(await verifyKeyAck('pair1', 'other-device', sig, signKeys.publicKey), false);
});
