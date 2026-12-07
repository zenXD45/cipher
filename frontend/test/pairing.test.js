import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  EMOJI,
  createEcdhPair,
  deriveEcdhSecret,
  pairingCode,
  assertPairingTargetBinding,
  encryptIdentityBundle,
  decryptIdentityBundle,
  signKeyAck,
  verifyKeyAck
} from '../src/lib/pairing.js';
import { deviceFingerprint, generateDeviceKeys, signCanonical } from '../src/lib/deviceCrypto.js';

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

test('certify binding rejects a server key swap after the code was shown', async () => {
  const approver = await generateDeviceKeys();
  const target = await generateDeviceKeys();
  const rogue = await generateDeviceKeys();
  const session = {
    approverFp: await deviceFingerprint(approver.messageKeys.publicKey, approver.signKeys.publicKey),
    newFp: await deviceFingerprint(target.messageKeys.publicKey, target.signKeys.publicKey)
  };
  let certifyCalls = 0;
  let listedFingerprints = [];
  const attempt = async (row) => {
    await assertPairingTargetBinding({
      session,
      targetMessageSpki: row.messageKeys.publicKey,
      targetSignSpki: row.signKeys.publicKey,
      approverMessageSpki: approver.messageKeys.publicKey,
      approverSignSpki: approver.signKeys.publicKey
    });
    certifyCalls += 1;
    listedFingerprints = [await deviceFingerprint(row.messageKeys.publicKey, row.signKeys.publicKey)];
  };

  await attempt(target);
  assert.equal(certifyCalls, 1);

  await assert.rejects(attempt(rogue), /key changed/i);
  assert.equal(certifyCalls, 1, 'no certify request may follow a swapped key');
  assert.deepEqual(listedFingerprints, [session.newFp], 'the list keeps the approved keys');

  // A swapped approver key also aborts, even when the target is unchanged.
  await assert.rejects(
    assertPairingTargetBinding({
      session,
      targetMessageSpki: target.messageKeys.publicKey,
      targetSignSpki: target.signKeys.publicKey,
      approverMessageSpki: rogue.messageKeys.publicKey,
      approverSignSpki: rogue.signKeys.publicKey
    }),
    /approving device key changed/i
  );

  // A session without a rendered code cannot certify anything.
  await assert.rejects(
    assertPairingTargetBinding({
      session: {},
      targetMessageSpki: target.messageKeys.publicKey,
      targetSignSpki: target.signKeys.publicKey,
      approverMessageSpki: approver.messageKeys.publicKey,
      approverSignSpki: approver.signKeys.publicKey
    }),
    /pairing code is not ready/i
  );
});
