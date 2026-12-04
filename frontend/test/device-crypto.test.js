import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canon, sha256Hex } from '../src/lib/canonical.js';
import { fromB64 } from '../src/lib/crypto.js';
import {
  generateDeviceKeys,
  generateIdentityKeys,
  signCanonical,
  verifyCanonical,
  buildRoleCert,
  buildDeviceCert,
  buildDeviceList,
  verifyDeviceList,
  deviceListDelta,
  deviceFingerprint
} from '../src/lib/deviceCrypto.js';
import {
  verifyDeviceList as backendVerifyDeviceList,
  verifyRoleCert as backendVerifyRoleCert,
  verifyDeviceCert as backendVerifyDeviceCert
} from '../../backend/utils/deviceCrypto.js';

const USER_ID = '64b000000000000000000001';

test('frontend canonical output matches the backend fixture', () => {
  assert.equal(canon('cipher-x', 'a'), '8:cipher-x1:a');
});

test('canonical encoding uses utf8 byte lengths', () => {
  assert.equal(canon('é'), '2:é');
});

test('device signatures round-trip', async () => {
  const { signKeys } = await generateDeviceKeys();
  const sig = await signCanonical(signKeys.privateKey, canon('cipher-test', 'x'));
  assert.equal(await verifyCanonical(signKeys.publicKey, canon('cipher-test', 'x'), sig), true);
  assert.equal(await verifyCanonical(signKeys.publicKey, canon('cipher-test', 'y'), sig), false);
});

test('deviceFingerprint derives from both SPKIs', async () => {
  const { messageKeys, signKeys } = await generateDeviceKeys();
  assert.match(await deviceFingerprint(messageKeys.publicKey, signKeys.publicKey), /^[0-9a-f]{64}$/);
});

test('role and device certs verify with the backend', async () => {
  const { master, selfSigning, userSigning } = await generateIdentityKeys();
  const { messageKeys, signKeys } = await generateDeviceKeys();
  const deviceId = 'device-1';

  const user = {
    userId: USER_ID,
    masterSpki: master.publicKey,
    masterFingerprint: await sha256Hex(fromB64(master.publicKey)),
    selfSigningSpki: selfSigning.publicKey,
    selfSigningFingerprint: await sha256Hex(fromB64(selfSigning.publicKey)),
    selfSigningCert: await buildRoleCert('self-signing', selfSigning.publicKey, master.privateKey, USER_ID),
    userSigningSpki: userSigning.publicKey,
    userSigningFingerprint: await sha256Hex(fromB64(userSigning.publicKey)),
    userSigningCert: await buildRoleCert('user-signing', userSigning.publicKey, master.privateKey, USER_ID)
  };

  const certificate = await buildDeviceCert(
    { userId: USER_ID, deviceId, messageSpki: messageKeys.publicKey, signSpki: signKeys.publicKey },
    selfSigning.privateKey
  );

  assert.equal(backendVerifyRoleCert(user, 'self-signing'), true);
  assert.equal(backendVerifyRoleCert(user, 'user-signing'), true);
  assert.equal(
    backendVerifyDeviceCert(user, {
      userId: USER_ID,
      deviceId,
      messageSpki: messageKeys.publicKey,
      signSpki: signKeys.publicKey,
      certificate
    }),
    true
  );
});

test('a client-built device list verifies with the backend verifier', async () => {
  const { master } = await generateIdentityKeys();
  const { messageKeys, signKeys } = await generateDeviceKeys();
  const deviceId = 'device-1';
  const masterFingerprint = await sha256Hex(fromB64(master.publicKey));

  const device = {
    deviceId,
    messageFingerprint: await sha256Hex(fromB64(messageKeys.publicKey)),
    signFingerprint: await sha256Hex(fromB64(signKeys.publicKey)),
    status: 'certified',
    certifiedEpoch: 1
  };

  const { statement, signature } = await buildDeviceList(
    { userId: USER_ID, epoch: 1, masterFingerprint, devices: [device] },
    master.privateKey
  );

  assert.equal(statement.v, 1);
  assert.equal(await backendVerifyDeviceList(statement, signature, master.publicKey), true);
  assert.equal(await verifyDeviceList(statement, signature, master.publicKey), true);

  const tampered = { ...statement, devices: [{ ...device, status: 'revoked' }] };
  assert.equal(await backendVerifyDeviceList(tampered, signature, master.publicKey), false);
});

test('deviceListDelta reports one add or one revoke', () => {
  const base = { userId: USER_ID, masterFingerprint: 'f'.repeat(64) };
  const first = {
    deviceId: 'a',
    messageFingerprint: 'a'.repeat(64),
    signFingerprint: 'b'.repeat(64),
    status: 'certified',
    certifiedEpoch: 1
  };
  const second = {
    deviceId: 'b',
    messageFingerprint: 'c'.repeat(64),
    signFingerprint: 'd'.repeat(64),
    status: 'certified',
    certifiedEpoch: 2
  };

  const prev = { v: 1, ...base, epoch: 1, devices: [first] };
  const next = { v: 1, ...base, epoch: 2, devices: [first, second] };
  assert.deepEqual(deviceListDelta(prev, next), { type: 'add', deviceId: 'b' });

  const epoch2 = { v: 1, ...base, epoch: 2, devices: [first, second] };
  const revoked = { v: 1, ...base, epoch: 3, devices: [first, { ...second, status: 'revoked' }] };
  assert.deepEqual(deviceListDelta(epoch2, revoked), { type: 'revoke', deviceId: 'b' });

  const third = {
    deviceId: 'c',
    messageFingerprint: 'e'.repeat(64),
    signFingerprint: 'f'.repeat(64),
    status: 'certified',
    certifiedEpoch: 2
  };
  const twoAdds = { v: 1, ...base, epoch: 2, devices: [first, second, third] };
  assert.equal(deviceListDelta(prev, twoAdds), null);
});
