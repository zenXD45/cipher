import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canon, canonicalB64, sha256Hex } from '../utils/canonical.js';
import {
  parseSpki,
  fingerprintSpki,
  verifyEcdsa,
  deviceListCanonical,
  verifyRoleCert,
  verifyDeviceCert,
  verifyDeviceList,
  validateDeviceListDelta
} from '../utils/deviceCrypto.js';

const USER_ID = '64b000000000000000000001';

function genEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}
function genRsa(bits = 2048) {
  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });
}
function spki(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}
function ecdsaSign(privateKey, canonical) {
  return crypto
    .sign('sha256', Buffer.from(canonical, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64');
}
function tamperB64(value) {
  const bytes = Buffer.from(value, 'base64');
  bytes[0] ^= 0x01;
  return bytes.toString('base64');
}

// Build a full identity (MSK/SSK/USK with role certs) plus the private keys.
function makeIdentity() {
  const msk = genEc();
  const ssk = genEc();
  const usk = genEc();
  const masterSpki = spki(msk.publicKey);
  const selfSigningSpki = spki(ssk.publicKey);
  const userSigningSpki = spki(usk.publicKey);
  const user = {
    userId: USER_ID,
    masterSpki,
    masterFingerprint: fingerprintSpki(masterSpki),
    selfSigningSpki,
    selfSigningFingerprint: fingerprintSpki(selfSigningSpki),
    selfSigningCert: ecdsaSign(msk.privateKey, canon('cipher-role-v1', USER_ID, 'self-signing', selfSigningSpki)),
    userSigningSpki,
    userSigningFingerprint: fingerprintSpki(userSigningSpki),
    userSigningCert: ecdsaSign(msk.privateKey, canon('cipher-role-v1', USER_ID, 'user-signing', userSigningSpki))
  };
  return { user, msk, ssk, usk };
}

// A device with its SSK-signed certificate and the matching device-list row fields.
function makeDevice(sskPrivateKey, deviceId, { status = 'certified', certifiedEpoch = 1 } = {}) {
  const messageSpki = spki(genRsa(2048).publicKey);
  const signSpki = spki(genEc().publicKey);
  return {
    userId: USER_ID,
    deviceId,
    messageSpki,
    signSpki,
    certificate: ecdsaSign(sskPrivateKey, canon('cipher-device-v1', USER_ID, deviceId, messageSpki, signSpki)),
    messageFingerprint: fingerprintSpki(messageSpki),
    signFingerprint: fingerprintSpki(signSpki),
    status,
    certifiedEpoch
  };
}

function listRow(device) {
  return {
    deviceId: device.deviceId,
    messageFingerprint: device.messageFingerprint,
    signFingerprint: device.signFingerprint,
    status: device.status,
    certifiedEpoch: device.certifiedEpoch
  };
}

function makeStatement(user, devices, epoch) {
  return {
    v: 1,
    userId: user.userId,
    epoch,
    masterFingerprint: user.masterFingerprint,
    devices: devices.map(listRow)
  };
}

function signList(mskPrivateKey, statement) {
  return ecdsaSign(mskPrivateKey, deviceListCanonical(statement));
}

test('canonical encoding distinguishes field boundaries', () => {
  assert.notEqual(canon('a\nb'), canon('a', 'b'));
  assert.equal(canon('cipher-x', 'a'), '8:cipher-x1:a');
});

test('canonical encoding uses utf8 byte lengths', () => {
  // 'é' is two utf8 bytes.
  assert.equal(canon('é'), '2:é');
});

test('sha256Hex hashes strings and buffers identically', () => {
  assert.equal(sha256Hex('abc'), sha256Hex(Buffer.from('abc')));
  assert.match(sha256Hex('abc'), /^[0-9a-f]{64}$/);
});

test('canonicalB64 rejects non-canonical base64', () => {
  assert.throws(() => canonicalB64('YQ'), /canonical/);
  assert.equal(canonicalB64('YQ=='), 'YQ==');
});

test('parseSpki enforces key types', () => {
  const ecSpki = spki(genEc().publicKey);
  const rsaSpki = spki(genRsa(2048).publicKey);
  const rsa1024Spki = spki(genRsa(1024).publicKey);

  assert.throws(() => parseSpki(ecSpki, 'rsa'), /RSA/);
  assert.throws(() => parseSpki(rsaSpki, 'ecdsa'), /ECDSA/);
  assert.throws(() => parseSpki(rsa1024Spki, 'rsa'), /RSA/);
  assert.doesNotThrow(() => parseSpki(ecSpki, 'ecdsa'));
  assert.doesNotThrow(() => parseSpki(rsaSpki, 'rsa'));
});

test('parseSpki rejects malformed base64 and DER', () => {
  assert.throws(() => parseSpki('!!!not base64!!!', 'ecdsa'), /canonical/);
  assert.throws(() => parseSpki(crypto.randomBytes(16).toString('base64'), 'ecdsa'));
});

test('verifyEcdsa accepts a P-1363 signature and rejects tampering', () => {
  const { privateKey, publicKey } = genEc();
  const key = spki(publicKey);
  const sig = ecdsaSign(privateKey, canon('cipher-role-v1', USER_ID, 'self-signing', key));
  assert.equal(verifyEcdsa(key, canon('cipher-role-v1', USER_ID, 'self-signing', key), sig), true);
  assert.equal(verifyEcdsa(key, canon('cipher-role-v1', USER_ID, 'user-signing', key), sig), false);
  assert.equal(verifyEcdsa(key, canon('cipher-role-v1', USER_ID, 'self-signing', key), tamperB64(sig)), false);
});

test('role and device certificate chain verifies', () => {
  const { user, ssk } = makeIdentity();
  const device = makeDevice(ssk.privateKey, 'device-1');
  assert.equal(verifyRoleCert(user, 'self-signing'), true);
  assert.equal(verifyRoleCert(user, 'user-signing'), true);
  assert.equal(verifyDeviceCert(user, device), true);
});

test('tampered certificates fail', () => {
  const { user, ssk } = makeIdentity();
  const device = makeDevice(ssk.privateKey, 'device-1');

  const badRole = { ...user, selfSigningCert: tamperB64(user.selfSigningCert) };
  assert.equal(verifyRoleCert(badRole, 'self-signing'), false);

  const badDevice = { ...device, certificate: tamperB64(device.certificate) };
  assert.equal(verifyDeviceCert(user, badDevice), false);

  const otherUserDevice = { ...device, userId: '64b000000000000000000009' };
  assert.equal(verifyDeviceCert(user, otherUserDevice), false);
});

test('device list canonical is order-independent', () => {
  const { user, ssk } = makeIdentity();
  const a = makeDevice(ssk.privateKey, 'a');
  const b = makeDevice(ssk.privateKey, 'b');
  const forward = makeStatement(user, [a, b], 2);
  const reversed = { ...makeStatement(user, [b, a], 2) };
  assert.equal(deviceListCanonical(forward), deviceListCanonical(reversed));
});

test('MSK-signed device list verifies', () => {
  const { user, ssk, msk } = makeIdentity();
  const device = makeDevice(ssk.privateKey, 'device-1');
  const statement = makeStatement(user, [device], 1);
  assert.equal(verifyDeviceList(statement, signList(msk.privateKey, statement), user.masterSpki), true);
});

test('tampered device list fails', () => {
  const { user, ssk, msk } = makeIdentity();
  const device = makeDevice(ssk.privateKey, 'device-1');
  const statement = makeStatement(user, [device], 1);
  const signature = signList(msk.privateKey, statement);

  const tamperedRow = { ...statement, devices: [{ ...listRow(device), status: 'revoked' }] };
  assert.equal(verifyDeviceList(tamperedRow, signature, user.masterSpki), false);

  const wrongFingerprint = { ...statement, masterFingerprint: 'f'.repeat(64) };
  assert.equal(verifyDeviceList(wrongFingerprint, signature, user.masterSpki), false);

  const wrongMaster = spki(genEc().publicKey);
  assert.equal(verifyDeviceList(statement, signature, wrongMaster), false);

  // Fail closed rather than throwing on malformed inputs.
  assert.equal(verifyDeviceList(statement, signature, '!!!not base64!!!'), false);
  assert.equal(verifyDeviceList({ ...statement, devices: undefined }, signature, user.masterSpki), false);
});

test('device-list delta accepts one add and rejects two changes', () => {
  const { user, ssk } = makeIdentity();
  const first = makeDevice(ssk.privateKey, 'device-1');
  const previous = makeStatement(user, [first], 1);

  const second = makeDevice(ssk.privateKey, 'device-2', { certifiedEpoch: 2 });
  const oneAdd = makeStatement(user, [first, second], 2);
  assert.deepEqual(validateDeviceListDelta(previous, oneAdd, { type: 'add', deviceId: 'device-2' }), { ok: true });

  const third = makeDevice(ssk.privateKey, 'device-3', { certifiedEpoch: 2 });
  const twoAdds = makeStatement(user, [first, second, third], 2);
  assert.equal(validateDeviceListDelta(previous, twoAdds, { type: 'add', deviceId: 'device-2' }).ok, false);
});

test('device-list delta rejects the wrong device or operation', () => {
  const { user, ssk } = makeIdentity();
  const first = makeDevice(ssk.privateKey, 'device-1');
  const previous = makeStatement(user, [first], 1);
  const second = makeDevice(ssk.privateKey, 'device-2', { certifiedEpoch: 2 });
  const oneAdd = makeStatement(user, [first, second], 2);

  assert.equal(validateDeviceListDelta(previous, oneAdd, { type: 'add', deviceId: 'device-1' }).ok, false);
  assert.equal(validateDeviceListDelta(previous, oneAdd, { type: 'revoke', deviceId: 'device-2' }).ok, false);
});

test('device-list delta accepts a revocation and rejects a removed row', () => {
  const { user, ssk } = makeIdentity();
  const first = makeDevice(ssk.privateKey, 'device-1');
  const second = makeDevice(ssk.privateKey, 'device-2');
  const previous = makeStatement(user, [first, second], 2);

  const revoked = { ...second, status: 'revoked' };
  const oneRevoke = makeStatement(user, [first, revoked], 3);
  assert.deepEqual(validateDeviceListDelta(previous, oneRevoke, { type: 'revoke', deviceId: 'device-2' }), { ok: true });

  const removed = makeStatement(user, [first], 3);
  assert.equal(validateDeviceListDelta(previous, removed, { type: 'revoke', deviceId: 'device-2' }).ok, false);
});

test('device-list delta rejects a wrong epoch', () => {
  const { user, ssk } = makeIdentity();
  const first = makeDevice(ssk.privateKey, 'device-1');
  const previous = makeStatement(user, [first], 1);
  const second = makeDevice(ssk.privateKey, 'device-2', { certifiedEpoch: 3 });
  const wrongEpoch = makeStatement(user, [first, second], 3);

  assert.equal(validateDeviceListDelta(previous, wrongEpoch, { type: 'add', deviceId: 'device-2' }).ok, false);
  assert.equal(validateDeviceListDelta(previous, { ...previous, epoch: 1 }, { type: 'add', deviceId: 'device-2' }).ok, false);
});

test('device-list bootstrap requires epoch 1 with one certified device', () => {
  const { user, ssk } = makeIdentity();
  const first = makeDevice(ssk.privateKey, 'device-1');
  const bootstrapped = makeStatement(user, [first], 1);
  assert.deepEqual(validateDeviceListDelta(null, bootstrapped, { type: 'add', deviceId: 'device-1' }), { ok: true });

  const second = makeDevice(ssk.privateKey, 'device-2', { certifiedEpoch: 2 });
  const twoDeviceBootstrap = makeStatement(user, [first, second], 2);
  assert.equal(validateDeviceListDelta(null, twoDeviceBootstrap, { type: 'add', deviceId: 'device-1' }).ok, false);
});
