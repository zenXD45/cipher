import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { Challenge } from '../models/Challenge.js';
import { Verification } from '../models/Verification.js';
import { verifyEcdsa, verifyDeviceList, validateDeviceListDelta, verifyRoleCert, verifyDeviceCert } from '../utils/deviceCrypto.js';
import { canon, sha256Hex } from '../utils/canonical.js';
import {
  makeIdentity,
  makeDevice,
  makeDeviceList,
  sealV2,
  sealLegacySigned,
  signRequest,
  signSocket
} from './deviceFixtures.js';

const newId = () => new mongoose.Types.ObjectId().toString();

test('device documents never serialize private material', () => {
  const userId = newId();
  const identity = makeIdentity(userId);
  const device = makeDevice(userId, identity);
  const doc = new Device({ userId, ...device.device }).toJSON();
  assert.equal(doc.messageSpki.length > 0, true);
  assert.equal(doc.messageFingerprint.length, 64);
  assert.equal('privateKey' in doc, false);
  assert.equal('messagePrivate' in doc, false);
  assert.equal('signPrivate' in doc, false);
});

test('identity and device certificate chain verifies', () => {
  const userId = newId();
  const identity = makeIdentity(userId);
  const device = makeDevice(userId, identity);
  assert.equal(verifyRoleCert(identity.identity, 'self-signing'), true);
  assert.equal(verifyRoleCert(identity.identity, 'user-signing'), true);
  assert.equal(verifyDeviceCert(identity.identity, device.device), true);
});

test('device list fixture verifies and rejects a two-change delta', () => {
  const userId = newId();
  const identity = makeIdentity(userId);
  const d1 = makeDevice(userId, identity, 'first');
  const list1 = makeDeviceList(userId, identity, [d1], 1);
  assert.equal(verifyDeviceList(list1.statement, list1.signature, identity.identity.masterSpki), true);

  const d2 = makeDevice(userId, identity, 'second');
  d2.device.certifiedEpoch = 2;
  const list2 = makeDeviceList(userId, identity, [d1, d2], 2);
  assert.equal(verifyDeviceList(list2.statement, list2.signature, identity.identity.masterSpki), true);
  assert.deepEqual(
    validateDeviceListDelta(list1.statement, list2.statement, { type: 'add', deviceId: d2.device.deviceId }),
    { ok: true }
  );

  const d3 = makeDevice(userId, identity, 'third');
  d3.device.certifiedEpoch = 2;
  const twoAdds = makeDeviceList(userId, identity, [d1, d2, d3], 2);
  assert.equal(
    validateDeviceListDelta(list1.statement, twoAdds.statement, { type: 'add', deviceId: d2.device.deviceId }).ok,
    false
  );
});

test('sealV2 builds a verifiable envelope that decrypts for every device', () => {
  const senderId = newId();
  const recipientId = newId();
  const senderDevice = makeDevice(senderId, makeIdentity(senderId), 'sender');
  const recipientDevice = makeDevice(recipientId, makeIdentity(recipientId), 'recipient');

  const body = sealV2({
    senderId,
    recipientId,
    senderDevice,
    devices: [senderDevice, recipientDevice],
    senderEpoch: 1,
    recipientEpoch: 1,
    text: 'hello multi-device'
  });

  assert.equal(body.payload.v, 2);
  assert.equal(body.payload.alg, 'AES-GCM');
  assert.equal(body.payload.keys.length, 2);

  const keys = [...body.payload.keys].sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));
  const keysHash = sha256Hex(
    canon('cipher-msg-keys-v1', ...keys.map((k) => canon(k.userId, k.deviceId, k.keyId, k.wrappedKey)))
  );
  const header = canon(
    'cipher-msg-v2',
    senderId,
    recipientId,
    body.senderDeviceId,
    body.nonce,
    String(body.payload.v),
    body.payload.alg,
    body.payload.iv,
    body.payload.ct,
    String(body.senderEpoch),
    String(body.recipientEpoch),
    keysHash
  );
  assert.equal(verifyEcdsa(senderDevice.device.signSpki, header, body.signature), true);

  const copy = body.payload.keys.find((k) => k.deviceId === recipientDevice.device.deviceId);
  const contentKey = crypto.privateDecrypt(
    { key: recipientDevice.keys.messagePrivate, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    Buffer.from(copy.wrappedKey, 'base64')
  );
  const aad = canon('cipher-msg-aad-v1', senderId, recipientId, body.senderDeviceId, body.nonce);
  const ctBuf = Buffer.from(body.payload.ct, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', contentKey, Buffer.from(body.payload.iv, 'base64'));
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(ctBuf.subarray(-16));
  const plain = Buffer.concat([decipher.update(ctBuf.subarray(0, -16)), decipher.final()]).toString('utf8');
  assert.equal(plain, 'hello multi-device');
});

test('sealLegacySigned builds a verifiable signed legacy envelope', () => {
  const senderId = newId();
  const recipientId = newId();
  const senderDevice = makeDevice(senderId, makeIdentity(senderId), 'sender');
  const recipientKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const recipientSpki = recipientKeys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const recipientFingerprint = sha256Hex(Buffer.from(recipientSpki, 'base64'));

  const body = sealLegacySigned({
    senderId,
    recipientId,
    senderDevice,
    recipientSpki,
    recipientFingerprint,
    senderEpoch: 1,
    text: 'legacy hello'
  });

  assert.equal(body.keyId, recipientFingerprint);

  const canonical = canon(
    'cipher-msg-v1-signed',
    senderId,
    recipientId,
    body.senderDeviceId,
    body.nonce,
    String(body.senderEpoch),
    body.keyId,
    body.forSender.ct,
    body.forSender.iv,
    body.forSender.alg,
    body.forRecipient.ct,
    body.forRecipient.iv,
    body.forRecipient.alg
  );
  assert.equal(verifyEcdsa(senderDevice.device.signSpki, canonical, body.signature), true);

  const joined = Buffer.from(body.forRecipient.ct, 'base64');
  const contentKey = crypto.privateDecrypt(
    { key: recipientKeys.privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    joined.subarray(0, 256)
  );
  const sealed = joined.subarray(256);
  const aad = JSON.stringify({ v: 1, senderId: String(senderId), recipientId: String(recipientId), keyId: body.keyId, nonce: body.nonce });
  const decipher = crypto.createDecipheriv('aes-256-gcm', contentKey, Buffer.from(body.forRecipient.iv, 'base64'));
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(sealed.subarray(-16));
  const plain = Buffer.concat([decipher.update(sealed.subarray(0, -16)), decipher.final()]).toString('utf8');
  assert.equal(plain, 'legacy hello');
});

test('signRequest and signSocket produce verifiable signatures', () => {
  const userId = newId();
  const device = makeDevice(userId, makeIdentity(userId));

  const body = { name: 'renamed' };
  const headers = signRequest(device, 'PATCH', '/api/devices/abc', body);
  const reqCanonical = canon(
    'cipher-req-v1',
    device.device.deviceId,
    'PATCH',
    '/api/devices/abc',
    sha256Hex(JSON.stringify(body)),
    headers['X-Cipher-Timestamp'],
    headers['X-Cipher-Nonce']
  );
  assert.equal(verifyEcdsa(device.device.signSpki, reqCanonical, headers['X-Cipher-Signature']), true);

  const handshake = signSocket(device, 'some-token');
  const sockCanonical = canon(
    'cipher-socket-v1',
    device.device.deviceId,
    sha256Hex('some-token'),
    String(handshake.timestamp),
    handshake.nonce
  );
  assert.equal(verifyEcdsa(device.device.signSpki, sockCanonical, handshake.signature), true);
});

test('models define the spec indexes', () => {
  const has = (model, key, unique = false) =>
    model.schema
      .indexes()
      .some(([def, opts]) => JSON.stringify(def) === JSON.stringify(key) && Boolean(opts?.unique) === unique);

  assert.ok(has(Device, { deviceId: 1 }, true), 'Device deviceId unique');
  assert.ok(has(Device, { userId: 1, messageFingerprint: 1 }, true), 'Device messageFingerprint unique');
  assert.ok(has(Device, { userId: 1, signFingerprint: 1 }, true), 'Device signFingerprint unique');
  assert.ok(has(Device, { userId: 1, status: 1 }), 'Device status index');
  assert.ok(has(Device, { userId: 1, expiresAt: 1 }), 'Device expiresAt index');

  assert.ok(has(Pairing, { userId: 1, newDeviceId: 1 }, true), 'Pairing unique');
  assert.ok(has(Pairing, { expiresAt: 1 }), 'Pairing TTL');

  assert.ok(has(Challenge, { userId: 1, purpose: 1 }), 'Challenge purpose index');
  assert.ok(has(Challenge, { expiresAt: 1 }), 'Challenge TTL');

  assert.ok(has(Verification, { userId: 1, peerId: 1 }, true), 'Verification unique');
  assert.ok(has(Verification, { userId: 1 }), 'Verification userId index');
});
