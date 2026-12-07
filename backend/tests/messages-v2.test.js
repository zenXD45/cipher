import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup, attachKey } from './helpers.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { storeStatement } from '../utils/deviceLists.js';
import { assertEpochsUnchanged } from '../controllers/messages.controller.js';
import {
  makeIdentity,
  makeDevice,
  makeDeviceList,
  signRequest,
  sealV2,
  sealLegacySigned,
  resignV2
} from './deviceFixtures.js';

let app;

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (token) => ({ Authorization: `Bearer ${token}` });

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

// Bootstraps a real account with certified device #1 and its epoch-1 list.
async function bootstrapUser(prefix) {
  const reg = await signup(app, `${prefix}${uniq()}`);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const device = makeDevice(userId, identityResult, 'Primary');
  device.device.status = 'certified';
  device.device.certifiedEpoch = 1;
  const { statement, signature } = makeDeviceList(userId, identityResult, [device], 1);
  const res = await request(app)
    .post('/api/identity/bootstrap')
    .set(auth(reg.token))
    .send({
      bootstrapToken: reg.bootstrapToken,
      identity: publicIdentityPayload(identityResult.identity),
      device: {
        deviceId: device.device.deviceId,
        name: 'Primary',
        messageSpki: device.device.messageSpki,
        signSpki: device.device.signSpki,
        certificate: device.device.certificate
      },
      deviceList: statement,
      statementSignature: signature
    });
  assert.equal(res.status, 201, res.body?.error);
  return { reg, userId, identityResult, device };
}

// A pre-identity account that still holds the legacy activeKey mirror. The key
// must be a real RSA key so the legacy envelope can be sealed to it.
async function legacyUser(prefix) {
  const reg = await signup(app, `${prefix}${uniq()}`);
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const key = await attachKey(app, reg.token, spki);
  return { reg, userId: reg.user.id, key };
}

async function certifiedPair(prefixA = 'va', prefixB = 'vb') {
  const a = await bootstrapUser(prefixA);
  const b = await bootstrapUser(prefixB);
  const invite = await request(app).post('/api/invites').set(auth(a.reg.token));
  const accepted = await request(app)
    .post('/api/invites/accept')
    .set(auth(b.reg.token))
    .send({ token: invite.body.invite.token });
  assert.equal(accepted.status, 200, accepted.body?.error);
  return { a, b };
}

function postMessage(token, recipientId, body) {
  return request(app).post(`/api/messages/${recipientId}`).set(auth(token)).send(body);
}

function getThread(token, peerId, headers = {}) {
  return request(app).get(`/api/messages/${peerId}`).set(auth(token)).set(headers);
}

function addCertifiedDevice(owner, name, epoch) {
  const extra = makeDevice(owner.userId, owner.identityResult, name);
  extra.device.status = 'certified';
  extra.device.certifiedEpoch = epoch;
  return extra;
}

async function persistDevice(device) {
  await Device.create({ ...device.device });
}

async function setList(owner, devices, epoch) {
  const { statement, signature } = makeDeviceList(owner.userId, owner.identityResult, devices, epoch);
  await storeStatement(owner.userId, statement, signature);
  return { statement, signature };
}

function revokedEntry(device) {
  return {
    device: {
      deviceId: device.device.deviceId,
      messageFingerprint: device.device.messageFingerprint,
      signFingerprint: device.device.signFingerprint,
      status: 'revoked',
      certifiedEpoch: device.device.certifiedEpoch
    }
  };
}

describe('message v2, signed legacy, and thread authorization', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('v2 send accepts exactly the certified device set and stores the chain/epochs', async () => {
    const { a, b } = await certifiedPair('v2ok');
    const body = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device, b.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'hello v2'
    });

    const res = await postMessage(a.reg.token, b.userId, body);
    assert.equal(res.status, 201, res.body?.error);
    const message = res.body.message;
    assert.equal(message.payload.v, 2);
    assert.equal(message.payload.keys.length, 2);
    assert.equal(message.senderDeviceId, a.device.device.deviceId);
    assert.equal(message.senderEpoch, 1);
    assert.equal(message.recipientEpoch, 1);
    assert.equal(typeof message.signature, 'string');
    assert.equal(message.senderDevice.masterFingerprint, a.identityResult.identity.masterFingerprint);
    assert.equal(message.senderDevice.deviceId, a.device.device.deviceId);
  });

  test('v2 send rejects a missing device, an extra device, a stale epoch, a bad keysHash, or a tampered iv', async () => {
    const { a, b } = await certifiedPair('v2bad');

    const missing = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'missing recipient copy'
    });
    assert.equal((await postMessage(a.reg.token, b.userId, missing)).status, 409);

    const extraDevice = makeDevice(b.userId, makeIdentity(b.userId), 'Not listed');
    const extra = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device, b.device, extraDevice],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'extra copy'
    });
    assert.equal((await postMessage(a.reg.token, b.userId, extra)).status, 409);

    const stale = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device, b.device],
      senderEpoch: 2,
      recipientEpoch: 1,
      text: 'stale epoch'
    });
    assert.equal((await postMessage(a.reg.token, b.userId, stale)).status, 409);

    const badHash = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device, b.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'bad keys hash'
    });
    const original = badHash.payload.keys[0].wrappedKey;
    const flipped = (original[0] === 'A' ? 'B' : 'A') + original.slice(1);
    badHash.payload.keys[0].wrappedKey = flipped;
    assert.equal((await postMessage(a.reg.token, b.userId, badHash)).status, 403);

    const tamperedIv = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device, b.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'tampered iv'
    });
    tamperedIv.payload.iv = crypto.randomBytes(12).toString('base64');
    assert.equal((await postMessage(a.reg.token, b.userId, tamperedIv)).status, 403);

    const wrongLengthIv = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device, b.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'wrong iv length'
    });
    wrongLengthIv.payload.iv = crypto.randomBytes(16).toString('base64');
    assert.equal((await postMessage(a.reg.token, b.userId, wrongLengthIv)).status, 400);
  });

  test('v2 send rejects duplicate, truncated, forged and altered fixture mutations', async () => {
    const { a, b } = await certifiedPair('v2mut');
    const base = () =>
      sealV2({
        senderId: a.userId,
        recipientId: b.userId,
        senderDevice: a.device,
        devices: [a.device, b.device],
        senderEpoch: 1,
        recipientEpoch: 1,
        text: 'mutation base'
      });
    const flip = (value) => (value[0] === 'A' ? 'B' : 'A') + value.slice(1);

    const duplicate = base();
    duplicate.payload.keys[1].deviceId = duplicate.payload.keys[0].deviceId;
    assert.equal((await postMessage(a.reg.token, b.userId, duplicate)).status, 400);

    const truncated = base();
    truncated.payload.keys[0].wrappedKey = truncated.payload.keys[0].wrappedKey.slice(0, 100);
    assert.equal((await postMessage(a.reg.token, b.userId, truncated)).status, 400);

    // Re-signed so only the keyId/copy-set check can fail.
    const wrongKeyId = base();
    wrongKeyId.payload.keys[0].keyId = '0'.repeat(64);
    resignV2(wrongKeyId, a.device, a.userId, b.userId);
    assert.equal((await postMessage(a.reg.token, b.userId, wrongKeyId)).status, 409);

    const badVersion = base();
    badVersion.payload.v = 3;
    assert.equal((await postMessage(a.reg.token, b.userId, badVersion)).status, 400);

    const badAlg = base();
    badAlg.payload.alg = 'AES-CBC';
    assert.equal((await postMessage(a.reg.token, b.userId, badAlg)).status, 400);

    const badCt = base();
    badCt.payload.ct = flip(badCt.payload.ct);
    assert.equal((await postMessage(a.reg.token, b.userId, badCt)).status, 403);

    const foreign = makeIdentity(a.userId);
    const badMaster = base();
    badMaster.senderDevice.masterFingerprint = foreign.identity.masterFingerprint;
    assert.equal((await postMessage(a.reg.token, b.userId, badMaster)).status, 403);

    const badChainDevice = base();
    badChainDevice.senderDevice.deviceId = 'f'.repeat(32);
    assert.equal((await postMessage(a.reg.token, b.userId, badChainDevice)).status, 403);

    const badSsk = base();
    badSsk.senderDevice.selfSigningSpki = foreign.identity.selfSigningSpki;
    assert.equal((await postMessage(a.reg.token, b.userId, badSsk)).status, 403);

    const unknownDevice = base();
    unknownDevice.senderDeviceId = 'e'.repeat(32);
    unknownDevice.senderDevice.deviceId = 'e'.repeat(32);
    resignV2(unknownDevice, a.device, a.userId, b.userId);
    assert.equal((await postMessage(a.reg.token, b.userId, unknownDevice)).status, 403);

    const badSignature = base();
    badSignature.signature = flip(badSignature.signature);
    assert.equal((await postMessage(a.reg.token, b.userId, badSignature)).status, 403);
  });

  test('v2 send rejects an unsigned or wrong-device sender', async () => {
    const { a, b } = await certifiedPair('v2sig');

    const unsigned = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      devices: [a.device, b.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'unsigned'
    });
    delete unsigned.signature;
    assert.equal((await postMessage(a.reg.token, b.userId, unsigned)).status, 403);

    // A body sealed and signed for another sender does not verify under `a`.
    const foreign = sealV2({
      senderId: b.userId,
      recipientId: b.userId,
      senderDevice: b.device,
      devices: [b.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'wrong sender'
    });
    assert.equal((await postMessage(a.reg.token, b.userId, foreign)).status, 403);

    // A pending device belongs to `a` but is not certified.
    const pending = makeDevice(a.userId, a.identityResult, 'Pending');
    pending.device.status = 'pending';
    pending.device.certifiedEpoch = undefined;
    pending.device.expiresAt = new Date(Date.now() + 60 * 60 * 1000);
    delete pending.device.certificate;
    await persistDevice(pending);
    const fromPending = sealV2({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: pending,
      devices: [a.device, b.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'pending sender'
    });
    assert.equal((await postMessage(a.reg.token, b.userId, fromPending)).status, 403);
  });

  test('legacy is rejected when the recipient has identity and accepted only to a pre-identity recipient', async () => {
    const { a, b } = await certifiedPair('v2leg');
    const toIdentity = sealLegacySigned({
      senderId: a.userId,
      recipientId: b.userId,
      senderDevice: a.device,
      recipientSpki: b.device.device.messageSpki,
      recipientFingerprint: b.device.device.messageFingerprint,
      senderEpoch: 1,
      text: 'legacy to identity'
    });
    const rejected = await postMessage(a.reg.token, b.userId, toIdentity);
    assert.equal(rejected.status, 409);
    assert.equal(rejected.body.error, 'This contact needs the updated Cipher.');

    // The identity 409 wins even when the legacy shape itself is malformed.
    const malformed = await postMessage(a.reg.token, b.userId, {
      forSender: 'not-a-sealed-envelope',
      forRecipient: 'not-a-sealed-envelope',
      keyId: 'x',
      nonce: 'x'
    });
    assert.equal(malformed.status, 409);
    assert.equal(malformed.body.error, 'This contact needs the updated Cipher.');

    const pre = await legacyUser('pre');
    const invite = await request(app).post('/api/invites').set(auth(a.reg.token));
    const joined = await request(app)
      .post('/api/invites/accept')
      .set(auth(pre.reg.token))
      .send({ token: invite.body.invite.token });
    assert.equal(joined.status, 200);

    const signed = sealLegacySigned({
      senderId: a.userId,
      recipientId: pre.userId,
      senderDevice: a.device,
      recipientSpki: pre.key.spki,
      recipientFingerprint: pre.key.fingerprint,
      senderEpoch: 1,
      text: 'signed legacy'
    });
    const ok = await postMessage(a.reg.token, pre.userId, signed);
    assert.equal(ok.status, 201, ok.body?.error);
    assert.equal(ok.body.message.senderDeviceId, a.device.device.deviceId);
    assert.equal(ok.body.message.senderEpoch, 1);
    assert.equal(typeof ok.body.message.signature, 'string');

    // An identity sender may not fall back to unsigned legacy.
    const unsigned = { ...signed };
    delete unsigned.signature;
    delete unsigned.senderDevice;
    assert.equal((await postMessage(a.reg.token, pre.userId, unsigned)).status, 400);
  });

  test('signed legacy verifies every field and a revoked sender cannot use it', async () => {
    const a = await bootstrapUser('lgs');
    const pre = await legacyUser('lgp');
    const invite = await request(app).post('/api/invites').set(auth(a.reg.token));
    await request(app)
      .post('/api/invites/accept')
      .set(auth(pre.reg.token))
      .send({ token: invite.body.invite.token });

    const second = addCertifiedDevice(a, 'Second', 2);
    await persistDevice(second);
    await setList(a, [a.device, second], 2);

    const body = sealLegacySigned({
      senderId: a.userId,
      recipientId: pre.userId,
      senderDevice: second,
      recipientSpki: pre.key.spki,
      recipientFingerprint: pre.key.fingerprint,
      senderEpoch: 2,
      text: 'from second'
    });
    assert.equal((await postMessage(a.reg.token, pre.userId, body)).status, 201);

    const tampered = sealLegacySigned({
      senderId: a.userId,
      recipientId: pre.userId,
      senderDevice: second,
      recipientSpki: pre.key.spki,
      recipientFingerprint: pre.key.fingerprint,
      senderEpoch: 2,
      text: 'tamper me'
    });
    tampered.forRecipient.ct = `${tampered.forRecipient.ct.slice(0, -4)}AAAA`;
    assert.equal((await postMessage(a.reg.token, pre.userId, tampered)).status, 403);

    await Device.updateOne(
      { userId: a.userId, deviceId: second.device.deviceId },
      { $set: { status: 'revoked', revokedEpoch: 3 } }
    );
    await setList(a, [a.device, revokedEntry(second)], 3);

    const revoked = sealLegacySigned({
      senderId: a.userId,
      recipientId: pre.userId,
      senderDevice: second,
      recipientSpki: pre.key.spki,
      recipientFingerprint: pre.key.fingerprint,
      senderEpoch: 3,
      text: 'revoked sender'
    });
    assert.equal((await postMessage(a.reg.token, pre.userId, revoked)).status, 403);
  });

  test('thread reads require a certified device signature once identity exists', async () => {
    const { a, b } = await certifiedPair('v2thr');
    const sent = await postMessage(
      a.reg.token,
      b.userId,
      sealV2({
        senderId: a.userId,
        recipientId: b.userId,
        senderDevice: a.device,
        devices: [a.device, b.device],
        senderEpoch: 1,
        recipientEpoch: 1,
        text: 'thread v2'
      })
    );
    assert.equal(sent.status, 201, sent.body?.error);

    const path = `/api/messages/${b.userId}`;
    const unsignedRead = await getThread(a.reg.token, b.userId);
    assert.equal(unsignedRead.status, 401);

    const signedRead = await getThread(a.reg.token, b.userId, signRequest(a.device, 'GET', path, null));
    assert.equal(signedRead.status, 200, signedRead.body?.error);
    const [message] = signedRead.body.messages;
    assert.equal(message.senderDeviceId, a.device.device.deviceId);
    assert.equal(message.senderDevice.masterFingerprint, a.identityResult.identity.masterFingerprint);
    assert.equal(message.senderEpoch, 1);
    assert.equal(message.recipientEpoch, 1);
    assert.equal(typeof message.signature, 'string');
    assert.equal(message.payload.v, 2);
    assert.equal(message.nonce, sent.body.message.nonce);

    const pending = makeDevice(a.userId, a.identityResult, 'Pending read');
    pending.device.status = 'pending';
    pending.device.certifiedEpoch = undefined;
    pending.device.expiresAt = new Date(Date.now() + 60 * 60 * 1000);
    delete pending.device.certificate;
    await persistDevice(pending);
    const pendingRead = await getThread(a.reg.token, b.userId, signRequest(pending, 'GET', path, null));
    assert.equal(pendingRead.status, 403);

    const pre = await legacyUser('thrp');
    const invite = await request(app).post('/api/invites').set(auth(a.reg.token));
    await request(app)
      .post('/api/invites/accept')
      .set(auth(pre.reg.token))
      .send({ token: invite.body.invite.token });
    const legacyRead = await getThread(pre.reg.token, a.userId);
    assert.equal(legacyRead.status, 200);
  });

  test('v2 send rejects an identity recipient with no certified devices', async () => {
    const { a } = await certifiedPair('v2none');
    const reg = await signup(app, `none${uniq()}`);
    const { identity } = makeIdentity(reg.user.id);
    await User.updateOne(
      { _id: reg.user.id },
      { $set: { identity: publicIdentityPayload(identity) } }
    );
    const invite = await request(app).post('/api/invites').set(auth(a.reg.token));
    await request(app)
      .post('/api/invites/accept')
      .set(auth(reg.token))
      .send({ token: invite.body.invite.token });

    const body = sealV2({
      senderId: a.userId,
      recipientId: reg.user.id,
      senderDevice: a.device,
      devices: [a.device],
      senderEpoch: 1,
      recipientEpoch: 1,
      text: 'no recipient device'
    });
    const res = await postMessage(a.reg.token, reg.user.id, body);
    assert.equal(res.status, 409);
    assert.equal(res.body.error, 'No active device for this account.');
  });

  test('assertEpochsUnchanged detects a changed sender or recipient epoch', async () => {
    const a = await User.create({ username: `echa${uniq()}` });
    const b = await User.create({ username: `echb${uniq()}` });
    const epochs = { recipientId: String(b._id), senderEpoch: 1, recipientEpoch: 1 };

    await User.updateOne({ _id: a._id }, { $set: { 'deviceList.epoch': 1 } });
    await User.updateOne({ _id: b._id }, { $set: { 'deviceList.epoch': 1 } });
    assert.equal(await assertEpochsUnchanged(String(a._id), epochs), true);

    await User.updateOne({ _id: b._id }, { $set: { 'deviceList.epoch': 2 } });
    assert.equal(await assertEpochsUnchanged(String(a._id), epochs), false);

    await User.updateOne({ _id: b._id }, { $set: { 'deviceList.epoch': 1 } });
    await User.updateOne({ _id: a._id }, { $set: { 'deviceList.epoch': 2 } });
    assert.equal(await assertEpochsUnchanged(String(a._id), epochs), false);
  });
});
