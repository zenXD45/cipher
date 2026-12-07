import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { PushSubscription } from '../models/PushSubscription.js';
import { makeIdentity, makeDevice, makeDeviceList, signRequest } from './deviceFixtures.js';
import { storeStatement } from '../utils/deviceLists.js';

let app;

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (token) => ({ Authorization: `Bearer ${token}` });

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

// Bootstrap a user with certified device #1 and its epoch-1 signed list.
async function bootstrapUser(username) {
  const reg = await signup(app, username);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const approver = makeDevice(userId, identityResult, 'Primary');
  approver.device.status = 'certified';
  approver.device.certifiedEpoch = 1;
  const { statement, signature } = makeDeviceList(userId, identityResult, [approver], 1);
  const res = await request(app)
    .post('/api/identity/bootstrap')
    .set(auth(reg.token))
    .send({
      bootstrapToken: reg.bootstrapToken,
      identity: publicIdentityPayload(identityResult.identity),
      device: {
        deviceId: approver.device.deviceId,
        name: 'Primary',
        messageSpki: approver.device.messageSpki,
        signSpki: approver.device.signSpki,
        certificate: approver.device.certificate
      },
      deviceList: statement,
      statementSignature: signature
    });
  assert.equal(res.status, 201);
  return { reg, userId, identityResult, approver };
}

// Adds a second certified device and advances the signed list to `epoch`.
async function addCertifiedDevice(userId, identityResult, devices, name, epoch) {
  const dev = makeDevice(userId, identityResult, name);
  dev.device.status = 'certified';
  dev.device.certifiedEpoch = epoch;
  await Device.create({ ...dev.device });
  const { statement, signature } = makeDeviceList(userId, identityResult, [...devices, dev], epoch);
  await storeStatement(userId, statement, signature);
  return dev;
}

// A list entry that revokes `device` (keeps its keys and certifiedEpoch).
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

async function seedPending(userId, identityResult) {
  const dev = makeDevice(userId, identityResult, 'Pending');
  dev.device.status = 'pending';
  dev.device.certifiedEpoch = undefined;
  dev.device.expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  delete dev.device.certificate;
  await Device.create({ ...dev.device });
  return dev;
}

// Signs and sends a revoke request from `approver` targeting `targetId`.
function doRevoke({ token, approver, targetId, body }) {
  const raw = JSON.stringify(body);
  return request(app)
    .delete(`/api/devices/${targetId}`)
    .set(auth(token))
    .set(signRequest(approver, 'DELETE', `/api/devices/${targetId}`, raw))
    .set('content-type', 'application/json')
    .send(raw);
}

describe('device revocation', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('revoke marks the device, advances the signed list, and keeps the row', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`rev${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, revokedEntry(second)],
      3
    );
    const res = await doRevoke({
      token: reg.token,
      approver,
      targetId: second.device.deviceId,
      body: { deviceList: statement, statementSignature: signature }
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.deviceList.epoch, 3);

    const stored = await Device.findOne({ userId, deviceId: second.device.deviceId }).lean();
    assert.equal(stored.status, 'revoked');
    assert.equal(stored.revokedEpoch, 3);
    assert.equal(stored.certificate, second.device.certificate);

    const user = await User.findById(userId).lean();
    assert.equal(user.deviceList.epoch, 3);
    assert.equal(user.deviceList.statement.devices.length, 2);
  });

  test('the last certified device cannot be revoked', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`last${uniq()}`);

    const { statement, signature } = makeDeviceList(userId, identityResult, [revokedEntry(approver)], 2);
    const res = await doRevoke({
      token: reg.token,
      approver,
      targetId: approver.device.deviceId,
      body: { deviceList: statement, statementSignature: signature }
    });
    assert.equal(res.status, 409);

    const stored = await Device.findOne({ userId, deviceId: approver.device.deviceId }).lean();
    assert.equal(stored.status, 'certified');
    assert.equal((await User.findById(userId).lean()).deviceList.epoch, 1);
  });

  test('revoking device #1 clears activeKey but keeps hasKey true through identity', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`key${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);

    await User.updateOne(
      { _id: userId },
      { $set: { activeKey: { spki: approver.device.messageSpki, fingerprint: approver.device.messageFingerprint } } }
    );

    const { statement, signature } = makeDeviceList(userId, identityResult, [revokedEntry(approver), second], 3);

    const res = await doRevoke({
      token: reg.token,
      approver: second, // signed by the remaining certified device, not the target
      targetId: approver.device.deviceId,
      body: { deviceList: statement, statementSignature: signature }
    });
    assert.equal(res.status, 200);

    const user = await User.findById(userId).lean();
    assert.equal(user.activeKey, undefined);
    assert.ok(user.identity);
    assert.equal(user.deviceList.epoch, 3);

    const me = await request(app).get('/api/auth/me').set(auth(reg.token));
    assert.equal(me.status, 200);
    assert.equal(me.body.user.hasKey, true);
  });

  test('revoking a pending device deletes its pairing and does not advance the epoch', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`pend${uniq()}`);
    const target = await seedPending(userId, identityResult);

    await Pairing.create({
      userId,
      pairId: crypto.randomBytes(16).toString('hex'),
      newDeviceId: target.device.deviceId,
      approverDeviceId: approver.device.deviceId,
      approverEphPub: 'unused',
      nonce: 'unused',
      expiresAt: new Date(Date.now() + 10 * 60 * 1000)
    });

    const res = await doRevoke({
      token: reg.token,
      approver,
      targetId: target.device.deviceId,
      body: {}
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.device.status, 'revoked');

    assert.equal(await Pairing.findOne({ userId, newDeviceId: target.device.deviceId }).lean(), null);
    assert.equal((await Device.findOne({ userId, deviceId: target.device.deviceId }).lean()).status, 'revoked');
    assert.equal((await User.findById(userId).lean()).deviceList.epoch, 1);
  });

  test('a revoked device cannot send a signed request', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`deny${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, revokedEntry(second)],
      3
    );
    const revoke = await doRevoke({
      token: reg.token,
      approver,
      targetId: second.device.deviceId,
      body: { deviceList: statement, statementSignature: signature }
    });
    assert.equal(revoke.status, 200);

    const renameBody = JSON.stringify({ name: 'Renamed' });
    const denied = await request(app)
      .patch(`/api/devices/${second.device.deviceId}`)
      .set(auth(reg.token))
      .set(signRequest(second, 'PATCH', `/api/devices/${second.device.deviceId}`, renameBody))
      .set('content-type', 'application/json')
      .send(renameBody);
    assert.equal(denied.status, 403);
  });

  test('a replayed or stale-list revoke fails with 409', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`stale${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);
    const third = await addCertifiedDevice(userId, identityResult, [approver, second], 'Third', 3);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, revokedEntry(second), third],
      4
    );
    const body = { deviceList: statement, statementSignature: signature };
    const first = await doRevoke({ token: reg.token, approver, targetId: second.device.deviceId, body });
    assert.equal(first.status, 200);

    // Replay the identical revoke (device already revoked).
    const replay = await doRevoke({ token: reg.token, approver, targetId: second.device.deviceId, body });
    assert.equal(replay.status, 409);
    assert.match(replay.body.error, /already revoked/);

    // Stale list: revoke the still-certified third device with an epoch-4 list
    // forked from the pre-revoke state. It passes every earlier guard and dies
    // in the device-list epoch check / CAS, leaving the device certified.
    const stale = makeDeviceList(userId, identityResult, [approver, second, revokedEntry(third)], 4);
    const staleRes = await doRevoke({
      token: reg.token,
      approver,
      targetId: third.device.deviceId,
      body: { deviceList: stale.statement, statementSignature: stale.signature }
    });
    assert.equal(staleRes.status, 409);
    assert.match(staleRes.body.error, /already advanced/);

    const kept = await Device.findOne({ userId, deviceId: third.device.deviceId }).lean();
    assert.equal(kept.status, 'certified');
    assert.equal(kept.revokedEpoch, undefined);
    const user = await User.findById(userId).lean();
    assert.equal(user.deviceList.epoch, 4);
    assert.equal(
      user.deviceList.statement.devices.find((d) => d.deviceId === second.device.deviceId).status,
      'revoked'
    );
  });

  test('a signed list that changes another device is rejected', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`wrong${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);

    // Correctly signed epoch-3 list, but it revokes `approver`, not the target.
    const wrong = makeDeviceList(userId, identityResult, [revokedEntry(approver), second], 3);
    const wrongRes = await doRevoke({
      token: reg.token,
      approver,
      targetId: second.device.deviceId,
      body: { deviceList: wrong.statement, statementSignature: wrong.signature }
    });
    assert.equal(wrongRes.status, 400);
    assert.match(wrongRes.body.error, /expected revoke/);

    // An add is not a revoke of the target either.
    const added = makeDevice(userId, identityResult, 'Fourth');
    added.device.certifiedEpoch = 3;
    const addList = makeDeviceList(userId, identityResult, [approver, second, added], 3);
    const addRes = await doRevoke({
      token: reg.token,
      approver,
      targetId: second.device.deviceId,
      body: { deviceList: addList.statement, statementSignature: addList.signature }
    });
    assert.equal(addRes.status, 400);
    assert.match(addRes.body.error, /expected revoke/);

    assert.equal((await User.findById(userId).lean()).deviceList.epoch, 2);
    assert.equal((await Device.findOne({ userId, deviceId: second.device.deviceId }).lean()).status, 'certified');
  });

  test('a failed device write rolls the signed list back', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`roll${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);
    const { statement, signature } = makeDeviceList(userId, identityResult, [approver, revokedEntry(second)], 3);
    const body = { deviceList: statement, statementSignature: signature };

    // The revoke write matches no row: the stored list must be rolled back so
    // the device is not left revoked-in-list yet certified in its row.
    const original = Device.updateOne;
    Device.updateOne = async () => ({ matchedCount: 0, modifiedCount: 0 });
    let res;
    try {
      res = await doRevoke({ token: reg.token, approver, targetId: second.device.deviceId, body });
    } finally {
      Device.updateOne = original;
    }
    assert.equal(res.status, 500);
    assert.equal((await Device.findOne({ userId, deviceId: second.device.deviceId }).lean()).status, 'certified');
    assert.equal((await User.findById(userId).lean()).deviceList.epoch, 2);

    // The same list is retryable (it was not consumed by the failed write).
    const retry = await doRevoke({ token: reg.token, approver, targetId: second.device.deviceId, body });
    assert.equal(retry.status, 200);
    assert.equal((await User.findById(userId).lean()).deviceList.epoch, 3);
  });

  test('a device owned by another user cannot be revoked', async () => {
    const a = await bootstrapUser(`own${uniq()}`);
    const b = await bootstrapUser(`ownb${uniq()}`);

    const res = await doRevoke({
      token: a.reg.token,
      approver: a.approver,
      targetId: b.approver.device.deviceId,
      body: {}
    });
    assert.equal(res.status, 404);
  });

  test('revoking a device deletes its push subscriptions', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`push${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);

    await PushSubscription.create([
      { userId, deviceId: second.device.deviceId, endpoint: 'https://a.example/1', keys: { p256dh: 'p', auth: 'a' } },
      { userId, deviceId: second.device.deviceId, endpoint: 'https://a.example/2', keys: { p256dh: 'p', auth: 'a' } },
      { userId, deviceId: approver.device.deviceId, endpoint: 'https://a.example/3', keys: { p256dh: 'p', auth: 'a' } }
    ]);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, revokedEntry(second)],
      3
    );
    const res = await doRevoke({
      token: reg.token,
      approver,
      targetId: second.device.deviceId,
      body: { deviceList: statement, statementSignature: signature }
    });
    assert.equal(res.status, 200);

    assert.equal(await PushSubscription.countDocuments({ userId, deviceId: second.device.deviceId }), 0);
    assert.equal(await PushSubscription.countDocuments({ userId, deviceId: approver.device.deviceId }), 1);
  });

  test('revoking the activeKey device drops pre-migration unscoped push rows', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`pushlegacy${uniq()}`);
    const second = await addCertifiedDevice(userId, identityResult, [approver], 'Second', 2);

    await User.updateOne(
      { _id: userId },
      { $set: { activeKey: { spki: approver.device.messageSpki, fingerprint: approver.device.messageFingerprint } } }
    );
    await PushSubscription.create([
      { userId, endpoint: 'https://a.example/legacy-1', keys: { p256dh: 'p', auth: 'a' } },
      { userId, endpoint: 'https://a.example/legacy-2', keys: { p256dh: 'p', auth: 'a' } },
      { userId, deviceId: second.device.deviceId, endpoint: 'https://a.example/second', keys: { p256dh: 'p', auth: 'a' } }
    ]);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [revokedEntry(approver), second],
      3
    );
    const res = await doRevoke({
      token: reg.token,
      approver: second,
      targetId: approver.device.deviceId,
      body: { deviceList: statement, statementSignature: signature }
    });
    assert.equal(res.status, 200);

    assert.equal(
      await PushSubscription.countDocuments({ userId, deviceId: { $exists: false } }),
      0
    );
    assert.equal(await PushSubscription.countDocuments({ userId }), 1);
    assert.ok(await PushSubscription.exists({ userId, deviceId: second.device.deviceId }));
  });
});
