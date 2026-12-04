import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { makeIdentity, makeDevice, makeDeviceList, signRequest } from './deviceFixtures.js';

let app;

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (token) => ({ Authorization: `Bearer ${token}` });

function genEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function spki(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

// Bootstrap a user with a certified device #1 and its epoch-1 signed list.
async function bootstrapUser(username) {
  const reg = await signup(app, username);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const approver = makeDevice(userId, identityResult, 'Approver');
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
        name: 'Approver',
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

// Seed a pending device as the pairing target. Keeps its (SSK-signed)
// certificate on the returned object for the certify body.
async function seedPending(userId, identityResult) {
  const target = makeDevice(userId, identityResult, 'New device');
  target.device.status = 'pending';
  target.device.certifiedEpoch = undefined;
  target.device.expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const certificate = target.device.certificate;
  delete target.device.certificate; // pending devices carry no certificate yet
  await Device.create({ ...target.device });
  target.certificate = certificate;
  return target;
}

function certifiedEntry(target, epoch) {
  return {
    device: {
      deviceId: target.device.deviceId,
      messageFingerprint: target.device.messageFingerprint,
      signFingerprint: target.device.signFingerprint,
      status: 'certified',
      certifiedEpoch: epoch
    },
    keys: target.keys,
    identity: target.identity
  };
}

async function startPair({ reg, approver, deviceId }) {
  const eph = genEc();
  const body = JSON.stringify({ approverEphPub: spki(eph.publicKey) });
  const res = await request(app)
    .post(`/api/devices/${deviceId}/pair`)
    .set(auth(reg.token))
    .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/pair`, body))
    .set('content-type', 'application/json')
    .send(body);
  return { res, eph };
}

describe('device pairing and certification', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('pair start requires a certified device and stores the approver ephemeral key', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`pair${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res, eph } = await startPair({ reg, approver, deviceId });
    assert.equal(res.status, 201);
    assert.match(res.body.pairId, /^[0-9a-f]{32}$/);
    assert.ok(res.body.nonce);
    assert.ok(res.body.expiresAt);

    const pairing = await Pairing.findOne({ userId: reg.user.id, newDeviceId: deviceId }).lean();
    assert.equal(pairing.approverEphPub, spki(eph.publicKey));
    assert.equal(pairing.approverDeviceId, approver.device.deviceId);
    assert.equal(pairing.nonce, res.body.nonce);

    // A pending device may not start a pairing (certified-only route).
    const body = JSON.stringify({ approverEphPub: spki(genEc().publicKey) });
    const denied = await request(app)
      .post(`/api/devices/${deviceId}/pair`)
      .set(auth(reg.token))
      .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair`, body))
      .set('content-type', 'application/json')
      .send(body);
    assert.equal(denied.status, 403);
  });

  test('pair join is signed by the pending device and a replacement is rejected', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`join${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res: start } = await startPair({ reg, approver, deviceId });
    assert.equal(start.status, 201);
    const pairId = start.body.pairId;

    const newEph = genEc();
    const joinBody = JSON.stringify({ pairId, newDeviceEphPub: spki(newEph.publicKey) });
    const join = await request(app)
      .post(`/api/devices/${deviceId}/pair/join`)
      .set(auth(reg.token))
      .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair/join`, joinBody))
      .set('content-type', 'application/json')
      .send(joinBody);
    assert.equal(join.status, 200);

    let pairing = await Pairing.findOne({ pairId }).lean();
    assert.equal(pairing.newDeviceEphPub, spki(newEph.publicKey));

    // The approver's (or any other device's) GET sees the joined key.
    const fetched = await request(app).get(`/api/devices/${deviceId}/pair`).set(auth(reg.token));
    assert.equal(fetched.status, 200);
    assert.equal(fetched.body.pairId, pairId);
    assert.equal(fetched.body.approverDeviceId, approver.device.deviceId);
    assert.equal(fetched.body.newDeviceEphPub, spki(newEph.publicKey));

    // A different device cannot replace the join (mustMatchParam + certified).
    const forged = await request(app)
      .post(`/api/devices/${deviceId}/pair/join`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/pair/join`, joinBody))
      .set('content-type', 'application/json')
      .send(joinBody);
    assert.equal(forged.status, 403);

    // The same pending device may re-join with a new ephemeral key.
    const newerEph = genEc();
    const rejoinBody = JSON.stringify({ pairId, newDeviceEphPub: spki(newerEph.publicKey) });
    const rejoin = await request(app)
      .post(`/api/devices/${deviceId}/pair/join`)
      .set(auth(reg.token))
      .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair/join`, rejoinBody))
      .set('content-type', 'application/json')
      .send(rejoinBody);
    assert.equal(rejoin.status, 200);
    pairing = await Pairing.findOne({ pairId }).lean();
    assert.equal(pairing.newDeviceEphPub, spki(newerEph.publicKey));
  });

  test('certify accepts previous + one certified device at epoch + 1', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`cert${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res: start } = await startPair({ reg, approver, deviceId });
    const pairId = start.body.pairId;

    const joinBody = JSON.stringify({ pairId, newDeviceEphPub: spki(genEc().publicKey) });
    await request(app)
      .post(`/api/devices/${deviceId}/pair/join`)
      .set(auth(reg.token))
      .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair/join`, joinBody))
      .set('content-type', 'application/json')
      .send(joinBody);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, certifiedEntry(target, 2)],
      2
    );
    const certBody = JSON.stringify({
      pairId,
      certificate: target.certificate,
      deviceList: statement,
      statementSignature: signature
    });
    const cert = await request(app)
      .post(`/api/devices/${deviceId}/certify`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/certify`, certBody))
      .set('content-type', 'application/json')
      .send(certBody);
    assert.equal(cert.status, 200);
    assert.equal(cert.body.device.status, 'certified');
    assert.equal(cert.body.device.certifiedEpoch, 2);
    assert.equal(cert.body.device.certifiedBy, approver.device.deviceId);
    assert.equal(cert.body.deviceList.epoch, 2);

    const stored = await Device.findOne({ userId: reg.user.id, deviceId }).lean();
    assert.equal(stored.status, 'certified');
    assert.equal(stored.certifiedEpoch, 2);
    assert.equal(stored.certificate, target.certificate);

    const user = await User.findById(reg.user.id).lean();
    assert.equal(user.deviceList.epoch, 2);
    assert.equal(user.deviceList.statement.devices.length, 2);
  });

  test('certify rejects a list that adds two devices or the wrong epoch', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`delta${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res: start } = await startPair({ reg, approver, deviceId });
    const pairId = start.body.pairId;

    // Two additions at epoch 2 (approver + target + an extra device).
    const extra = makeDevice(userId, identityResult, 'Extra');
    extra.device.status = 'certified';
    extra.device.certifiedEpoch = 2;
    const twoChange = makeDeviceList(
      userId,
      identityResult,
      [approver, certifiedEntry(target, 2), extra],
      2
    );
    const twoBody = JSON.stringify({
      pairId,
      certificate: target.certificate,
      deviceList: twoChange.statement,
      statementSignature: twoChange.signature
    });
    const two = await request(app)
      .post(`/api/devices/${deviceId}/certify`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/certify`, twoBody))
      .set('content-type', 'application/json')
      .send(twoBody);
    assert.equal(two.status, 400);

    // The right single change but the wrong epoch (3 instead of 2).
    const wrongEpoch = makeDeviceList(
      userId,
      identityResult,
      [approver, certifiedEntry(target, 3)],
      3
    );
    const wrongBody = JSON.stringify({
      pairId,
      certificate: target.certificate,
      deviceList: wrongEpoch.statement,
      statementSignature: wrongEpoch.signature
    });
    const wrong = await request(app)
      .post(`/api/devices/${deviceId}/certify`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/certify`, wrongBody))
      .set('content-type', 'application/json')
      .send(wrongBody);
    assert.equal(wrong.status, 400);
  });

  test('the pairing record survives certification until the ack', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`keep${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res: start } = await startPair({ reg, approver, deviceId });
    const pairId = start.body.pairId;

    const joinBody = JSON.stringify({ pairId, newDeviceEphPub: spki(genEc().publicKey) });
    await request(app)
      .post(`/api/devices/${deviceId}/pair/join`)
      .set(auth(reg.token))
      .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair/join`, joinBody))
      .set('content-type', 'application/json')
      .send(joinBody);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, certifiedEntry(target, 2)],
      2
    );
    const certBody = JSON.stringify({
      pairId,
      certificate: target.certificate,
      deviceList: statement,
      statementSignature: signature
    });
    const cert = await request(app)
      .post(`/api/devices/${deviceId}/certify`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/certify`, certBody))
      .set('content-type', 'application/json')
      .send(certBody);
    assert.equal(cert.status, 200);

    const pairing = await Pairing.findOne({ pairId }).lean();
    assert.ok(pairing);
    assert.equal(pairing.newDeviceId, deviceId);
  });

  test('a replayed certify call fails', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`replay${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res: start } = await startPair({ reg, approver, deviceId });
    const pairId = start.body.pairId;

    const joinBody = JSON.stringify({ pairId, newDeviceEphPub: spki(genEc().publicKey) });
    await request(app)
      .post(`/api/devices/${deviceId}/pair/join`)
      .set(auth(reg.token))
      .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair/join`, joinBody))
      .set('content-type', 'application/json')
      .send(joinBody);

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, certifiedEntry(target, 2)],
      2
    );
    const certBody = JSON.stringify({
      pairId,
      certificate: target.certificate,
      deviceList: statement,
      statementSignature: signature
    });
    const cert = await request(app)
      .post(`/api/devices/${deviceId}/certify`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/certify`, certBody))
      .set('content-type', 'application/json')
      .send(certBody);
    assert.equal(cert.status, 200);

    const replay = await request(app)
      .post(`/api/devices/${deviceId}/certify`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/certify`, certBody))
      .set('content-type', 'application/json')
      .send(certBody);
    assert.equal(replay.status, 409);
  });

  test('an expired pairing is rejected on fetch and join', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`exp${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res: start } = await startPair({ reg, approver, deviceId });
    const pairId = start.body.pairId;

    await Pairing.updateOne({ pairId }, { $set: { expiresAt: new Date(Date.now() - 1000) } });

    const get = await request(app).get(`/api/devices/${deviceId}/pair`).set(auth(reg.token));
    assert.equal(get.status, 404);

    const joinBody = JSON.stringify({ pairId, newDeviceEphPub: spki(genEc().publicKey) });
    const join = await request(app)
      .post(`/api/devices/${deviceId}/pair/join`)
      .set(auth(reg.token))
      .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair/join`, joinBody))
      .set('content-type', 'application/json')
      .send(joinBody);
    assert.equal(join.status, 404);
  });

  test('only the named approver can certify', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`appr${uniq()}`);
    const target = await seedPending(userId, identityResult);
    const deviceId = target.device.deviceId;

    const { res: start } = await startPair({ reg, approver, deviceId });
    const pairId = start.body.pairId;

    const other = makeDevice(userId, identityResult, 'Other certified');
    other.device.status = 'certified';
    other.device.certifiedEpoch = 1;
    await Device.create({ ...other.device });

    const { statement, signature } = makeDeviceList(
      userId,
      identityResult,
      [approver, certifiedEntry(target, 2)],
      2
    );
    const certBody = JSON.stringify({
      pairId,
      certificate: target.certificate,
      deviceList: statement,
      statementSignature: signature
    });
    const res = await request(app)
      .post(`/api/devices/${deviceId}/certify`)
      .set(auth(reg.token))
      .set(signRequest(other, 'POST', `/api/devices/${deviceId}/certify`, certBody))
      .set('content-type', 'application/json')
      .send(certBody);
    assert.equal(res.status, 403);
  });
});
