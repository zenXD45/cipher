import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { Verification } from '../models/Verification.js';
import { signToken } from '../utils/token.js';
import { canon } from '../utils/canonical.js';
import { fingerprintSpki, deviceListCanonical } from '../utils/deviceCrypto.js';
import { makeIdentity, makeDevice, makeDeviceList } from './deviceFixtures.js';
import config from '../config/index.js';

let app;

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (token) => ({ Authorization: `Bearer ${token}` });

function genRsa() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function genEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function spki(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

function signEc(privateKey, canonical) {
  return crypto
    .sign('sha256', Buffer.from(canonical, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64');
}

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

// A complete reset body: a brand-new identity, device and epoch-1 signed list.
// `keys` lets a test reuse an existing device's SPKIs (the reused-key case).
function buildReset(userId, keys = {}) {
  const identityResult = makeIdentity(userId);
  const deviceId = crypto.randomBytes(16).toString('hex');
  const messageSpki = keys.messageSpki || spki(genRsa().publicKey);
  const signSpki = keys.signSpki || spki(genEc().publicKey);
  const certificate = signEc(
    identityResult.keys.selfSigning.privateKey,
    canon('cipher-device-v1', userId, deviceId, messageSpki, signSpki)
  );
  const statement = {
    v: 1,
    userId,
    epoch: 1,
    masterFingerprint: identityResult.identity.masterFingerprint,
    devices: [
      {
        deviceId,
        messageFingerprint: fingerprintSpki(messageSpki),
        signFingerprint: fingerprintSpki(signSpki),
        status: 'certified',
        certifiedEpoch: 1
      }
    ]
  };
  const statementSignature = signEc(
    identityResult.keys.master.privateKey,
    deviceListCanonical(statement)
  );
  return {
    identityResult,
    messageSpki,
    signSpki,
    payload: {
      identity: publicIdentityPayload(identityResult.identity),
      device: { deviceId, name: 'Reset device', messageSpki, signSpki, certificate },
      deviceList: statement,
      statementSignature
    }
  };
}

async function bootstrapUser(username) {
  const reg = await signup(app, username);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const approver = makeDevice(userId, identityResult, 'Primary');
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

function resetRequest(token, body) {
  return request(app).post('/api/identity/reset').set(auth(token)).send(body);
}

function deleteRequest(token, body) {
  return request(app).delete('/api/account').set(auth(token)).send(body);
}

function mockGoogle(profile) {
  globalThis.fetch = async () => ({ ok: true, json: async () => profile });
}

function googleProfile(overrides = {}) {
  return {
    aud: 'test-client',
    iss: 'https://accounts.google.com',
    email_verified: 'true',
    email: 'resetgoogle@example.com',
    sub: 'google-reset-sub',
    iat: Math.floor(Date.now() / 1000),
    ...overrides
  };
}

describe('identity reset and account deletion re-auth', () => {
  const originalFetch = globalThis.fetch;
  const originalClientId = config.googleClientId;
  const originalClientSecret = config.googleClientSecret;

  before(async () => {
    await connectTestDb();
    config.googleClientId = 'test-client';
    config.googleClientSecret = 'test-secret';
    app = makeApp();
  });

  after(async () => {
    globalThis.fetch = originalFetch;
    config.googleClientId = originalClientId;
    config.googleClientSecret = originalClientSecret;
    await closeTestDb();
  });

  test('reset requires a password for password accounts and rejects confirmUsername', async () => {
    const reg = await signup(app, `resetauth${uniq()}`);
    const built = buildReset(reg.user.id);

    const confirmOnly = await resetRequest(reg.token, {
      confirmUsername: reg.user.username,
      ...built.payload
    });
    assert.equal(confirmOnly.status, 401);
    assert.equal((await Device.countDocuments({ userId: reg.user.id })), 0);

    const wrong = await resetRequest(reg.token, { password: 'not-the-one', ...built.payload });
    assert.equal(wrong.status, 401);
    assert.equal((await Device.countDocuments({ userId: reg.user.id })), 0);

    const storedBefore = await User.findById(reg.user.id).lean();
    assert.equal(storedBefore.identity, undefined);

    const ok = await resetRequest(reg.token, { password: 'Password-1234', ...built.payload });
    assert.equal(ok.status, 200);
    assert.equal(typeof ok.body.token, 'string');
    assert.equal(ok.body.identity.masterFingerprint, built.identityResult.identity.masterFingerprint);
    assert.equal(ok.body.device.deviceId, built.payload.device.deviceId);
    assert.equal(ok.body.device.status, 'certified');
    assert.equal(ok.body.deviceList.epoch, 1);
    assert.equal(Object.keys(ok.body.identity).length, 8);
    assert.equal(ok.body.password, undefined);

    const stored = await User.findById(reg.user.id).lean();
    assert.equal(stored.identity.masterFingerprint, built.identityResult.identity.masterFingerprint);
    assert.equal(stored.activeKey.fingerprint, fingerprintSpki(built.messageSpki));
    assert.equal(stored.deviceList.epoch, 1);

    const me = await request(app).get('/api/auth/me').set(auth(ok.body.token));
    assert.equal(me.status, 200);
    assert.equal(me.body.user.hasKey, true);
  });

  test('reset revokes every device, deletes verifications, bumps tokenVersion and returns a fresh token', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`resetcasc${uniq()}`);
    const other = await signup(app, `resetpeer${uniq()}`);
    const unrelated = await signup(app, `resetother${uniq()}`);

    const second = makeDevice(userId, identityResult, 'Second');
    await Device.create({ ...second.device });
    const pending = makeDevice(userId, identityResult, 'Pending');
    await Device.create({
      ...pending.device,
      status: 'pending',
      certifiedEpoch: undefined,
      certificate: undefined,
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000)
    });
    assert.equal(await Device.countDocuments({ userId }), 3);

    await Pairing.create({
      userId,
      pairId: crypto.randomBytes(16).toString('hex'),
      newDeviceId: pending.device.deviceId,
      approverDeviceId: approver.device.deviceId,
      approverEphPub: 'unused',
      nonce: 'unused',
      expiresAt: new Date(Date.now() + 10 * 60 * 1000)
    });

    const verification = (from, to, deviceId) => ({
      userId: from,
      peerId: to,
      peerMasterFingerprint: 'a'.repeat(64),
      signerDeviceId: deviceId,
      deviceEpoch: 1,
      signature: 'sig'
    });
    await Verification.create([
      verification(userId, other.user.id, approver.device.deviceId),
      verification(other.user.id, userId, approver.device.deviceId),
      verification(other.user.id, unrelated.user.id, approver.device.deviceId)
    ]);

    const before = await User.findById(userId).lean();
    const built = buildReset(userId);

    const res = await resetRequest(reg.token, { password: 'Password-1234', ...built.payload });
    assert.equal(res.status, 200);
    assert.equal(res.body.deviceList.epoch, 1);
    assert.equal(res.body.identity.masterFingerprint, built.identityResult.identity.masterFingerprint);

    const stored = await User.findById(userId).lean();
    assert.equal(stored.tokenVersion, (before.tokenVersion || 0) + 1);
    assert.equal(stored.identity.masterFingerprint, built.identityResult.identity.masterFingerprint);
    assert.equal(stored.deviceList.epoch, 1);
    assert.equal(stored.deviceList.statement.devices.length, 1);
    assert.equal(stored.activeKey.fingerprint, fingerprintSpki(built.messageSpki));

    const devices = await Device.find({ userId }).lean();
    assert.equal(devices.filter((d) => d.status === 'revoked').length, 3);
    assert.equal(devices.filter((d) => d.status === 'certified').length, 1);
    const created = devices.find((d) => d.deviceId === built.payload.device.deviceId);
    assert.equal(created.certifiedEpoch, 1);
    const kept = devices.find((d) => d.deviceId === second.device.deviceId);
    assert.equal(kept.certificate, second.device.certificate, 'revoked rows keep their certificate');

    assert.equal(await Pairing.countDocuments({ userId }), 0);
    assert.equal(await Verification.countDocuments({ $or: [{ userId }, { peerId: userId }] }), 0);
    assert.equal(
      await Verification.countDocuments({ userId: other.user.id, peerId: unrelated.user.id }),
      1,
      'an unrelated verification is untouched'
    );

    const oldToken = await request(app).get('/api/auth/me').set(auth(reg.token));
    assert.equal(oldToken.status, 401);
    const freshToken = await request(app).get('/api/auth/me').set(auth(res.body.token));
    assert.equal(freshToken.status, 200);
    assert.equal(freshToken.body.user.hasKey, true);
  });

  test('reset rejects reusing a revoked device key', async () => {
    const { reg, userId, approver } = await bootstrapUser(`resetreuse${uniq()}`);

    const first = buildReset(userId);
    const done = await resetRequest(reg.token, { password: 'Password-1234', ...first.payload });
    assert.equal(done.status, 200);

    const revoked = await Device.findOne({ userId, deviceId: approver.device.deviceId }).lean();
    assert.equal(revoked.status, 'revoked');

    // A fresh identity and deviceId over the now-revoked key pair: every signature
    // verifies, so only the fresh-key rule can stop it.
    const reuse = buildReset(userId, {
      messageSpki: approver.device.messageSpki,
      signSpki: approver.device.signSpki
    });
    const res = await resetRequest(done.body.token, { password: 'Password-1234', ...reuse.payload });
    assert.equal(res.status, 409);
    assert.match(res.body.error, /new/i);

    const stored = await User.findById(userId).lean();
    assert.equal(stored.identity.masterFingerprint, first.identityResult.identity.masterFingerprint);
    assert.equal(await Device.countDocuments({ userId, deviceId: reuse.payload.device.deviceId }), 0);
  });

  test('reset rejects reusing the legacy activeKey', async () => {
    const reg = await signup(app, `resetlegacy${uniq()}`);
    const legacySpki = spki(genRsa().publicKey);
    await User.updateOne(
      { _id: reg.user.id },
      { $set: { activeKey: { spki: legacySpki, fingerprint: fingerprintSpki(legacySpki) } } }
    );

    // Legacy account: no identity and no Device rows, so only the activeKey
    // mirror can reveal that the key is known.
    const built = buildReset(reg.user.id, { messageSpki: legacySpki });
    const res = await resetRequest(reg.token, { password: 'Password-1234', ...built.payload });
    assert.equal(res.status, 409);
    assert.match(res.body.error, /new/i);

    const stored = await User.findById(reg.user.id).lean();
    assert.equal(stored.identity, undefined);
    assert.equal(stored.activeKey.fingerprint, fingerprintSpki(legacySpki));
    assert.equal(await Device.countDocuments({ userId: reg.user.id }), 0);
  });

  test('a Google account cannot reset with confirmUsername alone and needs a fresh nonce', async () => {
    const googleId = `google-${uniq()}`;
    const user = await User.create({ username: `guser${uniq()}`, googleId, email: `${uniq()}@example.com` });
    const token = signToken(user._id, 0);
    const built = buildReset(String(user._id));

    const confirmOnly = await resetRequest(token, { confirmUsername: user.username, ...built.payload });
    assert.equal(confirmOnly.status, 401);
    assert.equal(await Device.countDocuments({ userId: user._id }), 0);

    const challenge = await request(app).post('/api/identity/reauth-challenge').set(auth(token));
    assert.equal(challenge.status, 201);
    const nonce = challenge.body.nonce;

    const stale = googleProfile({ sub: googleId, nonce, iat: Math.floor(Date.now() / 1000) - 600 });
    mockGoogle(stale);
    const staleRes = await resetRequest(token, { googleCredential: 'stale', ...built.payload });
    assert.equal(staleRes.status, 401);
    assert.equal((await User.findById(user._id).lean()).identity, undefined);

    mockGoogle(googleProfile({ sub: googleId, nonce }));
    const ok = await resetRequest(token, { googleCredential: 'fresh', ...built.payload });
    assert.equal(ok.status, 200);
    assert.equal((await User.findById(user._id).lean()).identity.masterFingerprint, built.identityResult.identity.masterFingerprint);

    // The same server nonce is single-use, even with a valid fresh credential.
    const versionAfter = (await User.findById(user._id).lean()).tokenVersion;
    mockGoogle(googleProfile({ sub: googleId, nonce }));
    const replay = await resetRequest(ok.body.token, { googleCredential: 'fresh', ...built.payload });
    assert.equal(replay.status, 401);
    assert.equal((await User.findById(user._id).lean()).tokenVersion, versionAfter);
  });

  test('account deletion requires password or a fresh Google credential', async () => {
    const passwordUser = await signup(app, `delpw${uniq()}`);

    const confirmOnly = await deleteRequest(passwordUser.token, {
      confirmUsername: passwordUser.user.username
    });
    assert.equal(confirmOnly.status, 401);
    assert.ok(await User.findById(passwordUser.user.id));

    const wrong = await deleteRequest(passwordUser.token, { password: 'not-the-one' });
    assert.equal(wrong.status, 401);
    assert.ok(await User.findById(passwordUser.user.id));

    const deleted = await deleteRequest(passwordUser.token, { password: 'Password-1234' });
    assert.equal(deleted.status, 200);
    assert.equal(await User.findById(passwordUser.user.id), null);

    const googleId = `google-del-${uniq()}`;
    const googleUser = await User.create({
      username: `gdel${uniq()}`,
      googleId,
      email: `${uniq()}@example.com`
    });
    const gToken = signToken(googleUser._id, 0);

    const gConfirmOnly = await deleteRequest(gToken, { confirmUsername: googleUser.username });
    assert.equal(gConfirmOnly.status, 401);
    assert.ok(await User.findById(googleUser._id));

    const challenge = await request(app).post('/api/identity/reauth-challenge').set(auth(gToken));
    assert.equal(challenge.status, 201);
    const nonce = challenge.body.nonce;

    mockGoogle(googleProfile({ sub: 'some-other-google-account', nonce }));
    const wrongAccount = await deleteRequest(gToken, { googleCredential: 'other' });
    assert.equal(wrongAccount.status, 401);
    assert.ok(await User.findById(googleUser._id));

    mockGoogle(googleProfile({ sub: googleId, nonce }));
    const gDeleted = await deleteRequest(gToken, { googleCredential: 'fresh' });
    assert.equal(gDeleted.status, 200);
    assert.equal(await User.findById(googleUser._id), null);
  });
});
