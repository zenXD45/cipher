import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Challenge } from '../models/Challenge.js';
import { signToken } from '../utils/token.js';
import { canon } from '../utils/canonical.js';
import { fingerprintSpki, deviceListCanonical } from '../utils/deviceCrypto.js';
import { makeIdentity } from './deviceFixtures.js';

const OAEP = crypto.constants.RSA_PKCS1_OAEP_PADDING;

let app;

function genEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function genRsa() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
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

function auth(token) {
  return { Authorization: `Bearer ${token}` };
}

// Build a full bootstrap request (identity + device #1 + epoch-1 list) for the
// given device keys, plus the identity result for later assertions.
function buildBootstrap(userId, { messageSpki, signSpki, name = 'Primary', deviceId }) {
  const identityResult = makeIdentity(userId);
  const id = deviceId || crypto.randomBytes(16).toString('hex');
  const certificate = signEc(
    identityResult.keys.selfSigning.privateKey,
    canon('cipher-device-v1', userId, id, messageSpki, signSpki)
  );
  const statement = {
    v: 1,
    userId,
    epoch: 1,
    masterFingerprint: identityResult.identity.masterFingerprint,
    devices: [
      {
        deviceId: id,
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
    payload: {
      identity: publicIdentityPayload(identityResult.identity),
      device: { deviceId: id, name, messageSpki, signSpki, certificate },
      deviceList: statement,
      statementSignature
    }
  };
}

describe('devices and identity bootstrap', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  describe('registration', () => {
    test('signup returns a bootstrap token only before identity exists', async () => {
      const reg = await signup(app, 'fresh1');
      assert.match(reg.bootstrapToken, /^[A-Za-z0-9_-]{43}$/);

      const login = await request(app)
        .post('/api/auth/login')
        .send({ username: 'fresh1', password: 'Password-1234' });
      assert.equal(login.status, 200);
      assert.match(login.body.bootstrapToken, /^[A-Za-z0-9_-]{43}$/);
    });

    test('registers a pending device and lists it', async () => {
      const reg = await signup(app, 'reguser');
      const messageSpki = spki(genRsa().publicKey);
      const signSpki = spki(genEc().publicKey);

      const res = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'Laptop', messageSpki, signSpki });
      assert.equal(res.status, 201);
      assert.match(res.body.device.deviceId, /^[0-9a-f]{32}$/);
      assert.equal(res.body.device.status, 'pending');
      assert.equal(res.body.device.name, 'Laptop');

      const list = await request(app).get('/api/devices').set(auth(reg.token));
      assert.equal(list.status, 200);
      assert.equal(list.body.devices.length, 1);
      assert.equal(list.body.devices[0].deviceId, res.body.device.deviceId);
      assert.equal(list.body.deviceList, null);
      assert.equal(list.headers['cache-control'], 'no-store');
    });

    test('rejects a wrong key type', async () => {
      const reg = await signup(app, 'badkeys');
      const ecSpki = spki(genEc().publicKey);
      const res = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'X', messageSpki: ecSpki, signSpki: ecSpki });
      assert.equal(res.status, 400);
    });

    test('normalizes the name and rejects an empty one', async () => {
      const reg = await signup(app, 'nameuser');
      const good = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'A\u200bB', messageSpki: spki(genRsa().publicKey), signSpki: spki(genEc().publicKey) });
      assert.equal(good.status, 201);
      assert.equal(good.body.device.name, 'AB');

      const empty = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: '   ', messageSpki: spki(genRsa().publicKey), signSpki: spki(genEc().publicKey) });
      assert.equal(empty.status, 400);

      const emoji = '🐶'.repeat(30);
      const clamped = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: emoji, messageSpki: spki(genRsa().publicKey), signSpki: spki(genEc().publicKey) });
      assert.equal(clamped.status, 201);
      assert.equal(clamped.body.device.name, '🐶'.repeat(20));
      assert.ok(clamped.body.device.name.length <= 40);
      assert.equal(/[\ud800-\udbff]$/.test(clamped.body.device.name), false);
    });

    test('re-registration of the same pair updates lastSeen, a conflicting fingerprint is 409', async () => {
      const reg = await signup(app, 'rereg');
      const messageSpki = spki(genRsa().publicKey);
      const signSpki = spki(genEc().publicKey);

      const first = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'One', messageSpki, signSpki });
      assert.equal(first.status, 201);

      const again = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'Renamed', messageSpki, signSpki });
      assert.equal(again.status, 200);
      assert.equal(again.body.device.deviceId, first.body.device.deviceId);
      assert.equal(again.body.device.name, 'One'); // re-registration does not rename

      const conflict = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'Other', messageSpki, signSpki: spki(genEc().publicKey) });
      assert.equal(conflict.status, 409);
    });

    test('enforces the pending device cap', async () => {
      const reg = await signup(app, 'capuser');
      for (let i = 0; i < 3; i++) {
        const res = await request(app)
          .post('/api/devices')
          .set(auth(reg.token))
          .send({ name: `d${i}`, messageSpki: spki(genRsa().publicKey), signSpki: spki(genEc().publicKey) });
        assert.equal(res.status, 201);
      }
      const fourth = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'd4', messageSpki: spki(genRsa().publicKey), signSpki: spki(genEc().publicKey) });
      assert.equal(fourth.status, 429);
    });

    test('a revoked pair cannot re-register', async () => {
      const reg = await signup(app, 'revokedpair');
      const messageSpki = spki(genRsa().publicKey);
      const signSpki = spki(genEc().publicKey);
      await Device.create({
        userId: reg.user.id,
        deviceId: crypto.randomBytes(16).toString('hex'),
        name: 'Old',
        messageSpki,
        messageFingerprint: fingerprintSpki(messageSpki),
        signSpki,
        signFingerprint: fingerprintSpki(signSpki),
        status: 'revoked'
      });
      const res = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'New', messageSpki, signSpki });
      assert.equal(res.status, 409);
    });
  });

  describe('legacy bootstrap (challenge)', () => {
    async function legacyUser(username) {
      const rsaKeys = genRsa();
      const activeSpki = spki(rsaKeys.publicKey);
      const user = await User.create({
        username,
        passwordHash: 'irrelevant',
        activeKey: { spki: activeSpki, fingerprint: fingerprintSpki(activeSpki) }
      });
      return { user, rsaKeys, activeSpki, token: signToken(user._id, 0) };
    }

    test('proves possession of the activeKey private key', async () => {
      const { user, rsaKeys, activeSpki, token } = await legacyUser('legacy1');
      const userId = String(user._id);

      const challengeRes = await request(app)
        .post('/api/identity/challenge')
        .set(auth(token));
      assert.equal(challengeRes.status, 201);
      assert.match(challengeRes.body.challengeId, /^[0-9a-f]{24}$/);

      const plaintext = crypto.privateDecrypt(
        { key: rsaKeys.privateKey, padding: OAEP, oaepHash: 'sha256' },
        Buffer.from(challengeRes.body.ciphertext, 'base64')
      );
      assert.equal(plaintext.length, 32);

      const signKeys = genEc();
      const built = buildBootstrap(userId, {
        messageSpki: activeSpki,
        signSpki: spki(signKeys.publicKey)
      });

      const res = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(token))
        .send({
          challengeId: challengeRes.body.challengeId,
          challenge: plaintext.toString('base64url'),
          ...built.payload
        });
      assert.equal(res.status, 201);
      assert.equal(res.body.identity.masterFingerprint, built.identityResult.identity.masterFingerprint);
      assert.equal(res.body.device.status, 'certified');
      assert.equal(res.body.deviceList.epoch, 1);

      const stored = await User.findById(user._id).lean();
      assert.equal(stored.identity.masterFingerprint, built.identityResult.identity.masterFingerprint);
      assert.equal(stored.activeKey.fingerprint, fingerprintSpki(activeSpki));
      assert.equal(stored.deviceList.epoch, 1);
    });

    test('a wrong plaintext fails without consuming the challenge', async () => {
      const { user, activeSpki, token } = await legacyUser('legacy2');
      const userId = String(user._id);

      const challengeRes = await request(app)
        .post('/api/identity/challenge')
        .set(auth(token));

      const signKeys = genEc();
      const built = buildBootstrap(userId, {
        messageSpki: activeSpki,
        signSpki: spki(signKeys.publicKey)
      });

      const res = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(token))
        .send({
          challengeId: challengeRes.body.challengeId,
          challenge: crypto.randomBytes(32).toString('base64url'),
          ...built.payload
        });
      assert.equal(res.status, 400);

      const challenge = await Challenge.findById(challengeRes.body.challengeId).lean();
      assert.equal(challenge.usedAt, null);
    });

    test('challenge is 400 with no legacy key and 409 once identity exists', async () => {
      const reg = await signup(app, 'noactive');
      const none = await request(app).post('/api/identity/challenge').set(auth(reg.token));
      assert.equal(none.status, 400);

      const signKeys = genEc();
      const built = buildBootstrap(reg.user.id, {
        messageSpki: spki(genRsa().publicKey),
        signSpki: spki(signKeys.publicKey)
      });
      const boot = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({ bootstrapToken: reg.bootstrapToken, ...built.payload });
      assert.equal(boot.status, 201);

      const again = await request(app).post('/api/identity/challenge').set(auth(reg.token));
      assert.equal(again.status, 409);
    });
  });

  describe('bootstrap token (new signup)', () => {
    test('bootstraps device #1 with the login-issued token', async () => {
      const reg = await signup(app, 'newboot');
      const userId = reg.user.id;
      const signKeys = genEc();
      const built = buildBootstrap(userId, {
        messageSpki: spki(genRsa().publicKey),
        signSpki: spki(signKeys.publicKey)
      });

      const res = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({ bootstrapToken: reg.bootstrapToken, ...built.payload });
      assert.equal(res.status, 201);
      assert.equal(res.body.device.status, 'certified');

      const list = await request(app).get('/api/devices').set(auth(reg.token));
      assert.equal(list.body.devices.length, 1);
      assert.equal(list.body.devices[0].status, 'certified');
      assert.equal(list.body.deviceList.epoch, 1);

      const login = await request(app)
        .post('/api/auth/login')
        .send({ username: 'newboot', password: 'Password-1234' });
      assert.equal(login.status, 200);
      assert.equal(login.body.bootstrapToken, undefined);
    });

    test('certifies the registered pending device', async () => {
      const reg = await signup(app, 'transition');
      const messageSpki = spki(genRsa().publicKey);
      const signSpki = spki(genEc().publicKey);
      const regRes = await request(app)
        .post('/api/devices')
        .set(auth(reg.token))
        .send({ name: 'Primary', messageSpki, signSpki });
      assert.equal(regRes.status, 201);
      const deviceId = regRes.body.device.deviceId;

      const built = buildBootstrap(reg.user.id, { messageSpki, signSpki, deviceId });
      const res = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({ bootstrapToken: reg.bootstrapToken, ...built.payload });
      assert.equal(res.status, 201);
      assert.equal(res.body.device.deviceId, deviceId);

      const list = await request(app).get('/api/devices').set(auth(reg.token));
      assert.equal(list.body.devices.length, 1); // no orphan pending device
      assert.equal(list.body.devices[0].deviceId, deviceId);
      assert.equal(list.body.devices[0].status, 'certified');
    });

    test('an invalid token is rejected', async () => {
      const reg = await signup(app, 'badtoken');
      const signKeys = genEc();
      const built = buildBootstrap(reg.user.id, {
        messageSpki: spki(genRsa().publicKey),
        signSpki: spki(signKeys.publicKey)
      });
      const res = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({ bootstrapToken: crypto.randomBytes(32).toString('base64url'), ...built.payload });
      assert.equal(res.status, 400);
    });

    test('rejects private or extra identity fields', async () => {
      const reg = await signup(app, 'privatefield');
      const signKeys = genEc();
      const built = buildBootstrap(reg.user.id, {
        messageSpki: spki(genRsa().publicKey),
        signSpki: spki(signKeys.publicKey)
      });
      const res = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({
          bootstrapToken: reg.bootstrapToken,
          identity: { ...built.payload.identity, masterPrivateKey: 'leak' },
          device: built.payload.device,
          deviceList: built.payload.deviceList,
          statementSignature: built.payload.statementSignature
        });
      assert.equal(res.status, 400);
      assert.match(res.body.error, /masterPrivateKey/);
    });
  });

  describe('idempotency and conflicts', () => {
    test('an identical retry is 200 and a different identity is 409', async () => {
      const reg = await signup(app, 'idem');
      const userId = reg.user.id;
      const signKeys = genEc();
      const built = buildBootstrap(userId, {
        messageSpki: spki(genRsa().publicKey),
        signSpki: spki(signKeys.publicKey)
      });

      const first = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({ bootstrapToken: reg.bootstrapToken, ...built.payload });
      assert.equal(first.status, 201);

      const retry = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({ bootstrapToken: 'no-longer-checked', ...built.payload });
      assert.equal(retry.status, 200);
      assert.equal(retry.body.identity.masterFingerprint, built.identityResult.identity.masterFingerprint);

      const other = buildBootstrap(userId, {
        messageSpki: spki(genRsa().publicKey),
        signSpki: spki(genEc().publicKey)
      });
      const conflict = await request(app)
        .post('/api/identity/bootstrap')
        .set(auth(reg.token))
        .send({ ...other.payload });
      assert.equal(conflict.status, 409);
    });
  });

  describe('re-auth challenge', () => {
    test('issues a nonce for a Google account and rejects a password account', async () => {
      const googleUser = await User.create({ username: 'googler', googleId: 'g-123' });
      const gToken = signToken(googleUser._id, 0);
      const ok = await request(app).post('/api/identity/reauth-challenge').set(auth(gToken));
      assert.equal(ok.status, 201);
      assert.match(ok.body.nonce, /^[A-Za-z0-9_-]{43}$/);
      assert.ok(ok.body.expiresAt);

      const reg = await signup(app, 'passwordacct');
      const denied = await request(app).post('/api/identity/reauth-challenge').set(auth(reg.token));
      assert.equal(denied.status, 400);
    });
  });

  test('PUT /api/auth/keys returns 410', async () => {
    const reg = await signup(app, 'gone');
    const res = await request(app)
      .put('/api/auth/keys')
      .set(auth(reg.token))
      .send({ spki: spki(genRsa().publicKey) });
    assert.equal(res.status, 410);
  });
});
