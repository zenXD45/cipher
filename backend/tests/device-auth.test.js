import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { signToken } from '../utils/token.js';
import { makeIdentity, makeDevice, signRequest } from './deviceFixtures.js';
import { requireDeviceSignature, requireDeviceSignatureIfIdentity } from '../middleware/deviceAuth.js';

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (token) => ({ Authorization: `Bearer ${token}` });

let app;

// A minimal app exercising the middleware in isolation. Task 6 wires the real
// pair/join routes; here the middleware is mounted on local routes.
function signedTestApp(user, deviceResult) {
  const app = express();
  app.use(
    express.json({
      type: ['application/json'],
      verify: (req, _res, buf) => {
        req.rawBody = buf;
      }
    })
  );
  const fakeAuth = (req, _res, next) => {
    req.userId = String(user._id);
    req.user = user;
    next();
  };
  app.post('/api/devices/:id/pair', fakeAuth, requireDeviceSignature({ allow: ['certified'] }), (req, res) =>
    res.json({ ok: true, device: req.device?.deviceId })
  );
  app.post(
    '/api/devices/:id/pair/join',
    fakeAuth,
    requireDeviceSignature({ allow: ['pending'], mustMatchParam: 'id' }),
    (_req, res) => res.json({ ok: true })
  );
  app.get('/api/thread', fakeAuth, requireDeviceSignatureIfIdentity(), (_req, res) => res.json({ ok: true }));
  return app;
}

async function seedDevice({ status = 'certified', withIdentity = false } = {}) {
  const user = await User.create({ username: `dev${uniq()}`, passwordHash: 'irrelevant' });
  const userId = String(user._id);
  const identityResult = makeIdentity(userId);
  const deviceResult = makeDevice(userId, identityResult);
  deviceResult.device.status = status;
  if (status === 'pending') deviceResult.device.expiresAt = new Date(Date.now() + 3600_000);
  await Device.create({ ...deviceResult.device });
  if (withIdentity) {
    const { userId: _userId, ...identity } = identityResult.identity;
    await User.updateOne({ _id: user._id }, { $set: { identity } });
  }
  const fresh = await User.findById(user._id).lean();
  return { user: fresh, deviceResult, token: signToken(user._id, 0) };
}

describe('device-signed requests', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  describe('middleware', () => {
    test('accepts a valid signature and rejects a tampered body', async () => {
      const { user, deviceResult } = await seedDevice({ status: 'certified' });
      const app = signedTestApp(user, deviceResult);
      const deviceId = deviceResult.device.deviceId;
      const body = JSON.stringify({});

      const headers = signRequest(deviceResult, 'POST', `/api/devices/${deviceId}/pair`, body);
      const ok = await request(app)
        .post(`/api/devices/${deviceId}/pair`)
        .set(headers)
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(ok.status, 200);
      assert.equal(ok.body.device, deviceId);

      const tampered = await request(app)
        .post(`/api/devices/${deviceId}/pair`)
        .set(headers)
        .set('content-type', 'application/json')
        .send(JSON.stringify({ evil: true }));
      assert.equal(tampered.status, 403);
    });

    test('a pending device cannot call a certified-only route', async () => {
      const { user, deviceResult } = await seedDevice({ status: 'pending' });
      const app = signedTestApp(user, deviceResult);
      const deviceId = deviceResult.device.deviceId;
      const body = JSON.stringify({});
      const headers = signRequest(deviceResult, 'POST', `/api/devices/${deviceId}/pair`, body);
      const res = await request(app)
        .post(`/api/devices/${deviceId}/pair`)
        .set(headers)
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(res.status, 403);
    });

    test('a revoked device cannot call a certified-only route', async () => {
      const { user, deviceResult } = await seedDevice({ status: 'revoked' });
      const app = signedTestApp(user, deviceResult);
      const deviceId = deviceResult.device.deviceId;
      const body = JSON.stringify({});
      const headers = signRequest(deviceResult, 'POST', `/api/devices/${deviceId}/pair`, body);
      const res = await request(app)
        .post(`/api/devices/${deviceId}/pair`)
        .set(headers)
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(res.status, 403);
    });

    test('a stale timestamp is rejected', async () => {
      const { user, deviceResult } = await seedDevice({ status: 'certified' });
      const app = signedTestApp(user, deviceResult);
      const deviceId = deviceResult.device.deviceId;
      const body = JSON.stringify({});
      const headers = signRequest(deviceResult, 'POST', `/api/devices/${deviceId}/pair`, body);
      const stale = { ...headers, 'X-Cipher-Timestamp': String(Math.floor(Date.now() / 1000) - 600) };
      const res = await request(app)
        .post(`/api/devices/${deviceId}/pair`)
        .set(stale)
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(res.status, 401);
    });

    test('missing signature headers are rejected', async () => {
      const { user } = await seedDevice({ status: 'certified' });
      const app = signedTestApp(user, null);
      const res = await request(app)
        .post('/api/devices/whatever/pair')
        .set('content-type', 'application/json')
        .send('{}');
      assert.equal(res.status, 401);
    });

    test('pair/join accepts a pending device only for its own id', async () => {
      const { user, deviceResult } = await seedDevice({ status: 'pending' });
      const app = signedTestApp(user, deviceResult);
      const deviceId = deviceResult.device.deviceId;
      const body = JSON.stringify({});

      const headers = signRequest(deviceResult, 'POST', `/api/devices/${deviceId}/pair/join`, body);
      const ok = await request(app)
        .post(`/api/devices/${deviceId}/pair/join`)
        .set(headers)
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(ok.status, 200);

      const otherId = crypto.randomBytes(16).toString('hex');
      const forged = signRequest(deviceResult, 'POST', `/api/devices/${otherId}/pair/join`, body);
      const denied = await request(app)
        .post(`/api/devices/${otherId}/pair/join`)
        .set(forged)
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(denied.status, 403);
    });

    test('requireDeviceSignatureIfIdentity passes without identity and enforces with it', async () => {
      const noId = await seedDevice({ status: 'certified', withIdentity: false });
      const plain = await request(signedTestApp(noId.user, noId.deviceResult)).get('/api/thread');
      assert.equal(plain.status, 200);

      const withId = await seedDevice({ status: 'certified', withIdentity: true });
      const denied = await request(signedTestApp(withId.user, withId.deviceResult)).get('/api/thread');
      assert.equal(denied.status, 401);

      const deviceId = withId.deviceResult.device.deviceId;
      const headers = signRequest(withId.deviceResult, 'GET', '/api/thread', '');
      const ok = await request(signedTestApp(withId.user, withId.deviceResult)).get('/api/thread').set(headers);
      assert.equal(ok.status, 200);
    });
  });

  describe('rename', () => {
    test('a pending or certified device renames only itself; a stolen JWT cannot', async () => {
      const reg = await signup(app, `rename${uniq()}`);
      const userId = reg.user.id;
      const identityResult = makeIdentity(userId);

      const pending = makeDevice(userId, identityResult, 'Pending');
      pending.device.status = 'pending';
      pending.device.expiresAt = new Date(Date.now() + 3600_000);
      await Device.create({ ...pending.device });

      const certified = makeDevice(userId, identityResult, 'Certified');
      certified.device.status = 'certified';
      await Device.create({ ...certified.device });

      // a pending device renames itself
      const pBody = JSON.stringify({ name: 'Pending Renamed' });
      const pRes = await request(app)
        .patch(`/api/devices/${pending.device.deviceId}`)
        .set(auth(reg.token))
        .set(signRequest(pending, 'PATCH', `/api/devices/${pending.device.deviceId}`, pBody))
        .set('content-type', 'application/json')
        .send(pBody);
      assert.equal(pRes.status, 200);
      assert.equal(pRes.body.device.name, 'Pending Renamed');

      // a certified device renames itself
      const cBody = JSON.stringify({ name: 'Certified Renamed' });
      const cRes = await request(app)
        .patch(`/api/devices/${certified.device.deviceId}`)
        .set(auth(reg.token))
        .set(signRequest(certified, 'PATCH', `/api/devices/${certified.device.deviceId}`, cBody))
        .set('content-type', 'application/json')
        .send(cBody);
      assert.equal(cRes.status, 200);
      assert.equal(cRes.body.device.name, 'Certified Renamed');

      // a certified device cannot rename another device (mustMatchParam)
      const hijackBody = JSON.stringify({ name: 'Hijacked' });
      const hijack = await request(app)
        .patch(`/api/devices/${pending.device.deviceId}`)
        .set(auth(reg.token))
        .set(signRequest(certified, 'PATCH', `/api/devices/${pending.device.deviceId}`, hijackBody))
        .set('content-type', 'application/json')
        .send(hijackBody);
      assert.equal(hijack.status, 403);

      // a bare JWT (no device signature) cannot rename
      const bare = await request(app)
        .patch(`/api/devices/${certified.device.deviceId}`)
        .set(auth(reg.token))
        .set('content-type', 'application/json')
        .send(JSON.stringify({ name: 'Bare' }));
      assert.equal(bare.status, 401);

      // a different user's JWT + device cannot rename this user's device
      const other = await signup(app, `other${uniq()}`);
      const otherDev = makeDevice(other.user.id, makeIdentity(other.user.id), 'Other');
      otherDev.device.status = 'certified';
      await Device.create({ ...otherDev.device });

      const stolenBody = JSON.stringify({ name: 'Stolen' });
      const stolen = await request(app)
        .patch(`/api/devices/${certified.device.deviceId}`)
        .set(auth(other.token))
        .set(signRequest(otherDev, 'PATCH', `/api/devices/${certified.device.deviceId}`, stolenBody))
        .set('content-type', 'application/json')
        .send(stolenBody);
      assert.equal(stolen.status, 403);
    });

    test('a bad name is rejected', async () => {
      const reg = await signup(app, `badname${uniq()}`);
      const userId = reg.user.id;
      const dev = makeDevice(userId, makeIdentity(userId), 'Dev');
      dev.device.status = 'certified';
      await Device.create({ ...dev.device });

      const body = JSON.stringify({ name: '   ' });
      const res = await request(app)
        .patch(`/api/devices/${dev.device.deviceId}`)
        .set(auth(reg.token))
        .set(signRequest(dev, 'PATCH', `/api/devices/${dev.device.deviceId}`, body))
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(res.status, 400);
    });
  });

  describe('rename rate limit', () => {
    test('limits renames per user', async () => {
      const rateApp = makeApp({ testRatelimit: true });
      const reg = await signup(rateApp, `rate${uniq()}`);
      const userId = reg.user.id;
      const dev = makeDevice(userId, makeIdentity(userId), 'Dev');
      dev.device.status = 'certified';
      await Device.create({ ...dev.device });

      const path = `/api/devices/${dev.device.deviceId}`;
      for (let i = 0; i < 2; i++) {
        const body = JSON.stringify({ name: `name${i}` });
        const res = await request(rateApp)
          .patch(path)
          .set(auth(reg.token))
          .set(signRequest(dev, 'PATCH', path, body))
          .set('content-type', 'application/json')
          .send(body);
        assert.equal(res.status, 200);
      }
      const body = JSON.stringify({ name: 'blocked' });
      const blocked = await request(rateApp)
        .patch(path)
        .set(auth(reg.token))
        .set(signRequest(dev, 'PATCH', path, body))
        .set('content-type', 'application/json')
        .send(body);
      assert.equal(blocked.status, 429);
    });
  });
});
