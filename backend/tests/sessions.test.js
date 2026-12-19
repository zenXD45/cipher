import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import request from 'supertest';
import { Server } from 'socket.io';
import { io as ioc } from 'socket.io-client';
import { connectTestDb, closeTestDb, makeApp, signup, login } from './helpers.js';
import initSockets from '../sockets/index.js';
import { Session } from '../models/Session.js';
import { Device } from '../models/Device.js';
import { verifyToken } from '../utils/token.js';
import { makeIdentity, makeDevice, makeDeviceList, signRequest } from './deviceFixtures.js';
import { storeStatement } from '../utils/deviceLists.js';

const PASSWORD = 'Password-1234';
const auth = (token) => ({ Authorization: `Bearer ${token}` });

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, resolve));
  return server.address().port;
}

async function bootstrapUser(app, username) {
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

describe('per-device sessions', () => {
  before(async () => {
    await connectTestDb();
  });
  after(closeTestDb);

  test('logout revokes only the current session', async () => {
    const app = makeApp();
    const alice = await signup(app, 'sessionuser');
    const other = await login(app, 'sessionuser', PASSWORD);

    const out = await request(app).post('/api/auth/logout').set(auth(alice.token));
    assert.equal(out.status, 200);

    const stale = await request(app).get('/api/auth/me').set(auth(alice.token));
    assert.equal(stale.status, 401);
    const alive = await request(app).get('/api/auth/me').set(auth(other.token));
    assert.equal(alive.status, 200);

    const rows = await Session.find({ userId: alice.user.id }).lean();
    assert.equal(rows.length, 2);
    assert.equal(rows.filter((row) => row.revokedAt).length, 1);
  });

  test('logout disconnects only sockets from that session', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    try {
      const alice = await signup(app, 'sessionsock');
      const other = await login(app, 'sessionsock', PASSWORD);
      const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
      const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: other.token } });
      await Promise.all([
        new Promise((resolve) => clientA.on('connect', resolve)),
        new Promise((resolve) => clientB.on('connect', resolve))
      ]);
      const closedA = new Promise((resolve) => clientA.on('disconnect', resolve));

      const out = await request(app).post('/api/auth/logout').set(auth(alice.token));
      assert.equal(out.status, 200);
      await closedA;
      await new Promise((resolve) => setTimeout(resolve, 150));
      assert.equal(clientB.connected, true);

      clientA.close();
      clientB.close();
    } finally {
      await new Promise((resolve) => io.close(resolve));
      await new Promise((resolve) => server.close(resolve));
    }
  });

  test('registering a device binds the current session to it', async () => {
    const app = makeApp();
    const reg = await signup(app, 'bindsession');
    const identityResult = makeIdentity(reg.user.id);
    const device = makeDevice(reg.user.id, identityResult, 'Laptop');
    const body = {
      name: 'Laptop',
      messageSpki: device.device.messageSpki,
      signSpki: device.device.signSpki
    };

    const created = await request(app).post('/api/devices').set(auth(reg.token)).send(body);
    assert.equal(created.status, 201);
    const sid = verifyToken(reg.token).sid;
    let row = await Session.findOne({ sid }).lean();
    assert.equal(row.deviceId, created.body.device.deviceId);

    const again = await login(app, 'bindsession', PASSWORD);
    const repeated = await request(app).post('/api/devices').set(auth(again.token)).send(body);
    assert.equal(repeated.status, 200);
    row = await Session.findOne({ sid: verifyToken(again.token).sid }).lean();
    assert.equal(row.deviceId, created.body.device.deviceId);
  });

  test('revoking a device revokes its bound sessions and keeps other sessions', async () => {
    const app = makeApp();
    const { reg, userId, identityResult, approver } = await bootstrapUser(app, 'revokesession');

    const second = makeDevice(userId, identityResult, 'Second');
    await Device.create({ ...second.device });
    const { statement, signature } = makeDeviceList(userId, identityResult, [approver, second], 2);
    await storeStatement(userId, statement, signature);

    const boundLogin = await login(app, reg.user.username, PASSWORD);
    const freeLogin = await login(app, reg.user.username, PASSWORD);
    await Session.updateOne(
      { sid: verifyToken(boundLogin.token).sid },
      { $set: { deviceId: second.device.deviceId } }
    );

    const revokedEntry = {
      device: {
        deviceId: second.device.deviceId,
        messageFingerprint: second.device.messageFingerprint,
        signFingerprint: second.device.signFingerprint,
        status: 'revoked',
        certifiedEpoch: second.device.certifiedEpoch
      }
    };
    const next = makeDeviceList(userId, identityResult, [approver, revokedEntry], 3);
    const body = { deviceList: next.statement, statementSignature: next.signature };
    const raw = JSON.stringify(body);
    const out = await request(app)
      .delete(`/api/devices/${second.device.deviceId}`)
      .set(auth(reg.token))
      .set(signRequest(approver, 'DELETE', `/api/devices/${second.device.deviceId}`, raw))
      .set('content-type', 'application/json')
      .send(raw);
    assert.equal(out.status, 200);

    const boundMe = await request(app).get('/api/auth/me').set(auth(boundLogin.token));
    assert.equal(boundMe.status, 401);
    const freeMe = await request(app).get('/api/auth/me').set(auth(freeLogin.token));
    assert.equal(freeMe.status, 200);
    const primaryMe = await request(app).get('/api/auth/me').set(auth(reg.token));
    assert.equal(primaryMe.status, 200);
  });
});
