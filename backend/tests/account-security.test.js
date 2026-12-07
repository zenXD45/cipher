import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import request from 'supertest';
import { Server } from 'socket.io';
import { io as ioc } from 'socket.io-client';
import {
  connectTestDb,
  closeTestDb,
  makeApp,
  signup,
  sealedOverload,
  createInvite,
  connectPair
} from './helpers.js';
import initSockets from '../sockets/index.js';
import { User } from '../models/User.js';
import { Message } from '../models/Message.js';
import { Invite } from '../models/Invite.js';
import { Connection } from '../models/Connection.js';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { Challenge } from '../models/Challenge.js';
import { Verification } from '../models/Verification.js';
import { makeIdentity, makeDevice, makeDeviceList } from './deviceFixtures.js';
import { connectionPair } from '../utils/access.js';

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (user) => ({ Authorization: `Bearer ${user.token}` });

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

async function bootstrapUser(app, username) {
  const reg = await signup(app, username);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const approver = makeDevice(userId, identityResult, 'Primary');
  const { statement, signature } = makeDeviceList(userId, identityResult, [approver], 1);
  const res = await request(app)
    .post('/api/identity/bootstrap')
    .set(auth(reg))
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

async function listen(server) {
  await new Promise((resolve) => server.listen(0, resolve));
  return server.address().port;
}

describe('account security', () => {
  before(async () => {
    await connectTestDb();
  });
  after(closeTestDb);

  test('logout revokes the previous token', async () => {
    const app = makeApp();
    const alice = await signup(app, 'logoutuser');

    const out = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${alice.token}`);
    assert.equal(out.status, 200);
    assert.deepEqual(out.body, { ok: true });

    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${alice.token}`);
    assert.equal(me.status, 401);
  });

  test('password change rotates the token and replaces the password', async () => {
    const app = makeApp();
    const alice = await signup(app, 'pwuser');

    const short = await request(app)
      .put('/api/auth/password')
      .set('Authorization', `Bearer ${alice.token}`)
      .send({ currentPassword: 'Password-1234', newPassword: 'short' });
    assert.equal(short.status, 400);

    const wrong = await request(app)
      .put('/api/auth/password')
      .set('Authorization', `Bearer ${alice.token}`)
      .send({ currentPassword: 'not-the-one', newPassword: 'New-Password-1234' });
    assert.equal(wrong.status, 401);

    const changed = await request(app)
      .put('/api/auth/password')
      .set('Authorization', `Bearer ${alice.token}`)
      .send({ currentPassword: 'Password-1234', newPassword: 'New-Password-1234' });
    assert.equal(changed.status, 200);
    assert.equal(typeof changed.body.token, 'string');

    const meNew = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${changed.body.token}`);
    assert.equal(meNew.status, 200);
    assert.equal(meNew.body.user.username, 'pwuser');

    const meOld = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${alice.token}`);
    assert.equal(meOld.status, 401);

    const goodLogin = await request(app)
      .post('/api/auth/login')
      .send({ username: 'pwuser', password: 'New-Password-1234' });
    assert.equal(goodLogin.status, 200);

    const badLogin = await request(app)
      .post('/api/auth/login')
      .send({ username: 'pwuser', password: 'Password-1234' });
    assert.equal(badLogin.status, 401);
  });

  test('socket handshake rejects a revoked token', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'sockrevoke');
    const out = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${alice.token}`);
    assert.equal(out.status, 200);

    const client = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const error = await new Promise((r) => client.on('connect_error', r));
    assert.equal(error.message, 'Session expired');
    client.close();
    await new Promise((r) => io.close(r));
    await new Promise((r) => server.close(r));
  });

  test('logout disconnects the live socket', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'socklogout');
    const client = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    await new Promise((r) => client.on('connect', r));
    const closed = new Promise((r) => client.on('disconnect', r));

    const out = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${alice.token}`);
    assert.equal(out.status, 200);
    await closed;

    client.close();
    await new Promise((r) => io.close(r));
    await new Promise((r) => server.close(r));
  });

  test('password change disconnects the live socket', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'sockpwchange');
    const client = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    await new Promise((r) => client.on('connect', r));
    const closed = new Promise((r) => client.on('disconnect', r));

    const changed = await request(app)
      .put('/api/auth/password')
      .set('Authorization', `Bearer ${alice.token}`)
      .send({ currentPassword: 'Password-1234', newPassword: 'New-Password-1234' });
    assert.equal(changed.status, 200);
    await closed;

    client.close();
    await new Promise((r) => io.close(r));
    await new Promise((r) => server.close(r));
  });

  test('delete account removes the user and their messages', async () => {
    const app = makeApp();
    const alice = await signup(app, 'deletea');
    const bob = await signup(app, 'deleteb');

    const payload = () => ({ forSender: sealedOverload(), forRecipient: sealedOverload() });
    await Message.create({ senderId: alice.user.id, recipientId: bob.user.id, payload: payload() });
    await Message.create({ senderId: bob.user.id, recipientId: alice.user.id, payload: payload() });

    await createInvite(app, alice);
    await Connection.create(connectionPair(alice.user.id, bob.user.id));

    const wrong = await request(app)
      .delete('/api/account')
      .set('Authorization', `Bearer ${alice.token}`)
      .send({ password: 'not-the-one' });
    assert.equal(wrong.status, 401);
    assert.ok(await User.findById(alice.user.id));

    const deleted = await request(app)
      .delete('/api/account')
      .set('Authorization', `Bearer ${alice.token}`)
      .send({ password: 'Password-1234' });
    assert.equal(deleted.status, 200);
    assert.deepEqual(deleted.body, { ok: true });

    assert.equal(await User.findById(alice.user.id), null);

    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${alice.token}`);
    assert.equal(me.status, 401);

    const related = await Message.countDocuments({
      $or: [{ senderId: alice.user.id }, { recipientId: alice.user.id }]
    });
    assert.equal(related, 0);

    assert.equal(await Invite.countDocuments({ creatorId: alice.user.id }), 0);
    assert.equal(
      await Connection.countDocuments({ $or: [{ a: alice.user.id }, { b: alice.user.id }] }),
      0
    );
    assert.ok(await User.findById(bob.user.id));
  });

  test('profile exposes identity and the signed list but never pending devices', async () => {
    const app = makeApp();
    const { reg, userId, identityResult, approver } = await bootstrapUser(app, `profid${uniq()}`);

    const pending = makeDevice(userId, identityResult, 'Pending phone');
    pending.device.status = 'pending';
    pending.device.expiresAt = new Date(Date.now() + 60_000);
    await Device.create(pending.device);

    const viewer = await signup(app, `profpeer${uniq()}`);
    await connectPair(app, reg, viewer);

    const res = await request(app).get(`/api/users/${userId}`).set(auth(viewer));
    assert.equal(res.status, 200);
    assert.equal(res.body.user.identity.masterSpki, identityResult.identity.masterSpki);
    assert.equal(
      res.body.user.identity.masterFingerprint,
      identityResult.identity.masterFingerprint
    );
    assert.equal(res.body.user.deviceList.epoch, 1);
    assert.deepEqual(
      res.body.user.deviceList.statement.devices.map((device) => device.deviceId),
      [approver.device.deviceId]
    );
    assert.equal(res.body.user.devices.length, 1);
    assert.equal(res.body.user.devices[0].deviceId, approver.device.deviceId);
    assert.equal(res.body.user.devices[0].messageSpki, approver.device.messageSpki);
    assert.equal(res.body.user.devices[0].status, 'certified');
    assert.equal(
      res.body.user.devices.some((device) => device.deviceId === pending.device.deviceId),
      false
    );

    const wire = JSON.stringify(res.body.user);
    assert.equal(wire.includes(pending.device.deviceId), false);
    assert.equal(wire.includes('Pending phone'), false);
    assert.equal(res.body.user.hasKey, true);
  });

  test('hasKey stays true after activeKey is cleared on an identity account', async () => {
    const app = makeApp();
    const { reg, userId } = await bootstrapUser(app, `hasid${uniq()}`);

    await User.updateOne({ _id: userId }, { $unset: { activeKey: 1 } });

    const res = await request(app).get(`/api/users/${userId}`).set(auth(reg));
    assert.equal(res.status, 200);
    assert.equal(res.body.user.hasKey, true);
    assert.equal(res.body.user.publicKey, null);
    assert.ok(res.body.user.identity);
  });

  test('deleting an account removes devices, pairings, challenges and verifications in both directions', async () => {
    const app = makeApp();
    const alice = await signup(app, `delcas-a${uniq()}`);
    const bob = await signup(app, `delcas-b${uniq()}`);
    const hex = () => crypto.randomBytes(32).toString('hex');

    await Device.create({
      userId: alice.user.id,
      deviceId: crypto.randomBytes(16).toString('hex'),
      name: 'Pending',
      messageSpki: 'pending-message-spki',
      messageFingerprint: hex(),
      signSpki: 'pending-sign-spki',
      signFingerprint: hex(),
      status: 'pending',
      expiresAt: new Date(Date.now() + 60_000)
    });
    await Pairing.create({
      userId: alice.user.id,
      pairId: crypto.randomBytes(16).toString('hex'),
      newDeviceId: crypto.randomBytes(16).toString('hex'),
      approverDeviceId: crypto.randomBytes(16).toString('hex'),
      approverEphPub: 'approver-eph',
      nonce: 'pairing-nonce',
      expiresAt: new Date(Date.now() + 60_000)
    });
    await Challenge.create({
      userId: alice.user.id,
      purpose: 'bootstrap-key',
      nonceHash: 'challenge-hash',
      expiresAt: new Date(Date.now() + 60_000)
    });
    await Verification.create({
      userId: alice.user.id,
      peerId: bob.user.id,
      peerMasterFingerprint: hex(),
      signerDeviceId: crypto.randomBytes(16).toString('hex'),
      deviceEpoch: 1,
      signature: 'outgoing-verification'
    });
    await Verification.create({
      userId: bob.user.id,
      peerId: alice.user.id,
      peerMasterFingerprint: hex(),
      signerDeviceId: crypto.randomBytes(16).toString('hex'),
      deviceEpoch: 1,
      signature: 'incoming-verification'
    });

    const deleted = await request(app)
      .delete('/api/account')
      .set(auth(alice))
      .send({ password: 'Password-1234' });
    assert.equal(deleted.status, 200);

    assert.equal(await Device.countDocuments({ userId: alice.user.id }), 0);
    assert.equal(await Pairing.countDocuments({ userId: alice.user.id }), 0);
    assert.equal(await Challenge.countDocuments({ userId: alice.user.id }), 0);
    assert.equal(
      await Verification.countDocuments({
        $or: [{ userId: alice.user.id }, { peerId: alice.user.id }]
      }),
      0
    );
    assert.ok(await User.exists({ _id: bob.user.id }));
  });

  test('account profile updates carry identity and the signed list to peers', async () => {
    const app = makeApp();
    const { reg, identityResult } = await bootstrapUser(app, `profemit${uniq()}`);
    const peer = await signup(app, `profemitpeer${uniq()}`);
    await connectPair(app, reg, peer);

    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const client = ioc(`http://127.0.0.1:${port}`, { auth: { token: peer.token } });
    await new Promise((resolve) => client.on('connect', resolve));

    try {
      const heard = new Promise((resolve) => client.once('profile:update', resolve));
      const res = await request(app)
        .patch('/api/account')
        .set(auth(reg))
        .send({ avatar: 'https://example.org/profile-id.png' });
      assert.equal(res.status, 200);

      const event = await Promise.race([
        heard,
        new Promise((resolve) => setTimeout(() => resolve(null), 2000))
      ]);
      assert.ok(event, 'connected peer should receive the profile update');
      assert.equal(event.identity.masterFingerprint, identityResult.identity.masterFingerprint);
      assert.equal(event.deviceList.epoch, 1);
      assert.equal(event.publicKey, null);
    } finally {
      client.close();
      await new Promise((resolve) => io.close(resolve));
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
