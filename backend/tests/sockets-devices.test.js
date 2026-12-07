import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { Server } from 'socket.io';
import { io as ioc } from 'socket.io-client';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import initSockets from '../sockets/index.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { makeIdentity, makeDevice, makeDeviceList, signRequest, signSocket } from './deviceFixtures.js';
import { storeStatement } from '../utils/deviceLists.js';
import { canon } from '../utils/canonical.js';

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (token) => ({ Authorization: `Bearer ${token}` });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function genEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function spki(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

function ecdsaSign(privateKey, canonical) {
  return crypto
    .sign('sha256', Buffer.from(canonical, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64');
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, resolve));
  return server.address().port;
}

function closeServer(server, io) {
  return new Promise((resolve) => {
    io.close(() => server.close(resolve));
  });
}

async function startServer(t, app = makeApp()) {
  const server = http.createServer(app);
  const io = new Server(server, { cors: { origin: '*' } });
  app.set('io', io);
  initSockets(io);
  const port = await listen(server);
  t.after(() => closeServer(server, io).catch(() => {}));
  return { app, io, port };
}

function connectClient(t, port, handshake) {
  const client = ioc(`http://127.0.0.1:${port}`, { auth: handshake });
  t.after(() => client.close());
  return client;
}

function once(client, event, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), timeoutMs);
    client.once(event, (value) => {
      clearTimeout(timer);
      resolve(value);
    });
  });
}

function waitConnect(client) {
  return new Promise((resolve, reject) => {
    client.once('connect', resolve);
    client.once('connect_error', reject);
  });
}

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

async function bootstrapUser(app, username) {
  const reg = await signup(app, username);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const approver = makeDevice(userId, identityResult, 'Approver');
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
  if (res.status !== 201) {
    throw new Error(`bootstrap ${username} failed: ${res.status} ${res.body?.error}`);
  }
  return { reg, userId, identityResult, approver };
}

async function seedPending(userId, identityResult, name = 'New device') {
  const target = makeDevice(userId, identityResult, name);
  const certificate = target.device.certificate;
  await Device.create({
    ...target.device,
    status: 'pending',
    certifiedEpoch: undefined,
    certificate: undefined,
    expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000)
  });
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
    }
  };
}

// Runs the full pair/join/certify flow so the pairing record survives for the
// socket bundle exchange (it is deleted only by the signed ack or expiry).
async function pairAndCertify(app, { reg, userId, identityResult, approver }) {
  const target = await seedPending(userId, identityResult);
  const deviceId = target.device.deviceId;

  const pairBody = JSON.stringify({ approverEphPub: spki(genEc().publicKey) });
  const start = await request(app)
    .post(`/api/devices/${deviceId}/pair`)
    .set(auth(reg.token))
    .set(signRequest(approver, 'POST', `/api/devices/${deviceId}/pair`, pairBody))
    .set('content-type', 'application/json')
    .send(pairBody);
  assert.equal(start.status, 201);
  const pairId = start.body.pairId;

  const joinBody = JSON.stringify({ pairId, newDeviceEphPub: spki(genEc().publicKey) });
  const join = await request(app)
    .post(`/api/devices/${deviceId}/pair/join`)
    .set(auth(reg.token))
    .set(signRequest(target, 'POST', `/api/devices/${deviceId}/pair/join`, joinBody))
    .set('content-type', 'application/json')
    .send(joinBody);
  assert.equal(join.status, 200);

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

  return { target, pairId };
}

describe('socket device handshake and bundle relay', () => {
  before(async () => {
    await connectTestDb();
  });
  after(closeTestDb);

  test('a pre-identity account can still connect with a JWT only and gets no device room', async (t) => {
    const app = makeApp();
    const { io, port } = await startServer(t, app);

    const reg = await signup(app, `legacy${uniq()}`);
    const identityResult = makeIdentity(reg.user.id);
    const pending = makeDevice(reg.user.id, identityResult, 'Legacy pending');
    const registered = await request(app)
      .post('/api/devices')
      .set(auth(reg.token))
      .send({
        name: 'Legacy pending',
        messageSpki: pending.device.messageSpki,
        signSpki: pending.device.signSpki
      });
    assert.equal(registered.status, 201);
    const deviceId = registered.body.device.deviceId;

    const client = connectClient(t, port, { token: reg.token });
    await waitConnect(client);

    const userEvent = once(client, 'user:ping');
    io.to(`user:${reg.user.id}`).emit('user:ping', 'user-room');
    assert.equal(await userEvent, 'user-room');

    const deviceEvents = [];
    client.on('device:ping', (event) => deviceEvents.push(event));
    io.to(`device:${deviceId}`).emit('device:ping', 'device-room');
    await sleep(300);
    assert.equal(deviceEvents.length, 0, 'a pre-identity socket joins no device room');

    const sockets = await io.in(`user:${reg.user.id}`).fetchSockets();
    assert.equal(sockets.length, 1);
    assert.equal(sockets[0].data.deviceId, undefined);
    assert.ok(!sockets[0].rooms.has(`device:${deviceId}`));
  });

  test('an identity account must sign the handshake and joins user + device rooms', async (t) => {
    const app = makeApp();
    const { io, port } = await startServer(t, app);
    const boot = await bootstrapUser(app, `ident${uniq()}`);
    const approverId = boot.approver.device.deviceId;

    const unsigned = connectClient(t, port, { token: boot.reg.token });
    const unsignedError = await once(unsigned, 'connect_error');
    assert.ok(unsignedError, 'a JWT alone must be rejected once identity exists');
    unsigned.close();

    const signed = signSocket(boot.approver, boot.reg.token);
    const forged = connectClient(t, port, {
      token: boot.reg.token,
      ...signed,
      nonce: `${signed.nonce}tampered`
    });
    assert.ok(await once(forged, 'connect_error'), 'a bad handshake signature must be rejected');
    forged.close();

    const client = connectClient(t, port, { token: boot.reg.token, ...signSocket(boot.approver, boot.reg.token) });
    await waitConnect(client);

    const userEvent = once(client, 'user:ping');
    io.to(`user:${boot.userId}`).emit('user:ping', 'user-room');
    assert.equal(await userEvent, 'user-room');

    const deviceEvent = once(client, 'device:ping');
    io.to(`device:${approverId}`).emit('device:ping', 'device-room');
    assert.equal(await deviceEvent, 'device-room');

    const sockets = await io.in(`user:${boot.userId}`).fetchSockets();
    const thisSocket = sockets.find((s) => s.id === client.id);
    assert.ok(thisSocket);
    assert.equal(thisSocket.data.deviceId, approverId);
    assert.ok(thisSocket.rooms.has(`user:${boot.userId}`));
    assert.ok(thisSocket.rooms.has(`device:${approverId}`));

    // A pending device proves possession and joins only its device room, so it
    // receives no user broadcasts or message events.
    const target = await seedPending(boot.userId, boot.identityResult);
    const pendingClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(target, boot.reg.token)
    });
    await waitConnect(pendingClient);

    const pendingDeviceEvent = once(pendingClient, 'device:ping');
    io.to(`device:${target.device.deviceId}`).emit('device:ping', 'device-room');
    assert.equal(await pendingDeviceEvent, 'device-room');

    const pendingUserEvents = [];
    pendingClient.on('user:ping', (event) => pendingUserEvents.push(event));
    io.to(`user:${boot.userId}`).emit('user:ping', 'user-room');
    await sleep(300);
    assert.equal(pendingUserEvents.length, 0, 'a pending device gets no user broadcasts');
    pendingClient.close();

    // A revoked device is rejected before it joins any room.
    await Device.updateOne(
      { userId: boot.userId, deviceId: target.device.deviceId },
      { $set: { status: 'revoked' }, $unset: { expiresAt: 1 } }
    );
    const revokedClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(target, boot.reg.token)
    });
    assert.ok(await once(revokedClient, 'connect_error'), 'a revoked device must be rejected');
  });

  test('a stolen JWT cannot join another device room', async (t) => {
    const app = makeApp();
    const { io, port } = await startServer(t, app);
    const victim = await bootstrapUser(app, `victim${uniq()}`);
    const attacker = await bootstrapUser(app, `attacker${uniq()}`);

    // The victim's JWT plus the victim's deviceId, signed by a different key.
    const victimId = victim.approver.device.deviceId;
    const attackerDevice = makeDevice(victim.userId, victim.identityResult, 'Attacker key');
    const wrongKey = signSocket(attackerDevice, victim.reg.token);
    const clientA = connectClient(t, port, {
      token: victim.reg.token,
      ...wrongKey,
      deviceId: victimId
    });
    assert.ok(await once(clientA, 'connect_error'), 'a signature from another key must fail');

    // The attacker's identity JWT plus the victim's deviceId and the victim's signature.
    const clientB = connectClient(t, port, {
      token: attacker.reg.token,
      ...signSocket(victim.approver, attacker.reg.token)
    });
    assert.ok(await once(clientB, 'connect_error'), 'the device must belong to the JWT user');

    // The attacker's own signed socket must never hear the victim's device room.
    const clientC = connectClient(t, port, {
      token: attacker.reg.token,
      ...signSocket(attacker.approver, attacker.reg.token)
    });
    await waitConnect(clientC);
    const heard = [];
    clientC.on('device:ping', (event) => heard.push(event));
    io.to(`device:${victimId}`).emit('device:ping', 'secret');
    await sleep(300);
    assert.equal(heard.length, 0);

    const deviceSockets = await io.in(`device:${victimId}`).fetchSockets();
    assert.equal(deviceSockets.length, 0, 'no socket joined the victim device room');
  });

  test('device:keys is relayed only for the live pairing and a valid ack deletes it', async (t) => {
    const app = makeApp();
    const { io, port } = await startServer(t, app);
    const boot = await bootstrapUser(app, `keys${uniq()}`);
    const { target, pairId } = await pairAndCertify(app, boot);
    const approverId = boot.approver.device.deviceId;
    const targetId = target.device.deviceId;

    const approverClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(boot.approver, boot.reg.token)
    });
    const targetClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(target, boot.reg.token)
    });
    await Promise.all([waitConnect(approverClient), waitConnect(targetClient)]);

    // An unrelated certified device of the same user is not the named approver.
    const other = makeDevice(boot.userId, boot.identityResult, 'Other certified');
    other.device.certifiedEpoch = 2;
    await Device.create({ ...other.device });
    const otherClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(other, boot.reg.token)
    });
    await waitConnect(otherClient);

    const heard = [];
    targetClient.on('device:keys', (event) => heard.push(event));

    const bundle = { iv: crypto.randomBytes(12).toString('base64'), ct: crypto.randomBytes(24).toString('base64') };
    approverClient.emit('device:keys', { pairId, toDeviceId: targetId, bundle, signature: 'approver-sig' });
    const relayed = await once(targetClient, 'device:keys');
    assert.ok(relayed, 'the certified new device receives the bundle');
    assert.equal(relayed.pairId, pairId);
    assert.equal(relayed.fromDeviceId, approverId);
    assert.deepEqual(relayed.bundle, bundle);

    otherClient.emit('device:keys', { pairId, toDeviceId: targetId, bundle, signature: 'other-sig' });
    approverClient.emit('device:keys', { pairId, toDeviceId: approverId, bundle, signature: 'wrong-target' });
    await sleep(400);
    assert.equal(heard.length, 1, 'only the live pairing approver may relay to its new device');

    const approverHeard = [];
    approverClient.on('device:keys-ack', (event) => approverHeard.push(event));

    // A bad ack signature must neither delete the pairing nor notify the approver.
    targetClient.emit('device:keys-ack', {
      pairId,
      toDeviceId: approverId,
      signature: crypto.randomBytes(64).toString('base64')
    });
    await sleep(300);
    assert.ok(await Pairing.findOne({ pairId }), 'a bad ack leaves the pairing alive');
    assert.equal(approverHeard.length, 0);

    const ackSignature = ecdsaSign(
      target.keys.signPrivate,
      canon('cipher-keyack-v1', pairId, targetId)
    );
    const acked = once(approverClient, 'device:keys-ack');
    targetClient.emit('device:keys-ack', { pairId, toDeviceId: approverId, signature: ackSignature });
    const event = await acked;
    assert.ok(event, 'the approver is notified of the ack');
    assert.equal(event.pairId, pairId);
    assert.equal(event.fromDeviceId, targetId);
    assert.equal(await Pairing.findOne({ pairId }), null);

    // Replaying the same ack is a no-op.
    targetClient.emit('device:keys-ack', { pairId, toDeviceId: approverId, signature: ackSignature });
    await sleep(300);
    assert.equal(approverHeard.length, 1);
  });

  test('device:keys and device:keys-ack are limited to 30 per minute per user', async (t) => {
    const app = makeApp();
    const { port } = await startServer(t, app);
    const boot = await bootstrapUser(app, `limit${uniq()}`);
    const { target, pairId } = await pairAndCertify(app, boot);
    const approverId = boot.approver.device.deviceId;
    const targetId = target.device.deviceId;

    const approverClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(boot.approver, boot.reg.token)
    });
    const targetClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(target, boot.reg.token)
    });
    await Promise.all([waitConnect(approverClient), waitConnect(targetClient)]);

    const heard = [];
    targetClient.on('device:keys', (event) => heard.push(event));
    const bundle = { iv: 'iv', ct: 'ct' };
    for (let i = 0; i < 35; i += 1) {
      approverClient.emit('device:keys', { pairId, toDeviceId: targetId, bundle, signature: `sig-${i}` });
    }

    const start = Date.now();
    let last = -1;
    while (last !== heard.length && Date.now() - start < 5000) {
      last = heard.length;
      await sleep(200);
    }

    assert.ok(heard.length > 0, 'events inside the limit are still relayed');
    assert.ok(heard.length <= 30, `expected at most 30 relays, got ${heard.length}`);
    assert.equal(heard[0].fromDeviceId, approverId);
  });

  test('revoking a device disconnects its sockets', async (t) => {
    const app = makeApp();
    const { io, port } = await startServer(t, app);
    const boot = await bootstrapUser(app, `revo${uniq()}`);

    const second = makeDevice(boot.userId, boot.identityResult, 'Second');
    const secondEntry = { device: { ...second.device, certifiedEpoch: 2 } };
    await Device.create({ ...second.device, certifiedEpoch: 2, certifiedBy: boot.approver.device.deviceId });
    const secondList = makeDeviceList(boot.userId, boot.identityResult, [boot.approver, secondEntry], 2);
    await storeStatement(boot.userId, secondList.statement, secondList.signature);

    const approverClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(boot.approver, boot.reg.token)
    });
    const secondClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(second, boot.reg.token)
    });
    await Promise.all([waitConnect(approverClient), waitConnect(secondClient)]);

    const socketViews = await io.in(`user:${boot.userId}`).fetchSockets();
    assert.ok(socketViews.some((s) => s.data.deviceId === boot.approver.device.deviceId));
    assert.ok(socketViews.some((s) => s.data.deviceId === second.device.deviceId));

    const revokeList = makeDeviceList(
      boot.userId,
      boot.identityResult,
      [boot.approver, { device: { ...secondEntry.device, status: 'revoked' } }],
      3
    );
    const body = JSON.stringify({ deviceList: revokeList.statement, statementSignature: revokeList.signature });
    const path = `/api/devices/${second.device.deviceId}`;
    const disconnected = once(secondClient, 'disconnect');
    const revoke = await request(app)
      .delete(path)
      .set(auth(boot.reg.token))
      .set(signRequest(boot.approver, 'DELETE', path, body))
      .set('content-type', 'application/json')
      .send(body);

    assert.equal(revoke.status, 200);
    assert.ok(await disconnected, 'the revoked device is disconnected');
    await sleep(200);
    assert.equal(approverClient.connected, true, 'the approver stays connected');

    const remaining = await io.in(`device:${second.device.deviceId}`).fetchSockets();
    assert.equal(remaining.length, 0);
  });

  test('logout, password change and identity reset disconnect a pending device socket', async (t) => {
    const app = makeApp();
    const { port } = await startServer(t, app);
    const boot = await bootstrapUser(app, `lifecycle${uniq()}`);
    const target = await seedPending(boot.userId, boot.identityResult, 'Pending lifecycle');

    const connectPending = async (token) => {
      const client = connectClient(t, port, { token, ...signSocket(target, token) });
      await waitConnect(client);
      return client;
    };

    // Logout: the pending device is only in its device room.
    let token = boot.reg.token;
    let client = await connectPending(token);
    let disconnected = once(client, 'disconnect');
    const out = await request(app).post('/api/auth/logout').set(auth(token));
    assert.equal(out.status, 200);
    assert.ok(await disconnected, 'logout disconnects a pending device socket');
    client.close();

    const login = await request(app)
      .post('/api/auth/login')
      .send({ username: boot.reg.user.username, password: 'Password-1234' });
    assert.equal(login.status, 200);
    token = login.body.token;

    // Password change rotates the token and disconnects again.
    client = await connectPending(token);
    disconnected = once(client, 'disconnect');
    const changed = await request(app)
      .put('/api/auth/password')
      .set(auth(token))
      .send({ currentPassword: 'Password-1234', newPassword: 'New-Password-1234' });
    assert.equal(changed.status, 200);
    assert.ok(await disconnected, 'password change disconnects a pending device socket');
    client.close();
    token = changed.body.token;

    // Identity reset revokes every device and disconnects every socket.
    client = await connectPending(token);
    disconnected = once(client, 'disconnect');
    const nextIdentity = makeIdentity(boot.userId);
    const nextDevice = makeDevice(boot.userId, nextIdentity, 'Reset device');
    const nextList = makeDeviceList(boot.userId, nextIdentity, [nextDevice], 1);
    const reset = await request(app)
      .post('/api/identity/reset')
      .set(auth(token))
      .send({
        password: 'New-Password-1234',
        identity: publicIdentityPayload(nextIdentity.identity),
        device: {
          deviceId: nextDevice.device.deviceId,
          name: 'Reset device',
          messageSpki: nextDevice.device.messageSpki,
          signSpki: nextDevice.device.signSpki,
          certificate: nextDevice.device.certificate
        },
        deviceList: nextList.statement,
        statementSignature: nextList.signature
      });
    assert.equal(reset.status, 200);
    assert.ok(await disconnected, 'identity reset disconnects a pending device socket');
  });

  test('pairing start and join wake the other device without exposing secrets', async (t) => {
    const app = makeApp();
    const { port } = await startServer(t, app);
    const boot = await bootstrapUser(app, `pairsignal${uniq()}`);
    const target = await seedPending(boot.userId, boot.identityResult, 'Signal target');

    const approverClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(boot.approver, boot.reg.token)
    });
    const pendingClient = connectClient(t, port, {
      token: boot.reg.token,
      ...signSocket(target, boot.reg.token)
    });
    await Promise.all([waitConnect(approverClient), waitConnect(pendingClient)]);

    const pairBody = JSON.stringify({ approverEphPub: spki(genEc().publicKey) });
    const pairPath = `/api/devices/${target.device.deviceId}/pair`;
    const startSignal = once(pendingClient, 'device:pair');
    const start = await request(app)
      .post(pairPath)
      .set(auth(boot.reg.token))
      .set(signRequest(boot.approver, 'POST', pairPath, pairBody))
      .set('content-type', 'application/json')
      .send(pairBody);
    assert.equal(start.status, 201);

    // Exactly the pairId crosses the socket; ephemeral keys stay behind the fetch.
    assert.deepEqual(await startSignal, { pairId: start.body.pairId });

    const joinBody = JSON.stringify({ pairId: start.body.pairId, newDeviceEphPub: spki(genEc().publicKey) });
    const joinPath = `/api/devices/${target.device.deviceId}/pair/join`;
    const joinSignal = once(approverClient, 'device:pair-joined');
    const join = await request(app)
      .post(joinPath)
      .set(auth(boot.reg.token))
      .set(signRequest(target, 'POST', joinPath, joinBody))
      .set('content-type', 'application/json')
      .send(joinBody);
    assert.equal(join.status, 200);
    assert.deepEqual(await joinSignal, { pairId: start.body.pairId });
  });
});
