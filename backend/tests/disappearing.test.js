import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Server } from 'socket.io';
import { io as ioc } from 'socket.io-client';
import request from 'supertest';
import {
  connectTestDb,
  closeTestDb,
  makeApp,
  signup,
  attachKey,
  fakeSpki,
  sealedOverload,
  spkiFingerprint,
  randBytes,
  connectPair
} from './helpers.js';
import initSockets from '../sockets/index.js';
import { Message } from '../models/Message.js';

let app;

const auth = (user) => ({ Authorization: `Bearer ${user.token}` });
const validNonce = () => randBytes(16).toString('base64');

async function keyedPair(who = 'alice', whom = 'bob') {
  const a = await signup(app, who);
  const b = await signup(app, whom);
  const keyA = fakeSpki();
  const keyB = fakeSpki();
  await attachKey(app, a.token, keyA);
  await attachKey(app, b.token, keyB);
  return { a, b, fpA: spkiFingerprint(keyA), fpB: spkiFingerprint(keyB) };
}

async function connectedPair(who = 'alice', whom = 'bob') {
  const pair = await keyedPair(who, whom);
  await connectPair(app, pair.a, pair.b);
  return pair;
}

function sendMsg(from, to, keyId) {
  return request(app)
    .post(`/api/messages/${to.user.id}`)
    .set(auth(from))
    .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), keyId, nonce: validNonce() });
}

function setDisappearing(user, peerId, seconds) {
  return request(app)
    .put(`/api/conversations/${peerId}/disappearing`)
    .set(auth(user))
    .send({ seconds });
}

function thread(user, peerId) {
  return request(app).get(`/api/messages/${peerId}`).set(auth(user));
}

function deleteMessage(user, id) {
  return request(app).delete(`/api/messages/${id}`).set(auth(user));
}

async function startSocketServer() {
  const socketApp = makeApp();
  const server = http.createServer(socketApp);
  const io = new Server(server, { cors: { origin: '*' } });
  socketApp.set('io', io);
  initSockets(io);
  await new Promise((resolve) => server.listen(0, resolve));
  return {
    app: socketApp,
    port: server.address().port,
    async close() {
      await new Promise((resolve) => io.close(resolve));
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

function connect(port, token) {
  const client = ioc(`http://127.0.0.1:${port}`, { auth: { token } });
  return new Promise((resolve, reject) => {
    client.once('connect', () => resolve(client));
    client.once('connect_error', reject);
  });
}

describe('disappearing messages and delete for both', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('thread settings default off and PUT validates duration and access', async () => {
    const { a, b, fpB } = await connectedPair('disp01a', 'disp01b');
    const stranger = await signup(app, 'disp01c');
    const none = await signup(app, 'disp01d');
    await attachKey(app, stranger.token, fakeSpki());
    await attachKey(app, none.token, fakeSpki());

    const initial = await thread(a, b.user.id);
    assert.equal(initial.status, 200);
    assert.deepEqual(initial.body.settings, { disappearAfter: 0 });

    for (const seconds of [undefined, 1, -60, 3601, '3600', 1.5]) {
      const res = await setDisappearing(a, b.user.id, seconds);
      assert.equal(res.status, 400, `rejects ${JSON.stringify(seconds)}`);
    }

    const notConnected = await setDisappearing(a, none.user.id, 3600);
    assert.equal(notConnected.status, 403);

    const ok = await setDisappearing(a, b.user.id, 3600);
    assert.equal(ok.status, 200);
    assert.equal(ok.body.disappearAfter, 3600);

    const bobView = await thread(b, a.user.id);
    assert.deepEqual(bobView.body.settings, { disappearAfter: 3600 });
    const aliceView = await thread(a, b.user.id);
    assert.deepEqual(aliceView.body.settings, { disappearAfter: 3600 });

    // Bob sees alice's message then blocks her; setting a timer is refused.
    const sent = await sendMsg(a, b, fpB);
    assert.equal(sent.status, 201);
    await request(app).post(`/api/users/${a.user.id}/block`).set(auth(b));
    const blocked = await setDisappearing(b, a.user.id, 0);
    assert.equal(blocked.status, 403);
  });

  test('new messages inherit the setting and off stops stamping expiry', async () => {
    const { a, b, fpB } = await connectedPair('disp02a', 'disp02b');
    await setDisappearing(b, a.user.id, 3600);
    const before = Date.now();
    const on = await sendMsg(a, b, fpB);
    assert.equal(on.status, 201);
    const expiresAt = new Date(on.body.message.expiresAt).getTime();
    assert.ok(expiresAt >= before + 3600 * 1000 - 1000, 'expires about an hour from now');
    assert.ok(expiresAt <= Date.now() + 3600 * 1000 + 1000);

    const listed = await thread(a, b.user.id);
    assert.ok(listed.body.messages[0].expiresAt);

    await setDisappearing(a, b.user.id, 0);
    const off = await sendMsg(a, b, fpB);
    assert.equal(off.status, 201);
    assert.equal(off.body.message.expiresAt, null);
  });

  test('expired messages are hidden from thread, conversations and unread', async () => {
    const { a, b, fpB } = await connectedPair('disp03a', 'disp03b');
    const first = await sendMsg(a, b, fpB);
    const second = await sendMsg(a, b, fpB);
    assert.equal(first.status, 201);
    assert.equal(second.status, 201);

    await Message.updateOne(
      { _id: first.body.message.id },
      { $set: { expiresAt: new Date(Date.now() - 1000) } }
    );

    const threadRes = await thread(b, a.user.id);
    assert.equal(threadRes.status, 200);
    assert.deepEqual(
      threadRes.body.messages.map((m) => m.id),
      [second.body.message.id]
    );

    const conversations = await request(app).get('/api/conversations').set(auth(b));
    const row = conversations.body.conversations.find((c) => c.peerId === a.user.id);
    assert.equal(row.unread, 1, 'expired unread message is not counted');

    await Message.updateOne(
      { _id: second.body.message.id },
      { $set: { expiresAt: new Date(Date.now() - 1000) } }
    );
    const empty = await thread(b, a.user.id);
    assert.deepEqual(empty.body.messages, []);
    const after = await request(app).get('/api/conversations').set(auth(b));
    const row2 = after.body.conversations.find((c) => c.peerId === a.user.id);
    assert.equal(row2?.unread ?? 0, 0);
  });

  test('delete for both strips the payload and leaves a tombstone', async () => {
    const { a, b, fpB } = await connectedPair('disp04a', 'disp04b');
    const sent = await sendMsg(a, b, fpB);
    const id = sent.body.message.id;

    const del = await deleteMessage(a, id);
    assert.equal(del.status, 200);
    assert.equal(del.body.message.deleted, true);
    assert.equal(del.body.message.payload, null);
    assert.ok(del.body.message.deletedAt);

    const stored = await Message.findById(id).lean();
    assert.equal(stored.payload, undefined, 'ciphertext is removed from the database');
    assert.equal(stored.signature, undefined);
    assert.equal(stored.nonce, undefined);
    assert.ok(stored.deletedAt);

    const bobThread = await thread(b, a.user.id);
    const tomb = bobThread.body.messages.find((m) => m.id === id);
    assert.equal(tomb.deleted, true);
    assert.equal(tomb.payload, null);
    assert.equal(tomb.mine, false);

    const conversations = await request(app).get('/api/conversations').set(auth(b));
    const row = conversations.body.conversations.find((c) => c.peerId === a.user.id);
    assert.equal(row.unread, 0, 'tombstones are not unread');

    // Idempotent retry keeps the original tombstone timestamp.
    const retry = await deleteMessage(a, id);
    assert.equal(retry.status, 200);
    assert.equal(new Date(retry.body.message.deletedAt).getTime(), new Date(del.body.message.deletedAt).getTime());
  });

  test('recipient may delete; a non-participant gets 404', async () => {
    const { a, b, fpB } = await connectedPair('disp05a', 'disp05b');
    const outsider = await signup(app, 'disp05c');
    await attachKey(app, outsider.token, fakeSpki());
    const sent = await sendMsg(a, b, fpB);
    const id = sent.body.message.id;

    const denied = await deleteMessage(outsider, id);
    assert.equal(denied.status, 404);
    const stillThere = await Message.findById(id).lean();
    assert.ok(stillThere.payload, 'outsider cannot modify the message');

    const unauth = await request(app).delete(`/api/messages/${id}`);
    assert.equal(unauth.status, 401);

    const byRecipient = await deleteMessage(b, id);
    assert.equal(byRecipient.status, 200);
    assert.equal(byRecipient.body.message.mine, false);
    assert.equal(byRecipient.body.message.deleted, true);
  });

  test('settings and deletion are pushed live to both sockets', async () => {
    const socketServer = await startSocketServer();
    try {
      // Use the socket-enabled app for HTTP too so events emit.
      const { a, b, fpB } = await connectedPairOn(socketServer.app, 'disp06a', 'disp06b');
      const clientA = await connect(socketServer.port, a.token);
      const clientB = await connect(socketServer.port, b.token);
      try {
        const settingsA = new Promise((resolve) =>
          clientA.once('conversation:settings', resolve)
        );
        const settingsB = new Promise((resolve) =>
          clientB.once('conversation:settings', resolve)
        );
        const put = await request(socketServer.app)
          .put(`/api/conversations/${b.user.id}/disappearing`)
          .set(auth(a))
          .send({ seconds: 86400 });
        assert.equal(put.status, 200);
        assert.deepEqual(await settingsA, { peerId: b.user.id, disappearAfter: 86400 });
        assert.deepEqual(await settingsB, { peerId: a.user.id, disappearAfter: 86400 });

        const sent = await request(socketServer.app)
          .post(`/api/messages/${b.user.id}`)
          .set(auth(a))
          .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), keyId: fpB, nonce: validNonce() });
        assert.equal(sent.status, 201);
        const id = sent.body.message.id;

        const deletedA = new Promise((resolve) => clientA.once('message:deleted', resolve));
        const deletedB = new Promise((resolve) => clientB.once('message:deleted', resolve));
        const del = await request(socketServer.app).delete(`/api/messages/${id}`).set(auth(a));
        assert.equal(del.status, 200);
        const [eventA, eventB] = await Promise.all([deletedA, deletedB]);
        assert.equal(eventA.id, id);
        assert.equal(eventA.mine, true);
        assert.equal(eventA.payload, null);
        assert.equal(eventB.id, id);
        assert.equal(eventB.mine, false);
        assert.equal(eventB.payload, null);
      } finally {
        clientA.disconnect();
        clientB.disconnect();
      }
    } finally {
      await socketServer.close();
    }
  });
});

// Pair fixture that signs up against a specific app instance (the socket app).
async function connectedPairOn(targetApp, who, whom) {
  const a = await signup(targetApp, who);
  const b = await signup(targetApp, whom);
  const keyA = fakeSpki();
  const keyB = fakeSpki();
  await attachKey(targetApp, a.token, keyA);
  await attachKey(targetApp, b.token, keyB);
  await connectPair(targetApp, a, b);
  return { a, b, fpA: spkiFingerprint(keyA), fpB: spkiFingerprint(keyB) };
}
