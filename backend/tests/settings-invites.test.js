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
import { Invite } from '../models/Invite.js';
import { User } from '../models/User.js';

let app;

const auth = (user) => ({ Authorization: `Bearer ${user.token}` });
const validNonce = () => randBytes(16).toString('base64');

function createInvite(theApp, user) {
  return request(theApp).post('/api/invites').set(auth(user)).send({});
}

function accept(theApp, user, token) {
  return request(theApp).post('/api/invites/accept').set(auth(user)).send({ token });
}

function revoke(theApp, user, id) {
  return request(theApp).delete(`/api/invites/${id}`).set(auth(user));
}

function listInvites(theApp, user) {
  return request(theApp).get('/api/invites').set(auth(user));
}

function updateSettings(theApp, user, body) {
  return request(theApp).put('/api/auth/settings').set(auth(user)).send(body);
}

function me(theApp, user) {
  return request(theApp).get('/api/auth/me').set(auth(user));
}

function sendMessage(theApp, from, to, keyId) {
  return request(theApp)
    .post(`/api/messages/${to.user.id}`)
    .set(auth(from))
    .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), keyId, nonce: validNonce() });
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
    io,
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

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

describe('settings and invite history', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('invite list reports active, used, expired, and revoked statuses', async () => {
    const owner = await signup(app, 'set01owner');
    const guest = await signup(app, 'set01guest');

    const active = (await createInvite(app, owner)).body.invite;
    const used = (await createInvite(app, owner)).body.invite;
    assert.equal((await accept(app, guest, used.token)).status, 200);
    const expired = (await createInvite(app, owner)).body.invite;
    await Invite.updateOne({ _id: expired.id }, { $set: { expiresAt: new Date(Date.now() - 60_000) } });
    const revoked = (await createInvite(app, owner)).body.invite;
    assert.equal((await revoke(app, owner, revoked.id)).status, 200);

    const res = await listInvites(app, owner);
    assert.equal(res.status, 200);
    const byId = new Map(res.body.invites.map((invite) => [invite.id, invite]));

    assert.equal(byId.get(active.id).status, 'active');
    assert.equal(byId.get(used.id).status, 'used');
    assert.ok(byId.get(used.id).usedAt, 'used invite carries usedAt');
    assert.equal(byId.get(expired.id).status, 'expired');
    assert.equal(byId.get(revoked.id).status, 'revoked');
    assert.ok(byId.get(revoked.id).revokedAt, 'revoked invite carries revokedAt');

    for (const id of [active.id, used.id, expired.id, revoked.id]) {
      assert.ok(byId.get(id).createdAt, 'history row has createdAt');
      assert.ok(byId.get(id).expiresAt, 'history row has expiresAt');
      assert.equal(byId.get(id).usedBy, undefined, 'acceptor identity is never exposed');
    }
  });

  test('a revoked invite cannot be accepted', async () => {
    const owner = await signup(app, 'set02owner');
    const guest = await signup(app, 'set02guest');
    const invite = (await createInvite(app, owner)).body.invite;
    assert.equal((await revoke(app, owner, invite.id)).status, 200);

    const res = await accept(app, guest, invite.token);
    assert.equal(res.status, 410);
    assert.equal(res.body.state, 'invalid');
  });

  test('settings default to true, persist a boolean patch, and survive login', async () => {
    const alice = await signup(app, 'set03alice');

    const initial = await me(app, alice);
    assert.deepEqual(initial.body.user.settings, {
      readReceipts: true,
      typingIndicators: true
    });
    const stored = await User.findById(alice.user.id).select('settings').lean();
    assert.equal(stored.settings.readReceipts, true);
    assert.equal(stored.settings.typingIndicators, true);

    const off = await updateSettings(app, alice, { readReceipts: false });
    assert.equal(off.status, 200);
    assert.deepEqual(off.body.settings, { readReceipts: false, typingIndicators: true });

    const afterPatch = await me(app, alice);
    assert.deepEqual(afterPatch.body.user.settings, {
      readReceipts: false,
      typingIndicators: true
    });

    const both = await updateSettings(app, alice, { typingIndicators: false });
    assert.deepEqual(both.body.settings, { readReceipts: false, typingIndicators: false });

    const login = await request(app)
      .post('/api/auth/login')
      .send({ username: 'set03alice', password: 'Password-1234' });
    assert.equal(login.status, 200);
    assert.deepEqual(login.body.user.settings, {
      readReceipts: false,
      typingIndicators: false
    });
  });

  test('settings validation rejects non-booleans, unknown fields, and empty bodies', async () => {
    const alice = await signup(app, 'set04alice');
    const cases = [
      { readReceipts: 'true' },
      { readReceipts: 1 },
      { typingIndicators: 'no' },
      { typingIndicators: null },
      { readReceipts: true, admin: true },
      { theme: 'dark' },
      {},
      [true]
    ];
    for (const body of cases) {
      const res = await updateSettings(app, alice, body);
      assert.equal(res.status, 400, `expected 400 for ${JSON.stringify(body)}`);
    }

    const stillDefault = await me(app, alice);
    assert.deepEqual(stillDefault.body.user.settings, {
      readReceipts: true,
      typingIndicators: true
    });
  });

  test('a reader with receipts off persists readAt without emitting read:update', async () => {
    const server = await startSocketServer();
    const alice = await signup(server.app, 'set05alice');
    const bob = await signup(server.app, 'set05bob');
    const bobSpki = fakeSpki();
    await attachKey(server.app, bob.token, bobSpki);
    await connectPair(server.app, alice, bob);

    const clientA = await connect(server.port, alice.token);
    const heard = [];
    clientA.on('read:update', (event) => heard.push(event));

    try {
      assert.equal((await updateSettings(server.app, bob, { readReceipts: false })).status, 200);
      const sent = await sendMessage(server.app, alice, bob, spkiFingerprint(bobSpki));
      assert.equal(sent.status, 201);

      const read = await request(server.app)
        .post(`/api/messages/${sent.body.message.id}/read`)
        .set(auth(bob));
      assert.equal(read.status, 200);
      assert.equal(read.body.read, true, 'the reader still sees their own read state');

      await pause(500);
      assert.equal(heard.length, 0, 'no read:update reaches the sender while receipts are off');

      // Restoring receipts resumes the live event for newly read messages.
      assert.equal((await updateSettings(server.app, bob, { readReceipts: true })).status, 200);
      const second = await sendMessage(server.app, alice, bob, spkiFingerprint(bobSpki));
      const event = new Promise((resolve) => clientA.once('read:update', resolve));
      await request(server.app).post(`/api/messages/${second.body.message.id}/read`).set(auth(bob));
      const received = await Promise.race([event, pause(3000).then(() => null)]);
      assert.ok(received, 'read:update resumes when receipts are back on');
      assert.equal(received.id, second.body.message.id);
    } finally {
      clientA.close();
      await server.close();
    }
  });

  test("a sender's thread hides read state while the peer has receipts off", async () => {
    const alice = await signup(app, 'set06alice');
    const bob = await signup(app, 'set06bob');
    const bobSpki = fakeSpki();
    await attachKey(app, bob.token, bobSpki);
    await connectPair(app, alice, bob);

    const sent = await sendMessage(app, alice, bob, spkiFingerprint(bobSpki));
    assert.equal((await updateSettings(app, bob, { readReceipts: false })).status, 200);
    assert.equal(
      (
        await request(app)
          .post(`/api/messages/${sent.body.message.id}/read`)
          .set(auth(bob))
      ).status,
      200
    );

    const senderThread = await request(app)
      .get(`/api/messages/${bob.user.id}`)
      .set(auth(alice));
    assert.equal(senderThread.status, 200);
    assert.equal(senderThread.body.messages[0].read, false, 'sender must not learn the read state');

    const readerThread = await request(app)
      .get(`/api/messages/${alice.user.id}`)
      .set(auth(bob));
    assert.equal(readerThread.body.messages[0].read, true, 'the reader keeps their own unread state');

    const stored = await User.findById(bob.user.id).select('settings').lean();
    assert.equal(stored.settings.readReceipts, false);
  });

  test('typing is not relayed while the sender has indicators off', async () => {
    const server = await startSocketServer();
    const alice = await signup(server.app, 'set07alice');
    const bob = await signup(server.app, 'set07bob');
    await connectPair(server.app, alice, bob);

    const clientA = await connect(server.port, alice.token);
    const clientB = await connect(server.port, bob.token);
    const heard = [];
    clientB.on('typing', (event) => heard.push(event));

    try {
      assert.equal((await updateSettings(server.app, alice, { typingIndicators: false })).status, 200);
      clientA.emit('typing', { to: bob.user.id, state: true });
      await pause(500);
      assert.equal(heard.length, 0, 'disabled sender typing must not relay');

      assert.equal((await updateSettings(server.app, alice, { typingIndicators: true })).status, 200);
      const event = new Promise((resolve) => clientB.once('typing', resolve));
      clientA.emit('typing', { to: bob.user.id, state: true });
      const received = await Promise.race([event, pause(3000).then(() => null)]);
      assert.ok(received, 'typing relays again once indicators are on');
      assert.equal(received.from, alice.user.id);
    } finally {
      clientA.close();
      clientB.close();
      await server.close();
    }
  });

  test('settings updates are scoped to the caller', async () => {
    const alice = await signup(app, 'set08alice');
    const bob = await signup(app, 'set08bob');

    assert.equal((await updateSettings(app, alice, { readReceipts: false })).status, 200);
    assert.equal((await me(app, alice)).body.user.settings.readReceipts, false);
    assert.equal((await me(app, bob)).body.user.settings.readReceipts, true);

    // There is no owner field to target; unknown fields are rejected outright.
    const probe = await updateSettings(app, alice, { readReceipts: true, userId: bob.user.id });
    assert.equal(probe.status, 400);
    assert.equal((await me(app, bob)).body.user.settings.readReceipts, true);
    assert.equal((await me(app, alice)).body.user.settings.readReceipts, false);
  });

  test('invite history only returns the caller’s invites', async () => {
    const alice = await signup(app, 'set09alice');
    const bob = await signup(app, 'set09bob');
    const aliceInvite = (await createInvite(app, alice)).body.invite;
    const bobInvite = (await createInvite(app, bob)).body.invite;

    const forAlice = await listInvites(app, alice);
    assert.equal(forAlice.status, 200);
    assert.equal(forAlice.body.invites.length, 1);
    assert.equal(forAlice.body.invites[0].id, aliceInvite.id);
    assert.equal(forAlice.body.invites[0].creatorId, undefined);

    const forBob = await listInvites(app, bob);
    assert.equal(forBob.body.invites.length, 1);
    assert.equal(forBob.body.invites[0].id, bobInvite.id);
  });
});
