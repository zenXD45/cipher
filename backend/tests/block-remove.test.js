import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import request from 'supertest';
import { Server } from 'socket.io';
import { io as ioc } from 'socket.io-client';
import {
  connectTestDb,
  closeTestDb,
  makeApp,
  signup,
  attachKey,
  fakeSpki,
  spkiFingerprint,
  randBytes,
  sealedOverload,
  connectPair,
  seedLegacyMessage,
  createInvite,
  acceptInvite,
  previewInvite
} from './helpers.js';
import initSockets from '../sockets/index.js';
import { Block } from '../models/Block.js';
import { Connection } from '../models/Connection.js';
import { Invite } from '../models/Invite.js';
import { connectionPair } from '../utils/access.js';

const PASSWORD = 'Password-1234';
const auth = (user) => ({ Authorization: `Bearer ${user.token}` });

function block(theApp, user, peerId) {
  return request(theApp).post(`/api/users/${peerId}/block`).set(auth(user));
}

function unblock(theApp, user, peerId) {
  return request(theApp).delete(`/api/users/${peerId}/block`).set(auth(user));
}

function removeConnection(theApp, user, peerId) {
  return request(theApp).post(`/api/users/${peerId}/remove`).set(auth(user));
}

function thread(theApp, user, peerId) {
  return request(theApp).get(`/api/messages/${peerId}`).set(auth(user));
}

function getUser(theApp, user, peerId) {
  return request(theApp).get(`/api/users/${peerId}`).set(auth(user));
}

function sendMessage(theApp, from, toId, keyId) {
  return request(theApp)
    .post(`/api/messages/${toId}`)
    .set(auth(from))
    .send({
      forSender: sealedOverload(),
      forRecipient: sealedOverload(),
      keyId,
      nonce: randBytes(16).toString('base64')
    });
}

async function keyedPair(theApp, nameA, nameB) {
  const a = await signup(theApp, nameA);
  const b = await signup(theApp, nameB);
  const keyA = fakeSpki();
  const keyB = fakeSpki();
  await attachKey(theApp, a.token, keyA);
  await attachKey(theApp, b.token, keyB);
  return { a, b, fpA: spkiFingerprint(keyA), fpB: spkiFingerprint(keyB) };
}

function conversationFor(res, peerId) {
  return res.body.conversations.find((row) => row.peerId === peerId);
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, resolve));
  return server.address().port;
}

function closeServer(server, io) {
  return new Promise((resolve) => io.close(() => server.close(resolve)));
}

describe('block and remove', () => {
  before(async () => {
    await connectTestDb();
  });
  after(closeTestDb);

  test('block overrides grandfathered access and unblock restores history', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br01alice');
    const bob = await signup(app, 'br01bob');
    const { fpB } = await keyedPairForExisting(alice, bob, app);
    await seedLegacyMessage(alice, bob);

    assert.equal((await thread(app, alice, bob.user.id)).status, 200);
    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 201);

    const blocked = await block(app, alice, bob.user.id);
    assert.equal(blocked.status, 200);
    assert.deepEqual(blocked.body, { ok: true });

    assert.equal((await thread(app, alice, bob.user.id)).status, 403);
    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 403);
    assert.equal((await getUser(app, alice, bob.user.id)).status, 403);
    assert.equal((await thread(app, bob, alice.user.id)).status, 403);

    assert.equal((await block(app, alice, bob.user.id)).status, 200, 'block is idempotent');
    assert.equal(await Block.countDocuments({ blockerId: alice.user.id, blockedId: bob.user.id }), 1);

    assert.equal((await unblock(app, alice, bob.user.id)).status, 200);
    const restored = await thread(app, alice, bob.user.id);
    assert.equal(restored.status, 200);
    assert.equal(restored.body.messages.length, 2, 'history survives block and unblock');
    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 201);
  });

  test('block denies send, thread and profile in both directions and hides conversations', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br02alice');
    const bob = await signup(app, 'br02bob');
    const { fpA, fpB } = await keyedPairForExisting(alice, bob, app);
    await connectPair(app, alice, bob);
    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 201);
    assert.equal((await sendMessage(app, bob, alice.user.id, fpA)).status, 201);

    assert.equal((await block(app, alice, bob.user.id)).status, 200);

    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 403);
    assert.equal((await sendMessage(app, bob, alice.user.id, fpA)).status, 403);
    assert.equal((await thread(app, alice, bob.user.id)).status, 403);
    assert.equal((await thread(app, bob, alice.user.id)).status, 403);
    assert.equal((await getUser(app, alice, bob.user.id)).status, 403);
    assert.equal((await getUser(app, bob, alice.user.id)).status, 403);

    const aliceList = await request(app).get('/api/conversations').set(auth(alice));
    const bobList = await request(app).get('/api/conversations').set(auth(bob));
    assert.equal(conversationFor(aliceList, bob.user.id), undefined);
    assert.equal(conversationFor(bobList, alice.user.id), undefined);
  });

  test('blocked typing is not relayed in either direction over sockets', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'br03alice');
    const bob = await signup(app, 'br03bob');
    await connectPair(app, alice, bob);

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    try {
      await Promise.all([
        new Promise((resolve) => clientA.on('connect', resolve)),
        new Promise((resolve) => clientB.on('connect', resolve))
      ]);

      const connectedHeard = new Promise((resolve) => clientB.once('typing', resolve));
      clientA.emit('typing', { to: bob.user.id, state: true });
      const connectedEvent = await Promise.race([
        connectedHeard,
        new Promise((resolve) => setTimeout(() => resolve(null), 2000))
      ]);
      assert.ok(connectedEvent, 'connected typing should relay before the block');

      assert.equal((await block(app, alice, bob.user.id)).status, 200);

      const heardByB = [];
      clientB.on('typing', (event) => heardByB.push(event));
      const heardByA = [];
      clientA.on('typing', (event) => heardByA.push(event));

      clientA.emit('typing', { to: bob.user.id, state: true });
      clientB.emit('typing', { to: alice.user.id, state: true });
      await new Promise((resolve) => setTimeout(resolve, 400));

      assert.equal(heardByB.length, 0, 'blocker typing is not relayed to the blocked person');
      assert.equal(heardByA.length, 0, 'blocked typing is not relayed to the blocker');
    } finally {
      clientA.close();
      clientB.close();
      await closeServer(server, io);
    }
  });

  test('remove hides the conversation and denies access until a fresh invite is accepted', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br04alice');
    const bob = await signup(app, 'br04bob');
    const { fpA, fpB } = await keyedPairForExisting(alice, bob, app);
    await connectPair(app, alice, bob);
    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 201);
    assert.equal((await sendMessage(app, bob, alice.user.id, fpA)).status, 201);

    const removed = await removeConnection(app, alice, bob.user.id);
    assert.equal(removed.status, 200);
    assert.deepEqual(removed.body, { ok: true });

    const aliceList = await request(app).get('/api/conversations').set(auth(alice));
    const bobList = await request(app).get('/api/conversations').set(auth(bob));
    assert.equal(conversationFor(aliceList, bob.user.id), undefined);
    assert.equal(conversationFor(bobList, alice.user.id), undefined);

    assert.equal((await thread(app, alice, bob.user.id)).status, 403);
    assert.equal((await thread(app, bob, alice.user.id)).status, 403);
    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 403);
    assert.equal((await sendMessage(app, bob, alice.user.id, fpA)).status, 403);

    const invite = await createInvite(app, alice);
    assert.equal((await acceptInvite(app, bob, invite.token)).status, 200);

    const connection = await Connection.findOne(connectionPair(alice.user.id, bob.user.id)).lean();
    assert.ok(connection);
    assert.equal(connection.removedAt, null);

    const restored = await thread(app, alice, bob.user.id);
    assert.equal(restored.status, 200);
    assert.equal(restored.body.messages.length, 2, 'old history is restored after re-invite');
    assert.equal((await sendMessage(app, alice, bob.user.id, fpB)).status, 201);

    const aliceAgain = await request(app).get('/api/conversations').set(auth(alice));
    assert.ok(conversationFor(aliceAgain, bob.user.id));
  });

  test('invite preview and accept while blocked return the generic invalid state', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br05alice');
    const bob = await signup(app, 'br05bob');
    await connectPair(app, alice, bob);
    assert.equal((await block(app, alice, bob.user.id)).status, 200);

    const invite = await createInvite(app, alice);
    const preview = await previewInvite(app, invite.token, bob.token);
    assert.equal(preview.status, 410);
    assert.deepEqual(preview.body, { state: 'invalid' });

    const accepted = await acceptInvite(app, bob, invite.token);
    assert.equal(accepted.status, 410);
    assert.deepEqual(accepted.body, { state: 'invalid' });
    assert.equal((await thread(app, bob, alice.user.id)).status, 403);
  });

  test('block revokes active invites created by either member of the pair', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br06alice');
    const bob = await signup(app, 'br06bob');
    await connectPair(app, alice, bob);

    const aliceInvite = await createInvite(app, alice);
    const bobInvite = await createInvite(app, bob);
    assert.equal((await block(app, alice, bob.user.id)).status, 200);

    for (const invite of [aliceInvite, bobInvite]) {
      const stored = await Invite.findById(invite.id).lean();
      assert.ok(stored.revokedAt, 'active invite should be revoked by the block');
    }
    const accepted = await acceptInvite(app, bob, aliceInvite.token);
    assert.equal(accepted.status, 410);
  });

  test('third users cannot lift a block, remove a connection, or act without a relationship', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br07alice');
    const bob = await signup(app, 'br07bob');
    const carol = await signup(app, 'br07carol');
    await connectPair(app, alice, bob);

    assert.equal((await block(app, alice, bob.user.id)).status, 200);

    // Carol deleting "bob's block" only removes Carol's own (non-existent) block.
    assert.equal((await unblock(app, carol, bob.user.id)).status, 200);
    assert.ok(await Block.exists({ blockerId: alice.user.id, blockedId: bob.user.id }));
    assert.equal((await thread(app, bob, alice.user.id)).status, 403);

    // Even Bob cannot lift Alice's block.
    assert.equal((await unblock(app, bob, alice.user.id)).status, 200);
    assert.ok(await Block.exists({ blockerId: alice.user.id, blockedId: bob.user.id }));

    // Carol cannot remove a connection that is not hers.
    assert.equal((await removeConnection(app, carol, bob.user.id)).status, 404);
    const connection = await Connection.findOne(connectionPair(alice.user.id, bob.user.id)).lean();
    assert.equal(connection.removedAt, null);

    // No relationship: block fails without disclosing anything useful.
    assert.equal((await block(app, carol, bob.user.id)).status, 403);
    assert.equal((await block(app, carol, alice.user.id)).status, 403);
  });

  test('self actions and invalid ids are rejected', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br08alice');

    assert.equal((await block(app, alice, alice.user.id)).status, 400);
    assert.equal((await unblock(app, alice, alice.user.id)).status, 400);
    assert.equal((await removeConnection(app, alice, alice.user.id)).status, 400);

    for (const id of ['not-an-object-id', '000000000000000000000000']) {
      assert.equal((await block(app, alice, id)).status, 404);
      assert.equal((await removeConnection(app, alice, id)).status, 404);
    }
    assert.equal((await unblock(app, alice, 'not-an-object-id')).status, 404);
    assert.equal((await unblock(app, alice, '000000000000000000000000')).status, 200);
  });

  test('GET /api/users/blocked lists only your own blocks', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br09alice');
    const bob = await signup(app, 'br09bob');
    const carol = await signup(app, 'br09carol');
    await connectPair(app, alice, bob);
    await connectPair(app, alice, carol);

    assert.equal((await block(app, alice, bob.user.id)).status, 200);

    const mine = await request(app).get('/api/users/blocked').set(auth(alice));
    assert.equal(mine.status, 200);
    assert.deepEqual(mine.body.blocked, [{ id: bob.user.id, username: 'br09bob' }]);

    const blockedSide = await request(app).get('/api/users/blocked').set(auth(bob));
    assert.equal(blockedSide.status, 200);
    assert.deepEqual(blockedSide.body.blocked, [], 'block state is not disclosed to the blocked person');
  });

  test('profile updates skip blocked and removed peers but still reach connections', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'br11alice');
    const bob = await signup(app, 'br11bob');
    const carol = await signup(app, 'br11carol');
    const dave = await signup(app, 'br11dave');
    await connectPair(app, alice, bob);
    await connectPair(app, alice, carol);
    await connectPair(app, alice, dave);

    assert.equal((await block(app, alice, bob.user.id)).status, 200);
    assert.equal((await removeConnection(app, alice, dave.user.id)).status, 200);

    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    const clientC = ioc(`http://127.0.0.1:${port}`, { auth: { token: carol.token } });
    const clientD = ioc(`http://127.0.0.1:${port}`, { auth: { token: dave.token } });
    try {
      await Promise.all(
        [clientB, clientC, clientD].map(
          (client) => new Promise((resolve) => client.on('connect', resolve))
        )
      );

      const heardByB = [];
      const heardByD = [];
      clientB.on('profile:update', (event) => heardByB.push(event));
      clientD.on('profile:update', (event) => heardByD.push(event));
      const heardByC = new Promise((resolve) => clientC.once('profile:update', resolve));

      const res = await request(app)
        .patch('/api/account')
        .set(auth(alice))
        .send({ avatar: 'https://example.org/br11.png' });
      assert.equal(res.status, 200);

      const event = await Promise.race([
        heardByC,
        new Promise((resolve) => setTimeout(() => resolve(null), 2000))
      ]);
      assert.ok(event, 'an unblocked, connected peer still receives profile updates');
      assert.equal(event.id, alice.user.id);

      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.equal(heardByB.length, 0, 'blocked peer must not receive profile updates');
      assert.equal(heardByD.length, 0, 'removed peer must not receive profile updates');
    } finally {
      clientB.close();
      clientC.close();
      clientD.close();
      await closeServer(server, io);
    }
  });

  test('account deletion cascades blocks in both directions', async () => {
    const app = makeApp();
    const alice = await signup(app, 'br10alice');
    const bob = await signup(app, 'br10bob');
    const carol = await signup(app, 'br10carol');
    await connectPair(app, alice, bob);
    await connectPair(app, carol, bob);
    assert.equal((await block(app, alice, bob.user.id)).status, 200);
    assert.equal((await block(app, carol, bob.user.id)).status, 200);

    const deleted = await request(app)
      .delete('/api/account')
      .set(auth(bob))
      .send({ password: PASSWORD });
    assert.equal(deleted.status, 200);

    assert.equal(
      await Block.countDocuments({
        $or: [{ blockerId: bob.user.id }, { blockedId: bob.user.id }]
      }),
      0
    );
  });
});

async function keyedPairForExisting(a, b, app) {
  const keyA = fakeSpki();
  const keyB = fakeSpki();
  await attachKey(app, a.token, keyA);
  await attachKey(app, b.token, keyB);
  return { fpA: spkiFingerprint(keyA), fpB: spkiFingerprint(keyB) };
}
