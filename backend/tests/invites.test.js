import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import request from 'supertest';
import {
  connectTestDb,
  closeTestDb,
  makeApp,
  signup
} from './helpers.js';
import { Invite } from '../models/Invite.js';
import { Connection } from '../models/Connection.js';
import { User } from '../models/User.js';

const PASSWORD = 'Password-1234';

let app;

const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const auth = (user) => ({ Authorization: `Bearer ${user.token}` });
const pair = (x, y) => (String(x) < String(y) ? { a: x, b: y } : { a: y, b: x });

async function createInvite(theApp, user) {
  const res = await request(theApp)
    .post('/api/invites')
    .set(auth(user))
    .send({});
  assert.equal(res.status, 201, `create invite: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body.invite;
}

function preview(theApp, token, user) {
  const req = request(theApp).post('/api/invites/preview').send({ token });
  if (user) req.set(auth(user));
  return req;
}

function accept(theApp, user, token) {
  return request(theApp).post('/api/invites/accept').set(auth(user)).send({ token });
}

function listInvites(theApp, user) {
  return request(theApp).get('/api/invites').set(auth(user));
}

function revoke(theApp, user, id) {
  return request(theApp).delete(`/api/invites/${id}`).set(auth(user));
}

function deleteAccount(theApp, user) {
  return request(theApp).delete('/api/account').set(auth(user)).send({ password: PASSWORD });
}

describe('invites lifecycle', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('create returns a 43-char token and stores only its sha256', async () => {
    const alice = await signup(app, 'inv01alice');
    const invite = await createInvite(app, alice);

    assert.match(invite.token, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(invite.token.length, 43);
    assert.ok(invite.id);
    assert.ok(invite.expiresAt);

    const raw = await Invite.collection.findOne({ _id: new mongoose.Types.ObjectId(invite.id) });
    assert.ok(raw, 'invite row exists');
    assert.equal(raw.tokenHash, sha256(invite.token));
    assert.equal(Object.prototype.hasOwnProperty.call(raw, 'token'), false, 'raw token must not be stored');
    assert.ok(!JSON.stringify(raw).includes(invite.token));

    const list = await listInvites(app, alice);
    assert.equal(list.status, 200);
    const item = list.body.invites.find((i) => i.id === invite.id);
    assert.ok(item, 'created invite appears in the list');
    const serialized = JSON.stringify(list.body);
    assert.ok(!serialized.includes(invite.token), 'list must not contain the raw token');
    assert.ok(!serialized.includes(sha256(invite.token)), 'list must not contain the hash');
    assert.equal(item.token, undefined);
    assert.equal(item.tokenHash, undefined);
  });

  test('preview is anonymous-safe and exposes participation state to signed-in users', async () => {
    const alice = await signup(app, 'inv02alice');
    const bob = await signup(app, 'inv02bob');
    const carol = await signup(app, 'inv02carol');
    const invite = await createInvite(app, alice);

    const anon = await preview(app, invite.token);
    assert.equal(anon.status, 200);
    assert.equal(anon.body.state, 'ok');
    assert.equal(anon.body.expiresAt, invite.expiresAt);
    assert.deepEqual(Object.keys(anon.body.inviter).sort(), ['avatar', 'username']);
    assert.equal(anon.body.inviter.username, alice.user.username);
    assert.equal(anon.body.inviter.id, undefined);
    assert.ok(!JSON.stringify(anon.body).includes(alice.user.id), 'anonymous preview must not leak the user id');
    assert.ok(!JSON.stringify(anon.body).includes('@'), 'anonymous preview must not leak an email');
    assert.ok(!JSON.stringify(anon.body).includes(sha256(invite.token)), 'preview must not leak the hash');

    const stranger = await preview(app, invite.token, carol);
    assert.equal(stranger.status, 200);
    assert.equal(stranger.body.state, 'ok');
    assert.equal(stranger.body.inviter.id, alice.user.id);

    const accepted = await accept(app, bob, invite.token);
    assert.equal(accepted.status, 200);

    const second = await createInvite(app, alice);
    const connected = await preview(app, second.token, bob);
    assert.equal(connected.status, 200);
    assert.equal(connected.body.state, 'connected');
    assert.equal(connected.body.inviter.id, alice.user.id);

    const self = await preview(app, second.token, alice);
    assert.equal(self.status, 200);
    assert.equal(self.body.state, 'self');
  });

  test('accept creates exactly one sorted connection and is idempotent for the winner', async () => {
    const alice = await signup(app, 'inv03alice');
    const bob = await signup(app, 'inv03bob');
    const invite = await createInvite(app, alice);

    const res = await accept(app, bob, invite.token);
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(res.body.peer).sort(), ['avatar', 'hasKey', 'id', 'username']);
    assert.equal(res.body.peer.id, alice.user.id, 'peer is the inviter');
    assert.equal(res.body.peer.username, alice.user.username);
    assert.equal(typeof res.body.peer.hasKey, 'boolean');
    assert.ok(!JSON.stringify(res.body).includes(invite.token));
    assert.ok(!JSON.stringify(res.body).includes(sha256(invite.token)));

    const expected = pair(alice.user.id, bob.user.id);
    const connections = await Connection.find(expected).lean();
    assert.equal(connections.length, 1);
    assert.equal(String(connections[0].a), String(expected.a));
    assert.equal(String(connections[0].b), String(expected.b));
    assert.ok(String(expected.a) < String(expected.b), 'pair is sorted');

    const stored = await Invite.findById(invite.id).lean();
    assert.ok(stored.usedAt instanceof Date);
    assert.equal(String(stored.usedBy), bob.user.id);

    const again = await accept(app, bob, invite.token);
    assert.equal(again.status, 200);
    assert.equal(await Connection.countDocuments(expected), 1);
  });

  test('self-accept is rejected without consuming the invite', async () => {
    const alice = await signup(app, 'inv04alice');
    const invite = await createInvite(app, alice);

    const res = await accept(app, alice, invite.token);
    assert.equal(res.status, 400);

    const stored = await Invite.findById(invite.id).lean();
    assert.equal(stored.usedAt, null);
    assert.equal(stored.usedBy, null);
    assert.equal(await Connection.countDocuments({ $or: [{ a: alice.user.id }, { b: alice.user.id }] }), 0);
  });

  test('revoke is creator-scoped, blocks accept, and is visible in the list', async () => {
    const alice = await signup(app, 'inv05alice');
    const bob = await signup(app, 'inv05bob');
    const invite = await createInvite(app, alice);

    const notOwner = await revoke(app, bob, invite.id);
    assert.equal(notOwner.status, 404);
    const untouched = await Invite.findById(invite.id).lean();
    assert.equal(untouched.revokedAt, null);

    const owner = await revoke(app, alice, invite.id);
    assert.equal(owner.status, 200);

    const res = await accept(app, bob, invite.token);
    assert.equal(res.status, 410);

    const list = await listInvites(app, alice);
    const item = list.body.invites.find((i) => i.id === invite.id);
    assert.ok(item, 'revoked invite remains listed for audit');
    assert.ok(item.revokedAt, 'list exposes revokedAt');
  });

  test('account deletion cascades invites and connections, after which preview/accept are invalid', async () => {
    // Inviter deletion removes the invite and the connection.
    const alice = await signup(app, 'inv06alice');
    const bob = await signup(app, 'inv06bob');
    const carol = await signup(app, 'inv06carol');
    const invite = await createInvite(app, alice);
    assert.equal((await accept(app, bob, invite.token)).status, 200);
    assert.equal(await Connection.countDocuments(pair(alice.user.id, bob.user.id)), 1);

    const deleted = await deleteAccount(app, alice);
    assert.equal(deleted.status, 200);
    assert.equal(await Invite.countDocuments({ creatorId: alice.user.id }), 0);
    assert.equal(await Connection.countDocuments(pair(alice.user.id, bob.user.id)), 0);
    assert.equal(await User.exists({ _id: alice.user.id }), null);

    assert.equal((await preview(app, invite.token)).status, 410);
    assert.equal((await accept(app, carol, invite.token)).status, 410);

    // Recipient deletion removes the connection and invalidates the used invite.
    const dave = await signup(app, 'inv06dave');
    const erin = await signup(app, 'inv06erin');
    const frank = await signup(app, 'inv06frank');
    const second = await createInvite(app, dave);
    assert.equal((await accept(app, erin, second.token)).status, 200);
    assert.equal(await Connection.countDocuments(pair(dave.user.id, erin.user.id)), 1);

    assert.equal((await deleteAccount(app, erin)).status, 200);
    assert.equal(await Connection.countDocuments(pair(dave.user.id, erin.user.id)), 0);
    assert.equal(await Invite.countDocuments({ usedBy: erin.user.id }), 0);
    assert.equal(await User.exists({ _id: erin.user.id }), null);

    assert.equal((await preview(app, second.token)).status, 410);
    assert.equal((await accept(app, frank, second.token)).status, 410);
  });

  test('conversations include an accepted connection that has no messages', async () => {
    const alice = await signup(app, 'inv07alice');
    const bob = await signup(app, 'inv07bob');
    const invite = await createInvite(app, alice);
    assert.equal((await accept(app, bob, invite.token)).status, 200);

    const forAlice = await listConversations(app, alice);
    assert.equal(forAlice.status, 200);
    const row = forAlice.body.conversations.find((c) => c.peerId === bob.user.id);
    assert.ok(row, 'empty accepted connection appears for the inviter');
    assert.equal(row.unread, 0);
    assert.ok(row.lastAt, 'a connection-only conversation has lastAt');

    const forBob = await listConversations(app, bob);
    const reverse = forBob.body.conversations.find((c) => c.peerId === alice.user.id);
    assert.ok(reverse, 'empty accepted connection appears for the recipient');
    assert.equal(reverse.unread, 0);
    assert.ok(reverse.lastAt);
  });
});

function listConversations(theApp, user) {
  return request(theApp).get('/api/conversations').set(auth(user));
}
