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
  attachKey,
  fakeSpki,
  spkiFingerprint
} from './helpers.js';
import initSockets from '../sockets/index.js';
import { Invite } from '../models/Invite.js';
import { Connection } from '../models/Connection.js';
import { Message } from '../models/Message.js';
import { User } from '../models/User.js';

let app;

const PASSWORD = 'Password-1234';

const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const auth = (user) => ({ Authorization: `Bearer ${user.token}` });
const pair = (x, y) => (String(x) < String(y) ? { a: x, b: y } : { a: y, b: x });
const randomToken = () => crypto.randomBytes(32).toString('base64url');
const envelope = () => ({
  ct: crypto.randomBytes(16).toString('base64'),
  iv: crypto.randomBytes(12).toString('base64'),
  alg: 'AES-GCM'
});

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

function revoke(theApp, user, id) {
  return request(theApp).delete(`/api/invites/${id}`).set(auth(user));
}

function deleteAccount(theApp, user) {
  return request(theApp).delete('/api/account').set(auth(user)).send({ password: PASSWORD });
}

function sendMessage(theApp, from, toId, keyId) {
  return request(theApp)
    .post(`/api/messages/${toId}`)
    .set(auth(from))
    .send({
      forSender: envelope(),
      forRecipient: envelope(),
      keyId,
      nonce: crypto.randomBytes(16).toString('base64')
    });
}

function getThread(theApp, user, peerId) {
  return request(theApp).get(`/api/messages/${peerId}`).set(auth(user));
}

function getUser(theApp, user, peerId) {
  return request(theApp).get(`/api/users/${peerId}`).set(auth(user));
}

function assertJson(res) {
  assert.match(String(res.headers['content-type'] || ''), /application\/json/);
  assert.ok(res.status < 500, `expected a 4xx, got ${res.status}`);
}

function rawHttp(port, { method = 'POST', path, headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, method, path, headers },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Keep the raw text; the assertions below only need status/headers.
          }
          resolve({ status: res.statusCode, headers: res.headers, text, body: json });
        });
      }
    );
    req.on('error', reject);
    req.end(body);
  });
}

describe('invite security', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('concurrent accepts are idempotent per user and single-winner across users', async () => {
    const alice = await signup(app, 'sec01alice');
    const bob = await signup(app, 'sec01bob');

    const invite = await createInvite(app, alice);
    const attempts = await Promise.all(
      Array.from({ length: 4 }, () => accept(app, bob, invite.token))
    );
    assert.deepEqual(attempts.map((r) => r.status), [200, 200, 200, 200]);
    assert.equal(await Connection.countDocuments(pair(alice.user.id, bob.user.id)), 1);
    const stored = await Invite.findById(invite.id).lean();
    assert.equal(String(stored.usedBy), bob.user.id);

    const carol = await signup(app, 'sec01carol');
    const dave = await signup(app, 'sec01dave');
    const contested = await createInvite(app, alice);
    const race = await Promise.all([
      accept(app, carol, contested.token),
      accept(app, dave, contested.token)
    ]);
    const winners = race.filter((r) => r.status === 200);
    const losers = race.filter((r) => r.status === 410);
    assert.equal(winners.length, 1, `expected one winner, got ${race.map((r) => r.status)}`);
    assert.equal(losers.length, 1, `expected one 410, got ${race.map((r) => r.status)}`);

    const winnerId = race[0].status === 200 ? carol.user.id : dave.user.id;
    const loser = race[0].status === 200 ? dave : carol;
    const claim = await Invite.findById(contested.id).lean();
    assert.equal(String(claim.usedBy), winnerId, 'only the winner is recorded on the invite');

    const connectionCount =
      (await Connection.countDocuments(pair(alice.user.id, carol.user.id))) +
      (await Connection.countDocuments(pair(alice.user.id, dave.user.id)));
    assert.equal(connectionCount, 1);
    assert.equal((await getUser(app, loser, alice.user.id)).status, 403);
  });

  test('stranger, connected, grandfathered and third-party gating', async () => {
    const stranger = await signup(app, 'sec02stranger');
    const target = await signup(app, 'sec02target');
    const third = await signup(app, 'sec02third');
    const targetKey = fakeSpki();
    await attachKey(app, target.token, targetKey);
    const targetFp = spkiFingerprint(targetKey);

    assert.equal((await sendMessage(app, stranger, target.user.id, targetFp)).status, 403);
    assert.equal((await getThread(app, stranger, target.user.id)).status, 403);
    assert.equal((await getUser(app, stranger, target.user.id)).status, 403);

    const invite = await createInvite(app, stranger);
    assert.equal((await accept(app, target, invite.token)).status, 200);

    assert.equal((await sendMessage(app, stranger, target.user.id, targetFp)).status, 201);
    assert.equal((await getThread(app, stranger, target.user.id)).status, 200);
    assert.equal((await getUser(app, stranger, target.user.id)).status, 200);

    const grandA = await signup(app, 'sec02granda');
    const grandB = await signup(app, 'sec02grandb');
    const grandKey = fakeSpki();
    await attachKey(app, grandB.token, grandKey);
    const grandFp = spkiFingerprint(grandKey);
    await Message.create({
      senderId: grandA.user.id,
      recipientId: grandB.user.id,
      payload: { forSender: envelope(), forRecipient: envelope() }
    });
    assert.equal((await sendMessage(app, grandA, grandB.user.id, grandFp)).status, 201);
    assert.equal((await getThread(app, grandA, grandB.user.id)).status, 200);
    assert.equal((await getUser(app, grandA, grandB.user.id)).status, 200);

    assert.equal((await sendMessage(app, third, target.user.id, targetFp)).status, 403);
    assert.equal((await getThread(app, third, target.user.id)).status, 403);
    assert.equal((await getUser(app, third, target.user.id)).status, 403);
  });

  test('send gates on connection before recipient key state', async () => {
    const stranger = await signup(app, 'sec03stranger');
    const noKey = await signup(app, 'sec03nokey');

    const res = await sendMessage(app, stranger, noKey.user.id, '0'.repeat(64));
    assert.equal(res.status, 403, 'stranger must get 403, never a key oracle');
  });

  test('invalid, expired, used, revoked and deleted-inviter invites are indistinguishable', async () => {
    const recipient = await signup(app, 'sec04recip');

    const expiredOwner = await signup(app, 'sec04expired');
    const expired = await createInvite(app, expiredOwner);
    await Invite.updateOne(
      { _id: expired.id },
      { $set: { expiresAt: new Date(Date.now() - 60_000) } }
    );

    const usedOwner = await signup(app, 'sec04used');
    const usedRecipient = await signup(app, 'sec04usedr');
    const used = await createInvite(app, usedOwner);
    assert.equal((await accept(app, usedRecipient, used.token)).status, 200);

    const revokedOwner = await signup(app, 'sec04revoked');
    const revoked = await createInvite(app, revokedOwner);
    assert.equal((await revoke(app, revokedOwner, revoked.id)).status, 200);

    const deletedOwner = await signup(app, 'sec04deleted');
    const deleted = await createInvite(app, deletedOwner);
    assert.equal((await deleteAccount(app, deletedOwner)).status, 200);

    const tokens = [randomToken(), expired.token, used.token, revoked.token, deleted.token];

    const previews = [];
    for (const token of tokens) previews.push(await preview(app, token));
    for (const res of previews) {
      assert.equal(res.status, 410);
      assert.deepEqual(res.body, previews[0].body);
      assert.equal(res.body.state, 'invalid');
    }

    const accepts = [];
    for (const token of tokens) accepts.push(await accept(app, recipient, token));
    for (const res of accepts) {
      assert.equal(res.status, 410);
      assert.deepEqual(res.body, accepts[0].body);
      assert.equal(res.body.state, 'invalid');
    }
  });

  test('malformed tokens fail closed as JSON 4xx without echoing input', async () => {
    const user = await signup(app, 'sec05user');
    const cases = [
      ['empty', { token: '' }],
      ['text', { token: 'not-a-token' }],
      ['html', { token: '<script>alert(1)</script>' }],
      ['encoded', { token: '%3Cscript%3E' }],
      ['2kb', { token: 'a'.repeat(2048) }],
      ['8kb', { token: 'a'.repeat(8192) }],
      ['null', { token: null }],
      ['missing', {}]
    ];

    for (const [label, body] of cases) {
      const previewRes = await request(app).post('/api/invites/preview').send(body);
      const acceptRes = await accept(app, user, body.token);

      for (const res of [previewRes, acceptRes]) {
        assertJson(res);
        assert.notEqual(res.status, 200, label);
        if (typeof body.token === 'string' && body.token.length > 8) {
          assert.ok(!JSON.stringify(res.body).includes(body.token), `${label} response echoed the token`);
        }
      }
    }
  });

  test('host headers cannot influence any invite URL', async () => {
    const alice = await signup(app, 'sec06alice');
    const res = await request(app)
      .post('/api/invites')
      .set(auth(alice))
      .set('Host', 'evil.example')
      .set('X-Forwarded-Host', 'evil.example')
      .set('X-Forwarded-Proto', 'https')
      .set('Forwarded', 'host=evil.example;proto=https')
      .send({});

    assert.equal(res.status, 201);
    assert.ok(!res.text.includes('evil.example'), 'response leaked the host header');
    assert.ok(!/https?:\/\//i.test(res.text), 'response contains an absolute URL');
    assert.ok(!(res.headers.location || '').includes('evil.example'));
  });

  test('preview and accept responses are non-cacheable and non-indexable', async () => {
    const alice = await signup(app, 'sec07alice');
    const bob = await signup(app, 'sec07bob');
    const invite = await createInvite(app, alice);

    const previewRes = await preview(app, invite.token);
    const acceptRes = await accept(app, bob, invite.token);

    for (const res of [previewRes, acceptRes]) {
      assert.equal(res.status, 200);
      assert.match(String(res.headers['cache-control'] || ''), /no-store/);
      assert.match(String(res.headers['x-robots-tag'] || ''), /noindex/);
      assert.match(String(res.headers['content-type'] || ''), /application\/json/);
      assert.equal(res.headers['set-cookie'], undefined);
    }
  });

  test('token and username payloads cannot inject markup', async () => {
    const alice = await signup(app, 'sec08alice');

    const htmlToken = await preview(app, '<img src=x onerror=alert(1)>');
    assert.equal(htmlToken.status, 410);
    assert.equal(htmlToken.body.state, 'invalid');
    assert.ok(!htmlToken.text.includes('<img'));

    const badName = '<script>alert(1)</script>';
    const badSignup = await request(app)
      .post('/api/auth/signup')
      .send({ username: badName, password: PASSWORD, email: 'sec08bad@example.com' });
    assert.equal(badSignup.status, 400);

    const badPatch = await request(app)
      .patch('/api/account')
      .set(auth(alice))
      .send({ username: badName });
    assert.equal(badPatch.status, 400);
  });

  test('avatar URLs are normalized or rejected, never stored raw', async () => {
    const alice = await signup(app, 'sec08avatar');
    const avatarPayload = 'https://evil.com/a.png" onerror="alert(1)';

    const patched = await request(app)
      .patch('/api/account')
      .set(auth(alice))
      .send({ avatar: avatarPayload });
    assert.ok(patched.status === 200 || patched.status === 400, `avatar PATCH: ${patched.status}`);
    if (patched.status === 200) {
      const stored = (await User.findById(alice.user.id).lean()).avatar || '';
      for (const value of [patched.body.user.avatar || '', stored]) {
        assert.ok(!value.includes('"'), 'avatar must not contain a quote');
        assert.ok(!/\s/.test(value), 'avatar must not contain whitespace');
        assert.ok(!/[<>]/.test(value), 'avatar must not contain markup brackets');
      }
    }
  });

  test('invite rate limits return 429 for create, preview and accept', async () => {
    // The limiter store lives on the app instance, so each operation gets a fresh app.
    const createApp = makeApp({ testRatelimit: true });
    const creator = await signup(createApp, 'sec09create');
    const createStatuses = [];
    for (let i = 0; i < 3; i += 1) {
      const res = await request(createApp).post('/api/invites').set(auth(creator)).send({});
      createStatuses.push(res.status);
    }
    assert.deepEqual(createStatuses, [201, 201, 429], `create: ${createStatuses}`);

    const previewApp = makeApp({ testRatelimit: true });
    const inviter = await signup(previewApp, 'sec09preview');
    const previewInvite = await createInvite(previewApp, inviter);
    const previewStatuses = [];
    for (let i = 0; i < 3; i += 1) {
      const res = await preview(previewApp, previewInvite.token);
      previewStatuses.push(res.status);
    }
    assert.deepEqual(previewStatuses, [200, 200, 429], `preview: ${previewStatuses}`);

    const acceptApp = makeApp({ testRatelimit: true });
    const acceptInviter = await signup(acceptApp, 'sec09accept');
    const acceptRecipient = await signup(acceptApp, 'sec09acceptb');
    const acceptInviteRow = await createInvite(acceptApp, acceptInviter);
    const acceptStatuses = [];
    for (let i = 0; i < 3; i += 1) {
      const res = await accept(acceptApp, acceptRecipient, acceptInviteRow.token);
      acceptStatuses.push(res.status);
    }
    assert.deepEqual(acceptStatuses, [200, 200, 429], `accept: ${acceptStatuses}`);
  });

  test('tokenHash is unique, expiresAt has a TTL index, and the hash is hidden by default', async () => {
    await Invite.init();
    const indexes = await Invite.collection.indexes();

    const tokenIndex = indexes.find((idx) => idx.key && idx.key.tokenHash === 1);
    assert.ok(tokenIndex, 'tokenHash index exists');
    assert.equal(tokenIndex.unique, true, 'tokenHash index is unique');

    const ttlIndex = indexes.find((idx) => idx.key && idx.key.expiresAt === 1);
    assert.ok(ttlIndex, 'expiresAt index exists');
    assert.equal(ttlIndex.expireAfterSeconds, 0, 'expiresAt is a TTL index');

    const alice = await signup(app, 'sec10alice');
    const invite = await createInvite(app, alice);

    const plain = await Invite.findById(invite.id);
    assert.equal(plain.tokenHash, undefined, 'tokenHash must be select:false');

    const selected = await Invite.findById(invite.id).select('+tokenHash').lean();
    assert.equal(selected.tokenHash, sha256(invite.token));
  });

  test('invite bodies over 2 KB are rejected by the route parser without a 5xx', async () => {
    const alice = await signup(app, 'sec11alice');
    const jsonBody = JSON.stringify({ token: 'a'.repeat(4096) });
    const formBody = `token=${'a'.repeat(4096)}`;

    // Normal bodies with Content-Length (the invite content-length guard).
    const normal = [
      await request(app).post('/api/invites/preview').send({ token: 'a'.repeat(4096) }),
      await request(app).post('/api/invites/accept').set(auth(alice)).send({ token: 'a'.repeat(4096) })
    ];
    for (const res of normal) {
      assert.ok([400, 413].includes(res.status), `expected 400/413, got ${res.status}`);
      assert.match(String(res.headers['content-type'] || ''), /application\/json/);
      assert.ok(res.status < 500);
    }

    // Chunked bodies have no Content-Length, so only the route parsers can reject them.
    const rawApp = makeApp();
    const server = http.createServer(rawApp);
    await new Promise((resolve) => server.listen(0, resolve));
    const port = server.address().port;
    try {
      const chunkedRequests = [
        [
          'chunked JSON preview',
          { path: '/api/invites/preview', headers: { 'content-type': 'application/json' }, body: jsonBody }
        ],
        [
          'chunked form preview',
          {
            path: '/api/invites/preview',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: formBody
          }
        ],
        [
          'chunked JSON accept',
          {
            path: '/api/invites/accept',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${alice.token}`
            },
            body: jsonBody
          }
        ]
      ];

      for (const [label, requestOptions] of chunkedRequests) {
        const res = await rawHttp(port, {
          ...requestOptions,
          headers: { ...requestOptions.headers, 'transfer-encoding': 'chunked' }
        });
        assert.ok(
          [400, 413].includes(res.status),
          `${label}: expected 400/413, got ${res.status} ${res.text}`
        );
        assert.match(String(res.headers['content-type'] || ''), /application\/json/, label);
        assert.ok(res.status < 500, label);
      }
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  test('the global user directory is gone and profiles are connection-gated', async () => {
    const alice = await signup(app, 'sec12alice');
    const stranger = await signup(app, 'sec12stranger');

    const directory = await request(app).get('/api/users').set(auth(alice));
    assert.equal(directory.status, 404);

    const profile = await request(app)
      .get(`/api/users/${alice.user.id}`)
      .set(auth(stranger));
    assert.equal(profile.status, 403);
  });

  test('socket typing is gated on a connection', async () => {
    const socketApp = makeApp();
    const server = http.createServer(socketApp);
    const io = new Server(server, { cors: { origin: '*' } });
    socketApp.set('io', io);
    initSockets(io);
    await new Promise((resolve) => server.listen(0, resolve));
    const port = server.address().port;

    const alice = await signup(socketApp, 'sec13alice');
    const bob = await signup(socketApp, 'sec13bob');

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    let clientA2;

    try {
      await Promise.all([
        new Promise((resolve) => clientA.on('connect', resolve)),
        new Promise((resolve) => clientB.on('connect', resolve))
      ]);

      const heardBefore = [];
      clientB.on('typing', (event) => heardBefore.push(event));
      clientA.emit('typing', { to: bob.user.id, state: true });
      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.equal(heardBefore.length, 0, 'stranger typing must not relay');

      const invite = await createInvite(socketApp, alice);
      assert.equal((await accept(socketApp, bob, invite.token)).status, 200);
      clientA.close();

      clientA2 = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
      await new Promise((resolve) => clientA2.on('connect', resolve));

      const heardAfter = new Promise((resolve) => clientB.once('typing', resolve));
      clientA2.emit('typing', { to: bob.user.id, state: true });
      const event = await Promise.race([
        heardAfter,
        new Promise((resolve) => setTimeout(() => resolve(null), 2000))
      ]);
      assert.ok(event, 'connected typing should relay');
      assert.equal(event.from, alice.user.id);
    } finally {
      clientA.close();
      if (clientA2) clientA2.close();
      clientB.close();
      await new Promise((resolve) => io.close(resolve));
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
