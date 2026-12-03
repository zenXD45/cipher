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
  fakeSpki,
  randBytes,
  sealedOverload,
  spkiFingerprint,
  connectPair
} from './helpers.js';
import initSockets from '../sockets/index.js';
import { User } from '../models/User.js';

async function listen(server) {
  await new Promise((resolve) => server.listen(0, resolve));
  return server.address().port;
}

function closeServer(server, io) {
  return new Promise((resolve) => {
    io.close(() => server.close(resolve));
  });
}

describe('sockets', () => {
  before(async () => {
    await connectTestDb();
  });
  after(closeTestDb);

  test('typing relays from one authenticated client to the peer room', async () => {
    const app = makeApp();
    app.set('io', undefined);
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'socka');
    const bob = await signup(app, 'sockb');
    await connectPair(app, alice, bob);

    // bob must have a key for alice to message him; give bob one
    await fetch(`http://127.0.0.1:${port}/api/auth/keys`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${bob.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ spki: fakeSpki() })
    });

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    await Promise.all([
      new Promise((r) => clientA.on('connect', r)),
      new Promise((r) => clientB.on('connect', r))
    ]);

    const typingHeard = new Promise((r) => clientB.once('typing', (e) => r(e)));
    clientA.emit('typing', { to: bob.user.id, state: true });
    const event = await typingHeard;
    assert.equal(event.from, alice.user.id);
    assert.equal(event.state, true);

    clientA.close();
    clientB.close();
    await closeServer(server, io);
  });

  test('socket handshake rejects a deleted account', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'gonea');
    await User.deleteOne({ _id: alice.user.id });

    const client = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const error = await new Promise((r) => client.on('connect_error', r));
    assert.equal(error.message, 'Account no longer exists');
    client.close();
    await new Promise((r) => io.close(r));
    await new Promise((r) => server.close(r));
  });

  test('typing with an invalid recipient id relays nothing', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'sockc');
    const bob = await signup(app, 'sockd');

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    await Promise.all([
      new Promise((r) => clientA.on('connect', r)),
      new Promise((r) => clientB.on('connect', r))
    ]);

    const heard = [];
    clientB.on('typing', (e) => heard.push(e));
    clientA.emit('typing', { to: 'not-an-object-id', state: true });
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(heard.length, 0);

    clientA.close();
    clientB.close();
    await closeServer(server, io);
  });

  test('typing from an unconnected user is not relayed', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'sockg');
    const bob = await signup(app, 'sockh');

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    await Promise.all([
      new Promise((r) => clientA.on('connect', r)),
      new Promise((r) => clientB.on('connect', r))
    ]);

    const heard = [];
    clientB.on('typing', (e) => heard.push(e));
    clientA.emit('typing', { to: bob.user.id, state: true });
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(heard.length, 0);

    clientA.close();
    clientB.close();
    await closeServer(server, io);
  });

  test('typing bursts are rate limited to 15 per second', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'socke');
    const bob = await signup(app, 'sockf');
    await connectPair(app, alice, bob);

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    try {
      await Promise.all([
        new Promise((r) => clientA.on('connect', r)),
        new Promise((r) => clientB.on('connect', r))
      ]);

      // Each event does an access + settings lookup, so a 200-event burst can
      // span more than a second under load. Assert the rolling-window invariant
      // instead of a fixed total, and wait for the burst to drain.
      const heard = [];
      clientB.on('typing', () => heard.push(Date.now()));
      for (let i = 0; i < 200; i += 1) clientA.emit('typing', { to: bob.user.id, state: true });

      const start = Date.now();
      let last = -1;
      while ((heard.length === 0 || heard.length !== last) && Date.now() - start < 10_000) {
        last = heard.length;
        await new Promise((r) => setTimeout(r, 250));
      }
      assert.ok(heard.length > 0, 'first events should still relay');

      let maxInWindow = 0;
      for (let i = 0; i < heard.length; i += 1) {
        let count = 0;
        for (let j = i; j < heard.length && heard[j] - heard[i] < 1000; j += 1) count += 1;
        maxInWindow = Math.max(maxInWindow, count);
      }
      assert.ok(maxInWindow <= 15, `expected at most 15 relays per rolling second, got ${maxInWindow}`);
    } finally {
      clientA.close();
      clientB.close();
      await closeServer(server, io);
    }
  });

  test('sending a message pushes a live message:new event to both rooms', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'livea');
    const bob = await signup(app, 'liveb');
    await connectPair(app, alice, bob);
    const bobSpki = fakeSpki();
    await fetch(`http://127.0.0.1:${port}/api/auth/keys`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${bob.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ spki: bobSpki })
    });

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    await Promise.all([
      new Promise((r) => clientA.on('connect', r)),
      new Promise((r) => clientB.on('connect', r))
    ]);
    const bHeard = new Promise((r) => clientB.once('message:new', (m) => r(m)));

    const res = await fetch(`http://127.0.0.1:${port}/api/messages/${bob.user.id}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${alice.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        forSender: sealedOverload(),
        forRecipient: sealedOverload(),
        keyId: spkiFingerprint(bobSpki),
        nonce: randBytes(16).toString('base64')
      })
    });
    try {
      assert.equal(res.status, 201);
      const received = await Promise.race([bHeard, new Promise((r) => setTimeout(() => r(null), 3000))]);
      assert.ok(received, 'recipient should receive live message:new');
      assert.equal(received.payload.forRecipient.alg, 'AES-GCM');
    } finally {
      clientA.close();
      clientB.close();
      await closeServer(server, io);
    }
  });

  test('socket handshake rejects a missing token', async () => {
    const server = http.createServer(makeApp());
    const io = new Server(server, { cors: { origin: '*' } });
    initSockets(io);
    const port = await listen(server);
    const client = ioc(`http://127.0.0.1:${port}`, { auth: {} });
    const error = await new Promise((r) => client.on('connect_error', r));
    assert.equal(error.message, 'You must be signed in');
    client.close();
    await new Promise((r) => io.close(r));
    await new Promise((r) => server.close(r));
  });

  test('key rotation reaches peers once, never strangers, and skips unchanged re-uploads', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'key-a');
    const bob = await signup(app, 'key-b');
    const stranger = await signup(app, 'key-c');
    await connectPair(app, alice, bob);

    const firstSpki = fakeSpki();
    const initial = await request(app)
      .put('/api/auth/keys')
      .set('Authorization', `Bearer ${bob.token}`)
      .send({ spki: firstSpki });
    assert.equal(initial.status, 201);

    const clientA = ioc(`http://127.0.0.1:${port}`, { auth: { token: alice.token } });
    const clientC = ioc(`http://127.0.0.1:${port}`, { auth: { token: stranger.token } });
    await Promise.all([
      new Promise((r) => clientA.on('connect', r)),
      new Promise((r) => clientC.on('connect', r))
    ]);

    const heard = [];
    const strangerHeard = [];
    clientA.on('profile:update', (event) => heard.push(event));
    clientC.on('profile:update', (event) => strangerHeard.push(event));

    try {
      const rotatedSpki = fakeSpki();
      const firstEvent = new Promise((r) => clientA.once('profile:update', r));
      const rotated = await request(app)
        .put('/api/auth/keys')
        .set('Authorization', `Bearer ${bob.token}`)
        .send({ spki: rotatedSpki });
      assert.equal(rotated.status, 201);

      const event = await Promise.race([firstEvent, new Promise((r) => setTimeout(() => r(null), 2000))]);
      assert.ok(event, 'connected peer should receive the new key');
      assert.equal(event.id, bob.user.id);
      assert.equal(event.username, bob.user.username);
      assert.equal(event.avatar, '');
      assert.equal(event.publicKey.spki, rotatedSpki);
      assert.equal(event.publicKey.fingerprint, spkiFingerprint(rotatedSpki));

      await new Promise((r) => setTimeout(r, 250));
      assert.equal(strangerHeard.length, 0, 'stranger must not receive key updates');

      const duplicate = await request(app)
        .put('/api/auth/keys')
        .set('Authorization', `Bearer ${bob.token}`)
        .send({ spki: rotatedSpki });
      assert.equal(duplicate.status, 201);
      await new Promise((r) => setTimeout(r, 300));
      assert.equal(heard.length, 1, 're-uploading the same key must not emit again');
    } finally {
      clientA.close();
      clientC.close();
      await closeServer(server, io);
    }
  });

  test('profile changes reach connected peers but not strangers', async () => {
    const app = makeApp();
    const server = http.createServer(app);
    const io = new Server(server, { cors: { origin: '*' } });
    app.set('io', io);
    initSockets(io);
    const port = await listen(server);

    const alice = await signup(app, 'prof-a');
    const bob = await signup(app, 'prof-b');
    const carol = await signup(app, 'prof-c');
    await connectPair(app, alice, bob);

    const clientB = ioc(`http://127.0.0.1:${port}`, { auth: { token: bob.token } });
    const clientC = ioc(`http://127.0.0.1:${port}`, { auth: { token: carol.token } });
    await Promise.all([
      new Promise((r) => clientB.on('connect', r)),
      new Promise((r) => clientC.on('connect', r))
    ]);

    const heard = new Promise((resolve) => clientB.on('profile:update', resolve));
    const strangerHeard = [];
    clientC.on('profile:update', (event) => strangerHeard.push(event));

    const avatar = 'https://example.org/profile-update.png';
    const res = await request(app)
      .patch('/api/account')
      .set('Authorization', `Bearer ${alice.token}`)
      .send({ avatar });

    try {
      assert.equal(res.status, 200);
      const event = await Promise.race([heard, new Promise((r) => setTimeout(() => r(null), 2000))]);
      assert.ok(event, 'connected peer should receive profile:update');
      assert.equal(event.id, alice.user.id);
      assert.equal(event.avatar, avatar);
      await new Promise((r) => setTimeout(r, 250));
      assert.equal(strangerHeard.length, 0, 'stranger must not receive profile updates');
    } finally {
      clientB.close();
      clientC.close();
      await closeServer(server, io);
    }
  });
});