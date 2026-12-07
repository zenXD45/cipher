import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import request from 'supertest';
import { Server } from 'socket.io';
import { io as ioc } from 'socket.io-client';
import { connectTestDb, closeTestDb, makeApp, signup, sealedOverload, createInvite } from './helpers.js';
import initSockets from '../sockets/index.js';
import { User } from '../models/User.js';
import { Message } from '../models/Message.js';
import { Invite } from '../models/Invite.js';
import { Connection } from '../models/Connection.js';
import { connectionPair } from '../utils/access.js';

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
});
