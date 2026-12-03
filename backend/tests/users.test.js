import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup, attachKey, fakeSpki, connectPair } from './helpers.js';

let app;

describe('users', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('GET /api/users is removed', async () => {
    const me = await signup(app, 'nodirectory');
    const res = await request(app).get('/api/users').set('Authorization', `Bearer ${me.token}`);
    assert.equal(res.status, 404);
  });

  test('getUser exposes the public key spki + fingerprint when set', async () => {
    const owner = await signup(app, 'pubkey');
    const spki = fakeSpki();
    await attachKey(app, owner.token, spki);
    const viewer = await signup(app, 'viewer');
    await connectPair(app, owner, viewer);
    const res = await request(app)
      .get(`/api/users/${owner.user.id}`)
      .set('Authorization', `Bearer ${viewer.token}`);
    assert.equal(res.status, 200);
    assert.equal(res.body.user.publicKey.spki, spki);
    assert.equal(res.body.user.hasKey, true);
  });

  test('getUser allows the caller to view themselves', async () => {
    const me = await signup(app, 'selfview');
    const res = await request(app)
      .get(`/api/users/${me.user.id}`)
      .set('Authorization', `Bearer ${me.token}`);
    assert.equal(res.status, 200);
    assert.equal(res.body.user.username, 'selfview');
  });

  test('getUser 403s for a stranger', async () => {
    const owner = await signup(app, 'privateuser');
    const stranger = await signup(app, 'stranger');
    const res = await request(app)
      .get(`/api/users/${owner.user.id}`)
      .set('Authorization', `Bearer ${stranger.token}`);
    assert.equal(res.status, 403);
  });

  test('getUser 404s for a missing id', async () => {
    const me = await signup(app, 'missingid');
    const res = await request(app)
      .get('/api/users/000000000000000000000000')
      .set('Authorization', `Bearer ${me.token}`);
    assert.equal(res.status, 404);
  });

  test('getUser 404s for an invalid id', async () => {
    const me = await signup(app, 'badid');
    const res = await request(app)
      .get('/api/users/not-an-object-id')
      .set('Authorization', `Bearer ${me.token}`);
    assert.equal(res.status, 404);
    assert.match(res.body.error, /No such user/);
  });

  test('account patch updates username and sanitizes avatar', async () => {
    const me = await signup(app, 'rename');
    const res = await request(app)
      .patch('/api/account')
      .set('Authorization', `Bearer ${me.token}`)
      .send({ username: 'renamed', avatar: 'javascript:x' });
    assert.equal(res.status, 200);
    assert.equal(res.body.user.username, 'renamed');
    assert.equal(res.body.user.avatar, '');
  });

  test('account patch keeps a valid https avatar', async () => {
    const me = await signup(app, 'avatar2');
    const res = await request(app)
      .patch('/api/account')
      .set('Authorization', `Bearer ${me.token}`)
      .send({ avatar: 'https://example.org/a.png' });
    assert.equal(res.status, 200);
    assert.equal(res.body.user.avatar, 'https://example.org/a.png');
  });

  test('account patch rejects a taken username', async () => {
    await signup(app, 'takenone');
    const me = await signup(app, 'taker');
    const res = await request(app)
      .patch('/api/account')
      .set('Authorization', `Bearer ${me.token}`)
      .send({ username: 'takenone' });
    assert.equal(res.status, 409);
  });
});
