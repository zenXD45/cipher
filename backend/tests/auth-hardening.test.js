import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import { User } from '../models/User.js';
import config from '../config/index.js';

let app;

const originalFetch = globalThis.fetch;
const originalClientId = config.googleClientId;
const originalClientSecret = config.googleClientSecret;

function mockTokeninfo(profile) {
  globalThis.fetch = async () => ({ ok: true, json: async () => profile });
}

function googleProfile(overrides = {}) {
  return {
    aud: 'test-client',
    iss: 'https://accounts.google.com',
    email_verified: 'true',
    email: 'newgoogle@example.com',
    sub: 'google-sub-1',
    ...overrides
  };
}

describe('auth hardening', () => {
  before(async () => {
    await connectTestDb();
    config.googleClientId = 'test-client';
    config.googleClientSecret = 'test-secret';
    app = makeApp();
  });

  after(async () => {
    globalThis.fetch = originalFetch;
    config.googleClientId = originalClientId;
    config.googleClientSecret = originalClientSecret;
    await closeTestDb();
  });

  test('login with an empty body returns 400 instead of hanging', async () => {
    const res = await request(app).post('/api/auth/login').send({});
    assert.equal(res.status, 400);
  });

  test('login rejects a non-string username', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ username: { $ne: null }, password: 'Password-1234' });
    assert.equal(res.status, 400);
  });

  test('login rejects a non-string password', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ username: 'someone', password: { $ne: null } });
    assert.equal(res.status, 400);
  });

  test('google login rejects an unverified email', async () => {
    mockTokeninfo(googleProfile({ email_verified: 'false' }));
    const res = await request(app)
      .post('/api/auth/google')
      .send({ credential: 'fake-token' });
    assert.equal(res.status, 401);
    assert.equal(await User.exists({ googleId: 'google-sub-1' }), null);
  });

  test('google login rejects a foreign issuer', async () => {
    mockTokeninfo(googleProfile({ iss: 'https://evil.example.com' }));
    const res = await request(app)
      .post('/api/auth/google')
      .send({ credential: 'fake-token' });
    assert.equal(res.status, 401);
  });

  test('google login creates a user for a verified new email', async () => {
    mockTokeninfo(googleProfile());
    const res = await request(app)
      .post('/api/auth/google')
      .send({ credential: 'fake-token' });
    assert.equal(res.status, 200);
    const user = await User.findOne({ googleId: 'google-sub-1' });
    assert.ok(user);
    assert.equal(user.email, 'newgoogle@example.com');
    assert.equal(res.body.user.username, user.username);
  });

  test('google login refuses to link an existing password account', async () => {
    const existing = await signup(app, 'gmailexisting');
    mockTokeninfo(googleProfile({ email: 'gmailexisting@example.com', sub: 'google-sub-409' }));
    const res = await request(app)
      .post('/api/auth/google')
      .send({ credential: 'fake-token' });
    assert.equal(res.status, 409);
    const user = await User.findById(existing.user.id);
    assert.equal(user.googleId, undefined);
    assert.equal(await User.exists({ googleId: 'google-sub-409' }), null);
  });

  test('account patch strips an http avatar', async () => {
    const me = await signup(app, 'httpa');
    const res = await request(app)
      .patch('/api/account')
      .set('Authorization', `Bearer ${me.token}`)
      .send({ avatar: 'http://example.com/a.png' });
    assert.equal(res.status, 200);
    assert.equal(res.body.user.avatar, '');
  });

  test('account patch keeps an https avatar', async () => {
    const me = await signup(app, 'httpsa');
    const res = await request(app)
      .patch('/api/account')
      .set('Authorization', `Bearer ${me.token}`)
      .send({ avatar: 'https://example.com/a.png' });
    assert.equal(res.status, 200);
    assert.equal(res.body.user.avatar, 'https://example.com/a.png');
  });
});
