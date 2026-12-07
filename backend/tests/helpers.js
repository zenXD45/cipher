import crypto from 'node:crypto';
import mongoose from 'mongoose';
import request from 'supertest';
import { createApp } from '../app.js';
import { Message } from '../models/Message.js';
import { User } from '../models/User.js';
import { verifyToken } from '../utils/token.js';

export const TEST_DB_URL =
  process.env.TEST_MONGODB_URL || 'mongodb://127.0.0.1:27017/cipher_test';

export async function connectTestDb() {
  mongoose.set('strictQuery', true);
  await mongoose.connect(TEST_DB_URL, { serverSelectionTimeoutMS: 4000 });
  await mongoose.connection.dropDatabase();
}

export async function closeTestDb() {
  await mongoose.disconnect();
}

export function makeApp(overrides = {}) {
  return createApp({ isTest: true, ...overrides });
}

export function randBytes(n) {
  return crypto.randomBytes(n);
}

export function sealedOverload() {
  return { ct: randBytes(16).toString('base64'), iv: randBytes(12).toString('base64'), alg: 'AES-GCM' };
}

export function fakeSpki() {
  return randBytes(294).toString('base64');
}

export function spkiFingerprint(spki) {
  return crypto.createHash('sha256').update(Buffer.from(spki, 'base64')).digest('hex');
}

export async function signup(app, username, password = 'Password-1234') {
  const res = await request(app)
    .post('/api/auth/signup')
    .send({ username, password, email: `${username}@example.com` });
  if (res.status !== 201) throw new Error(`signup ${username} failed: ${res.status} ${res.body?.error}`);
  return res.body;
}

export async function login(app, username, password = 'Password-1234') {
  const res = await request(app).post('/api/auth/login').send({ username, password });
  if (res.status !== 200) throw new Error(`login ${username} failed: ${res.status}`);
  return res.body;
}

// Seeds the legacy activeKey directly: PUT /auth/keys is gone (410), but the
// pre-identity message tests still need a recipient key to seal against.
export async function attachKey(app, token, spki = fakeSpki()) {
  const payload = verifyToken(token);
  if (!payload) throw new Error('attach key failed: invalid token');
  const fingerprint = spkiFingerprint(spki);
  const result = await User.updateOne(
    { _id: payload.sub },
    { $set: { activeKey: { spki, fingerprint, updatedAt: new Date() } } }
  );
  if (result.matchedCount !== 1) throw new Error('attach key failed: no such user');
  return { spki, fingerprint };
}

export function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export async function createInvite(app, user) {
  const res = await request(app)
    .post('/api/invites')
    .set('Authorization', `Bearer ${user.token}`);
  if (res.status !== 201) throw new Error(`create invite failed: ${res.status} ${res.body?.error}`);
  const { id, token, expiresAt } = res.body.invite;
  return { id, token, expiresAt };
}

export async function previewInvite(app, token, userToken) {
  const req = request(app).post('/api/invites/preview').send({ token });
  if (userToken) req.set('Authorization', `Bearer ${userToken}`);
  return req;
}

export async function acceptInvite(app, user, token) {
  return request(app)
    .post('/api/invites/accept')
    .set('Authorization', `Bearer ${user.token}`)
    .send({ token });
}

export async function connectPair(app, a, b) {
  const invite = await createInvite(app, a);
  const res = await acceptInvite(app, b, invite.token);
  if (res.status !== 200) throw new Error(`accept invite failed: ${res.status} ${res.body?.error}`);
  return res.body.peer;
}

export async function seedLegacyMessage(a, b) {
  return Message.create({
    senderId: a.user.id,
    recipientId: b.user.id,
    payload: { forSender: sealedOverload(), forRecipient: sealedOverload() },
    keyId: spkiFingerprint(fakeSpki()),
    nonce: randBytes(16).toString('base64')
  });
}