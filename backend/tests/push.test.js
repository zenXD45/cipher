import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import config from '../config/index.js';
import {
  connectTestDb,
  closeTestDb,
  makeApp,
  signup,
  attachKey,
  fakeSpki,
  sealedOverload,
  spkiFingerprint,
  connectPair
} from './helpers.js';
import { PushSubscription } from '../models/PushSubscription.js';
import { Device } from '../models/Device.js';
import { makeIdentity, makeDevice, makeDeviceList, signRequest } from './deviceFixtures.js';
import { storeStatement } from '../utils/deviceLists.js';
import { setPushSender, resetPushSender } from '../utils/push.js';

let app;

const PASSWORD = 'Password-1234';
const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (user) => ({ Authorization: `Bearer ${user.token}` });
const endpointFor = (name) => `https://push.example.test/send/${name}`;
const validKeys = () => ({ p256dh: 'BOr8_test_p256dh_key', auth: 'test_auth_key' });

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

async function bootstrapUser(username) {
  const reg = await signup(app, username);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const approver = makeDevice(userId, identityResult, 'Primary');
  const { statement, signature } = makeDeviceList(userId, identityResult, [approver], 1);
  const res = await request(app)
    .post('/api/identity/bootstrap')
    .set(auth(reg))
    .send({
      bootstrapToken: reg.bootstrapToken,
      identity: publicIdentityPayload(identityResult.identity),
      device: {
        deviceId: approver.device.deviceId,
        name: 'Primary',
        messageSpki: approver.device.messageSpki,
        signSpki: approver.device.signSpki,
        certificate: approver.device.certificate
      },
      deviceList: statement,
      statementSignature: signature
    });
  assert.equal(res.status, 201);
  return { reg, userId, identityResult, approver };
}

function signedSubscribe(user, device, body, path = '/api/push/subscribe') {
  const raw = JSON.stringify(body);
  return request(app)
    .post(path)
    .set(auth(user))
    .set(signRequest(device, 'POST', path, raw))
    .set('content-type', 'application/json')
    .send(raw);
}

function subscribe(user, body) {
  return request(app).post('/api/push/subscribe').set(auth(user)).send(body);
}

function unsubscribe(user, body) {
  return request(app).delete('/api/push/subscribe').set(auth(user)).send(body);
}

async function waitFor(fn, timeout = 3000) {
  const start = Date.now();
  for (;;) {
    if (await fn()) return;
    if (Date.now() - start > timeout) throw new Error('timed out waiting for condition');
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

async function keyedPair(a, b) {
  const alice = await signup(app, a);
  const bob = await signup(app, b);
  const bobKey = fakeSpki();
  await attachKey(app, alice.token, fakeSpki());
  await attachKey(app, bob.token, bobKey);
  await connectPair(app, alice, bob);
  return { alice, bob, bobFingerprint: spkiFingerprint(bobKey) };
}

function sendMessage(from, to, keyId) {
  return request(app)
    .post(`/api/messages/${to.user.id}`)
    .set(auth(from))
    .send({
      forSender: sealedOverload(),
      forRecipient: sealedOverload(),
      keyId,
      nonce: Buffer.alloc(16).toString('base64')
    });
}

describe('push notifications', () => {
  before(async () => {
    await connectTestDb();
    config.vapidPublicKey = 'test-vapid-public-key';
    config.vapidPrivateKey = 'test-vapid-private-key';
    config.vapidSubject = 'mailto:push-test@example.com';
    config.pushEnabled = true;
    app = makeApp();
  });

  after(async () => {
    resetPushSender();
    await closeTestDb();
  });

  test('push endpoints require authentication', async () => {
    const publicKey = await request(app).get('/api/push/public-key');
    assert.equal(publicKey.status, 401);

    const create = await request(app)
      .post('/api/push/subscribe')
      .send({ endpoint: endpointFor('unauth-create'), keys: validKeys() });
    assert.equal(create.status, 401);

    const remove = await request(app)
      .delete('/api/push/subscribe')
      .send({ endpoint: endpointFor('unauth-remove') });
    assert.equal(remove.status, 401);

    assert.equal(
      await PushSubscription.countDocuments({ endpoint: endpointFor('unauth-create') }),
      0
    );
  });

  test('public key reports enabled and the disabled path', async () => {
    const user = await signup(app, 'pushkey');

    const enabled = await request(app).get('/api/push/public-key').set(auth(user));
    assert.equal(enabled.status, 200);
    assert.deepEqual(enabled.body, {
      enabled: true,
      publicKey: 'test-vapid-public-key'
    });
    assert.equal(JSON.stringify(enabled.body).includes('test-vapid-private-key'), false);

    const saved = {
      pushEnabled: config.pushEnabled,
      vapidPublicKey: config.vapidPublicKey,
      vapidPrivateKey: config.vapidPrivateKey,
      vapidSubject: config.vapidSubject
    };
    config.pushEnabled = false;
    config.vapidPublicKey = '';
    config.vapidPrivateKey = '';
    config.vapidSubject = '';
    try {
      const disabled = await request(app).get('/api/push/public-key').set(auth(user));
      assert.equal(disabled.status, 200);
      assert.deepEqual(disabled.body, { enabled: false, publicKey: null });
    } finally {
      Object.assign(config, saved);
    }
  });

  test('subscribe validates endpoint and keys', async () => {
    const user = await signup(app, 'pushvalid');
    const base = { endpoint: endpointFor('valid'), keys: validKeys() };

    const http = await subscribe(user, { ...base, endpoint: 'http://push.example.test/x' });
    assert.equal(http.status, 400);

    const notAUrl = await subscribe(user, { ...base, endpoint: 'not a url' });
    assert.equal(notAUrl.status, 400);

    const oversized = await subscribe(user, {
      ...base,
      endpoint: `https://push.example.test/${'a'.repeat(2048)}`
    });
    assert.equal(oversized.status, 400);

    const missingKeys = await subscribe(user, { endpoint: base.endpoint });
    assert.equal(missingKeys.status, 400);

    const nonString = await subscribe(user, {
      endpoint: base.endpoint,
      keys: { p256dh: 123, auth: true }
    });
    assert.equal(nonString.status, 400);

    const oversizedP256dh = await subscribe(user, {
      ...base,
      keys: { p256dh: 'a'.repeat(257), auth: 'test_auth_key' }
    });
    assert.equal(oversizedP256dh.status, 400);

    const oversizedAuth = await subscribe(user, {
      ...base,
      keys: { p256dh: 'test_p256dh_key', auth: 'a'.repeat(129) }
    });
    assert.equal(oversizedAuth.status, 400);

    assert.equal(await PushSubscription.countDocuments({ endpoint: base.endpoint }), 0);

    const ok = await subscribe(user, base);
    assert.equal(ok.status, 201);
    assert.deepEqual(ok.body, { ok: true });

    const row = await PushSubscription.findOne({ endpoint: base.endpoint }).lean();
    assert.ok(row);
    assert.equal(String(row.userId), user.user.id);
    assert.equal(row.keys.p256dh, base.keys.p256dh);
    assert.equal(row.keys.auth, base.keys.auth);
  });

  test('subscriptions are isolated per user and shared endpoints stay separate', async () => {
    const alice = await signup(app, 'pushisoalice');
    const bob = await signup(app, 'pushisobob');
    const aliceEndpoint = endpointFor('iso-alice');
    const bobEndpoint = endpointFor('iso-bob');

    assert.equal((await subscribe(alice, { endpoint: aliceEndpoint, keys: validKeys() })).status, 201);
    assert.equal((await subscribe(bob, { endpoint: bobEndpoint, keys: validKeys() })).status, 201);

    const bobDeletesAlice = await unsubscribe(bob, { endpoint: aliceEndpoint });
    assert.equal(bobDeletesAlice.status, 200);
    assert.ok(await PushSubscription.exists({ endpoint: aliceEndpoint, userId: alice.user.id }));
    assert.equal(await PushSubscription.countDocuments({ endpoint: aliceEndpoint }), 1);

    const aliceDeletesBob = await unsubscribe(alice, { endpoint: bobEndpoint });
    assert.equal(aliceDeletesBob.status, 200);
    assert.ok(await PushSubscription.exists({ endpoint: bobEndpoint, userId: bob.user.id }));
    assert.equal(await PushSubscription.countDocuments({ endpoint: bobEndpoint }), 1);

    const replacementKeys = { p256dh: 'duplicate_p256dh', auth: 'duplicate_auth' };
    const duplicate = await subscribe(alice, {
      endpoint: aliceEndpoint,
      keys: replacementKeys
    });
    assert.equal(duplicate.status, 201);
    assert.deepEqual(duplicate.body, { ok: true });
    assert.equal(await PushSubscription.countDocuments({ endpoint: aliceEndpoint }), 1);
    const updated = await PushSubscription.findOne({ endpoint: aliceEndpoint }).lean();
    assert.equal(updated.keys.p256dh, replacementKeys.p256dh);
    assert.equal(String(updated.userId), alice.user.id);

    const shared = await subscribe(bob, { endpoint: aliceEndpoint, keys: validKeys() });
    assert.equal(shared.status, 201);
    assert.deepEqual(shared.body, { ok: true });
    assert.equal(await PushSubscription.countDocuments({ endpoint: aliceEndpoint }), 2);

    const aliceRow = await PushSubscription.findOne({
      endpoint: aliceEndpoint,
      userId: alice.user.id
    }).lean();
    const bobRow = await PushSubscription.findOne({
      endpoint: aliceEndpoint,
      userId: bob.user.id
    }).lean();
    assert.ok(aliceRow, 'alice keeps her own row for the shared endpoint');
    assert.ok(bobRow, 'bob gets his own row for the shared endpoint');
    assert.equal(aliceRow.keys.p256dh, replacementKeys.p256dh);
    assert.equal(bobRow.keys.p256dh, validKeys().p256dh);
    assert.equal(JSON.stringify(shared.body).includes(alice.user.id), false);

    const bobDropsShared = await unsubscribe(bob, { endpoint: aliceEndpoint });
    assert.equal(bobDropsShared.status, 200);
    assert.equal(await PushSubscription.countDocuments({ endpoint: aliceEndpoint }), 1);
    assert.ok(
      await PushSubscription.exists({ endpoint: aliceEndpoint, userId: alice.user.id })
    );
  });

  test('message send pushes a generic payload to the recipient only', async () => {
    const { alice, bob, bobFingerprint } = await keyedPair('pushmsgalice', 'pushmsgbob');
    const aliceEndpoint = endpointFor('msg-alice');
    const bobEndpoint = endpointFor('msg-bob');
    await subscribe(alice, { endpoint: aliceEndpoint, keys: validKeys() });
    await subscribe(bob, { endpoint: bobEndpoint, keys: validKeys() });

    const calls = [];
    setPushSender(async (subscription, payload) => {
      calls.push({ subscription, payload });
    });

    const sent = await sendMessage(alice, bob, bobFingerprint);
    assert.equal(sent.status, 201);

    await waitFor(() => calls.length > 0);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].subscription.endpoint, bobEndpoint);

    const payload = JSON.parse(calls[0].payload);
    assert.deepEqual(payload, { title: 'Cipher', body: 'New sealed message' });

    const wire = calls[0].payload;
    for (const forbidden of [
      alice.user.username,
      bob.user.username,
      sent.body.message.id,
      sent.body.message.payload.forRecipient.ct,
      sent.body.message.payload.forSender.ct,
      String(alice.user.id),
      String(bob.user.id)
    ]) {
      assert.equal(wire.includes(forbidden), false, `payload leaked ${forbidden}`);
    }
    assert.equal(/"(ct|iv|payload|sender|recipient|keyId)"/.test(wire), false);
  });

  test('push delivery removes subscriptions on 404 and 410', async () => {
    const { alice, bob, bobFingerprint } = await keyedPair('pushgonealice', 'pushgonebob');
    const goneEndpoint = endpointFor('gone-410');
    const missingEndpoint = endpointFor('gone-404');
    await subscribe(bob, { endpoint: goneEndpoint, keys: validKeys() });
    await subscribe(bob, { endpoint: missingEndpoint, keys: validKeys() });

    setPushSender(async (subscription) => {
      const error = new Error('push service rejected the subscription');
      error.statusCode = subscription.endpoint === goneEndpoint ? 410 : 404;
      throw error;
    });

    const sent = await sendMessage(alice, bob, bobFingerprint);
    assert.equal(sent.status, 201);

    await waitFor(
      async () =>
        (await PushSubscription.countDocuments({
          endpoint: { $in: [goneEndpoint, missingEndpoint] }
        })) === 0
    );
  });

  test('unsubscribe removes only the caller subscription', async () => {
    const user = await signup(app, 'pushunsub');
    const endpoint = endpointFor('unsub');
    await subscribe(user, { endpoint, keys: validKeys() });

    const malformed = await unsubscribe(user, { endpoint: 'http://push.example.test/x' });
    assert.equal(malformed.status, 400);

    const removed = await unsubscribe(user, { endpoint });
    assert.equal(removed.status, 200);
    assert.deepEqual(removed.body, { ok: true });
    assert.equal(await PushSubscription.countDocuments({ endpoint }), 0);

    const again = await unsubscribe(user, { endpoint });
    assert.equal(again.status, 200);
  });

  test('account deletion removes that user subscriptions', async () => {
    const user = await signup(app, 'pushdelete');
    const endpoint = endpointFor('delete-account');
    await subscribe(user, { endpoint, keys: validKeys() });
    assert.equal(await PushSubscription.countDocuments({ userId: user.user.id }), 1);

    const deleted = await request(app)
      .delete('/api/account')
      .set(auth(user))
      .send({ password: PASSWORD });
    assert.equal(deleted.status, 200);
    assert.equal(await PushSubscription.countDocuments({ userId: user.user.id }), 0);
  });

  test('push subscribe requires the certified device, records it, and revocation deletes its rows', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser(`pushdev${uniq()}`);
    const endpoint = endpointFor('device-scope');

    // An identity account cannot subscribe with a bare JWT.
    const unsigned = await subscribe(reg, { endpoint, keys: validKeys() });
    assert.equal(unsigned.status, 401);
    assert.equal(await PushSubscription.countDocuments({ endpoint }), 0);

    // A pending device cannot subscribe either.
    const pending = makeDevice(userId, identityResult, 'Pending phone');
    pending.device.status = 'pending';
    pending.device.expiresAt = new Date(Date.now() + 60_000);
    await Device.create(pending.device);
    const pendingRes = await signedSubscribe(reg, pending, { endpoint, keys: validKeys() });
    assert.equal(pendingRes.status, 403);
    assert.equal(await PushSubscription.countDocuments({ endpoint }), 0);

    // The certified device's signed subscription is recorded against it.
    const primary = await signedSubscribe(reg, approver, { endpoint, keys: validKeys() });
    assert.equal(primary.status, 201);
    let row = await PushSubscription.findOne({ endpoint }).lean();
    assert.equal(row.deviceId, approver.device.deviceId);
    assert.equal(await PushSubscription.countDocuments({ endpoint }), 1);

    // A second certified device gets its own scoped row.
    const second = makeDevice(userId, identityResult, 'Phone');
    second.device.certifiedEpoch = 2;
    await Device.create(second.device);
    const list2 = makeDeviceList(userId, identityResult, [approver, second], 2);
    await storeStatement(userId, list2.statement, list2.signature);

    const secondEndpoint = endpointFor('device-scope-2');
    const secondRes = await signedSubscribe(reg, second, {
      endpoint: secondEndpoint,
      keys: validKeys()
    });
    assert.equal(secondRes.status, 201);
    row = await PushSubscription.findOne({ endpoint: secondEndpoint }).lean();
    assert.equal(row.deviceId, second.device.deviceId);

    // Revoking the second device removes only its rows; the primary survives.
    const revokedSecond = {
      device: { ...second.device, status: 'revoked' }
    };
    const list3 = makeDeviceList(userId, identityResult, [approver, revokedSecond], 3);
    const body = {
      deviceList: list3.statement,
      statementSignature: list3.signature
    };
    const raw = JSON.stringify(body);
    const path = `/api/devices/${second.device.deviceId}`;
    const revoked = await request(app)
      .delete(path)
      .set(auth(reg))
      .set(signRequest(approver, 'DELETE', path, raw))
      .set('content-type', 'application/json')
      .send(raw);
    assert.equal(revoked.status, 200);

    assert.equal(
      await PushSubscription.countDocuments({ deviceId: second.device.deviceId }),
      0
    );
    assert.ok(
      await PushSubscription.exists({
        endpoint,
        deviceId: approver.device.deviceId
      })
    );
  });
});
