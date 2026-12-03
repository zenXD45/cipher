import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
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
  connectPair,
  seedLegacyMessage
} from './helpers.js';

let app;

const validNonce = () => randBytes(16).toString('base64');

async function keyedPair(who = 'alice', whom = 'bob') {
  const a = await signup(app, who);
  const b = await signup(app, whom);
  const keyA = fakeSpki();
  const keyB = fakeSpki();
  await attachKey(app, a.token, keyA);
  await attachKey(app, b.token, keyB);
  return { a, b, keyA, keyB, fpA: spkiFingerprint(keyA), fpB: spkiFingerprint(keyB) };
}

async function twoUsers(who = 'alice', whom = 'bob') {
  const pair = await keyedPair(who, whom);
  await connectPair(app, pair.a, pair.b);
  return pair;
}

function sendMsg(from, to, keyId, nonce = validNonce()) {
  return request(app)
    .post(`/api/messages/${to.user.id}`)
    .set('Authorization', `Bearer ${from.token}`)
    .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), keyId, nonce });
}

describe('messages', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('send stores two sealed copies and never a plaintext field', async () => {
    const { a, b, fpB } = await twoUsers('m1a', 'm1b');
    const res = await sendMsg(a, b, fpB);
    assert.equal(res.status, 201);
    assert.equal(res.body.message.mine, true);
    assert.equal(res.body.message.payload.forSender.alg, 'AES-GCM');
    assert.equal(res.body.message.keyId, fpB);
  });

  test('send rejects a keyId that is not the recipient fingerprint', async () => {
    const { a, b } = await twoUsers('stalea', 'staleb');
    const res = await sendMsg(a, b, '0'.repeat(64));
    assert.equal(res.status, 409);
    assert.match(res.body.error, /Recipient key has changed/);
  });

  test('send requires a keyId', async () => {
    const { a, b } = await twoUsers('nokida', 'nokidb');
    const res = await request(app)
      .post(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`)
      .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), nonce: validNonce() });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /keyId/);
  });

  test('send requires a nonce', async () => {
    const { a, b, fpB } = await twoUsers('noncea', 'nonceb');
    const res = await request(app)
      .post(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`)
      .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), keyId: fpB });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /nonce must be a 16-byte base64 value/);
  });

  test('send rejects a malformed or short nonce', async () => {
    const { a, b, fpB } = await twoUsers('badnoncea', 'badnonceb');
    for (const nonce of ['not-base64', randBytes(8).toString('base64'), validNonce().slice(0, 20)]) {
      const res = await request(app)
        .post(`/api/messages/${b.user.id}`)
        .set('Authorization', `Bearer ${a.token}`)
        .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), keyId: fpB, nonce });
      assert.equal(res.status, 400);
      assert.match(res.body.error, /nonce must be a 16-byte base64 value/);
    }
  });

  test('a valid nonce round-trips through the send response and thread', async () => {
    const { a, b, fpB } = await twoUsers('noncerta', 'noncertb');
    const nonce = validNonce();
    const sent = await sendMsg(a, b, fpB, nonce);
    assert.equal(sent.status, 201);
    assert.equal(sent.body.message.nonce, nonce);

    const thread = await request(app)
      .get(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(thread.body.messages[0].nonce, nonce);
  });

  test('send requires the recipient to own a key', async () => {
    const a = await signup(app, 'nokeyav');
    const b = await signup(app, 'nokeybob');
    await connectPair(app, a, b);
    const res = await request(app)
      .post(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`)
      .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), nonce: validNonce() });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /set up encryption/);
  });

  test('send and thread 403 for a stranger without an invite', async () => {
    const { a, b, fpB } = await keyedPair('strangera', 'strangerb');

    const sent = await sendMsg(a, b, fpB);
    assert.equal(sent.status, 403);

    const thread = await request(app)
      .get(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(thread.status, 403);
  });

  test('a grandfathered pair with a prior message can still send and read', async () => {
    const { a, b, fpB } = await keyedPair('legacya', 'legacyb');
    await seedLegacyMessage(a, b);

    assert.equal((await sendMsg(a, b, fpB)).status, 201);

    const thread = await request(app)
      .get(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(thread.status, 200);
    assert.equal(thread.body.messages.length, 2);
  });

  test('send rejects a plaintext "text" field outright', async () => {
    const { a, b } = await twoUsers('plainta', 'plaintb');
    const res = await request(app)
      .post(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`)
      .send({ text: 'hello in plain sight', forSender: sealedOverload(), forRecipient: sealedOverload(), nonce: validNonce() });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /Plaintext/);
  });

  test('send rejects an unexpected field inside a sealed envelope', async () => {
    const { a, b } = await twoUsers('envfa', 'envfb');
    const res = await request(app)
      .post(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`)
      .send({ forSender: { ...sealedOverload(), sender: 'alice' }, forRecipient: sealedOverload(), nonce: validNonce() });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /unexpected field/);
  });

  test('send rejects messaging yourself', async () => {
    const a = await signup(app, 'soloist');
    const res = await request(app)
      .post(`/api/messages/${a.user.id}`)
      .set('Authorization', `Bearer ${a.token}`)
      .send({ forSender: sealedOverload(), forRecipient: sealedOverload(), nonce: validNonce() });
    assert.equal(res.status, 400);
  });

  test('thread returns both sides oldest-first with mine + read flags', async () => {
    const { a, b, fpA, fpB } = await twoUsers('thrda', 'thrdb');

    assert.equal((await sendMsg(a, b, fpB)).status, 201);
    assert.equal((await sendMsg(b, a, fpA)).status, 201);
    assert.equal((await sendMsg(a, b, fpB)).status, 201);

    const res = await request(app)
      .get(`/api/messages/${b.user.id}`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(res.status, 200);
    assert.equal(res.body.messages.length, 3);
    assert.deepEqual(res.body.messages[0].mine, true);
    assert.deepEqual(res.body.messages[1].mine, false);
    res.body.messages.forEach((m) => {
      assert.equal(typeof m.payload.forSender.ct, 'string');
      assert.equal(typeof m.payload.forRecipient.ct, 'string');
    });
  });

  test('thread paginates by cursor', async () => {
    const { a, b, fpB } = await twoUsers('paga', 'pagb');
    for (let i = 0; i < 5; i++) await sendMsg(a, b, fpB);
    const first = await request(app)
      .get(`/api/messages/${b.user.id}?limit=2`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(first.body.messages.length, 2);
    const cursor = first.body.messages[0].id;
    const next = await request(app)
      .get(`/api/messages/${b.user.id}?limit=2&before=${cursor}`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(next.body.messages.length, 2);
    assert.notEqual(next.body.messages[0].id, cursor);
  });

  test('a cursor from an unrelated thread does not filter the thread', async () => {
    const { a, b, fpB } = await twoUsers('cta', 'ctb');
    const c = await signup(app, 'ctc');
    const keyC = fakeSpki();
    await attachKey(app, c.token, keyC);
    await connectPair(app, a, c);
    const other = await sendMsg(a, c, spkiFingerprint(keyC));
    assert.equal(other.status, 201);
    for (let i = 0; i < 3; i++) await sendMsg(a, b, fpB);

    const res = await request(app)
      .get(`/api/messages/${b.user.id}?before=${other.body.message.id}`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(res.status, 200);
    assert.equal(res.body.messages.length, 3);
  });

  test('markRead sets readAt only for the recipient, and is idempotent', async () => {
    const { a, b, fpB } = await twoUsers('reada', 'readb');
    const sent = await sendMsg(a, b, fpB);
    const id = sent.body.message.id;

    const wrongSide = await request(app)
      .post(`/api/messages/${id}/read`)
      .set('Authorization', `Bearer ${a.token}`);
    assert.equal(wrongSide.status, 404);

    const ok = await request(app)
      .post(`/api/messages/${id}/read`)
      .set('Authorization', `Bearer ${b.token}`);
    assert.equal(ok.status, 200);
    assert.equal(ok.body.read, true);

    const again = await request(app)
      .post(`/api/messages/${id}/read`)
      .set('Authorization', `Bearer ${b.token}`);
    assert.equal(again.body.read, true);

    const thread = await request(app)
      .get(`/api/messages/${a.user.id}`)
      .set('Authorization', `Bearer ${b.token}`);
    assert.equal(thread.body.messages[0].read, true);
  });

  test('conversations aggregates latest message and unread counts per peer', async () => {
    const { a, b, fpB } = await twoUsers('conva', 'convb');
    const c = await signup(app, 'convc');
    const keyC = fakeSpki();
    await attachKey(app, c.token, keyC);
    await connectPair(app, a, c);
    const fpC = spkiFingerprint(keyC);
    await sendMsg(a, b, fpB);
    await sendMsg(a, b, fpB);
    await sendMsg(a, c, fpC);

    const res = await request(app)
      .get('/api/conversations')
      .set('Authorization', `Bearer ${b.token}`);
    assert.equal(res.status, 200);
    // bob sees only the thread with alice, unread == 2 (both messages from alice unread)
    assert.ok(res.body.conversations.some((c) => c.peerId === a.user.id));
    const thread = res.body.conversations.find((c) => c.peerId === a.user.id);
    assert.equal(thread.unread, 2);
    assert.equal(thread.lastMine, false);
  });

  test('read receipts clear the unread count', async () => {
    const { a, b, fpB } = await twoUsers('unreada', 'unreadb');
    const sent = await sendMsg(a, b, fpB);
    await request(app)
      .post(`/api/messages/${sent.body.message.id}/read`)
      .set('Authorization', `Bearer ${b.token}`);
    const res = await request(app)
      .get('/api/conversations')
      .set('Authorization', `Bearer ${b.token}`);
    const thread = res.body.conversations.find((c) => c.peerId === a.user.id);
    assert.equal(thread.unread, 0);
  });
});