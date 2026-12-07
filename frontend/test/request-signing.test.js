import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canon, sha256Hex } from '../src/lib/canonical.js';
import { generateDeviceKeys, verifyCanonical } from '../src/lib/deviceCrypto.js';
import { signDeviceRequest, signSocketHandshake } from '../src/lib/requestSigning.js';

function base64Header(value) {
  assert.match(value, /^[A-Za-z0-9+/]+=*$/);
}

// Rebuild the canonical string from the headers alone, which is what the
// server does; verifying against it proves the signed string, not just shape.
async function requestCanonical({ deviceId, method, path, bodyString, headers, timestamp = headers['x-cipher-timestamp'] }) {
  return canon(
    'cipher-req-v1',
    deviceId,
    method,
    path,
    await sha256Hex(bodyString),
    String(timestamp),
    headers['x-cipher-nonce']
  );
}

test('request signature covers the device, method, path, body and timestamp', async () => {
  const { signKeys } = await generateDeviceKeys();
  const { headers } = await signDeviceRequest({
    deviceId: 'd1',
    method: 'POST',
    path: '/api/x',
    bodyString: '{"a":1}',
    signPrivateKey: signKeys.privateKey
  });

  assert.equal(headers['x-cipher-device'], 'd1');
  base64Header(headers['x-cipher-signature']);
  assert.equal(Number.isInteger(Number(headers['x-cipher-timestamp'])), true);
  assert.notEqual(headers['x-cipher-nonce'], '');

  const signed = await requestCanonical({
    deviceId: 'd1',
    method: 'POST',
    path: '/api/x',
    bodyString: '{"a":1}',
    headers
  });
  assert.equal(await verifyCanonical(signKeys.publicKey, signed, headers['x-cipher-signature']), true);
});

test('a changed method, path, body or timestamp invalidates the request signature', async () => {
  const { signKeys } = await generateDeviceKeys();
  const fields = { deviceId: 'd1', method: 'POST', path: '/api/x', bodyString: '{"a":1}' };
  const { headers } = await signDeviceRequest({ ...fields, signPrivateKey: signKeys.privateKey });

  const variants = [
    { ...fields, method: 'PUT' },
    { ...fields, path: '/api/y' },
    { ...fields, bodyString: '{"a":2}' },
    { ...fields, deviceId: 'd2' }
  ];
  for (const variant of variants) {
    const changed = await requestCanonical({ ...variant, headers });
    assert.equal(await verifyCanonical(signKeys.publicKey, changed, headers['x-cipher-signature']), false);
  }

  const newer = await requestCanonical({
    ...fields,
    headers,
    timestamp: String(Number(headers['x-cipher-timestamp']) + 1)
  });
  assert.equal(await verifyCanonical(signKeys.publicKey, newer, headers['x-cipher-signature']), false);
});

test('socket handshake signature covers device, token hash, timestamp and nonce', async () => {
  const { signKeys } = await generateDeviceKeys();
  const token = 'session-token';
  const handshake = await signSocketHandshake({
    deviceId: 'd1',
    token,
    signPrivateKey: signKeys.privateKey
  });

  assert.equal(handshake.deviceId, 'd1');
  base64Header(handshake.signature);

  const signed = canon(
    'cipher-socket-v1',
    'd1',
    await sha256Hex(token),
    String(handshake.timestamp),
    handshake.nonce
  );
  assert.equal(await verifyCanonical(signKeys.publicKey, signed, handshake.signature), true);

  const otherToken = canon(
    'cipher-socket-v1',
    'd1',
    await sha256Hex('other-token'),
    String(handshake.timestamp),
    handshake.nonce
  );
  assert.equal(await verifyCanonical(signKeys.publicKey, otherToken, handshake.signature), false);
});

test('deviceRequest signs and sends the exact same body bytes', async () => {
  const calls = [];
  const previousWindow = globalThis.window;
  const previousFetch = globalThis.fetch;
  globalThis.window = { localStorage: { getItem: () => 'jwt' }, dispatchEvent() {} };
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };

  try {
    const { signKeys } = await generateDeviceKeys();
    const { api } = await import('../src/lib/api.js');
    const body = { z: 1, a: [1, 2] };

    await api.deviceRequest('/api/x', {
      method: 'POST',
      body,
      deviceId: 'd1',
      signPrivateKey: signKeys.privateKey
    });

    assert.equal(calls.length, 1);
    const sent = calls[0].init.body;
    assert.equal(typeof sent, 'string');
    assert.deepEqual(JSON.parse(sent), body);
    assert.equal(calls[0].init.headers['Content-Type'], 'application/json');

    const headers = calls[0].init.headers;
    const signed = canon(
      'cipher-req-v1',
      'd1',
      'POST',
      '/api/x',
      await sha256Hex(sent),
      String(headers['x-cipher-timestamp']),
      headers['x-cipher-nonce']
    );
    assert.equal(await verifyCanonical(signKeys.publicKey, signed, headers['x-cipher-signature']), true);
  } finally {
    globalThis.window = previousWindow;
    globalThis.fetch = previousFetch;
    if (previousWindow === undefined) delete globalThis.window;
    if (previousFetch === undefined) delete globalThis.fetch;
  }
});

test('threadSigned signs the path without query and sends the query', async () => {  const calls = [];
  const previousWindow = globalThis.window;
  const previousFetch = globalThis.fetch;
  globalThis.window = { localStorage: { getItem: () => 'jwt' }, dispatchEvent() {} };
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return { ok: true, status: 200, json: async () => ({ messages: [] }) };
  };

  try {
    const { signKeys } = await generateDeviceKeys();
    const { api } = await import('../src/lib/api.js');

    await api.threadSigned('peer1', 'm2', 10, {
      deviceId: 'd1',
      signPrivateKey: signKeys.privateKey
    });

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/api/messages/peer1?before=m2&limit=10');
    const headers = calls[0].init.headers;
    const signed = canon(
      'cipher-req-v1',
      'd1',
      'GET',
      '/api/messages/peer1',
      await sha256Hex(''),
      String(headers['x-cipher-timestamp']),
      headers['x-cipher-nonce']
    );
    assert.equal(await verifyCanonical(signKeys.publicKey, signed, headers['x-cipher-signature']), true);
  } finally {
    globalThis.window = previousWindow;
    globalThis.fetch = previousFetch;
    if (previousWindow === undefined) delete globalThis.window;
    if (previousFetch === undefined) delete globalThis.fetch;
  }
});

test('subscribePush signs a certified device that has no local identity keys', async () => {
  const calls = [];
  const previousWindow = globalThis.window;
  const previousFetch = globalThis.fetch;
  globalThis.window = { localStorage: { getItem: () => 'jwt' }, dispatchEvent() {} };
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return { ok: true, status: 201, json: async () => ({ ok: true }) };
  };

  try {
    const { signKeys } = await generateDeviceKeys();
    const { api } = await import('../src/lib/api.js');
    const body = { endpoint: 'https://push.example/x', keys: { p256dh: 'p', auth: 'a' } };

    await api.subscribePush(body, { deviceId: 'd1', signKeys, identityKeys: null });

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/api/push/subscribe');
    const { headers } = calls[0].init;
    assert.equal(headers['x-cipher-device'], 'd1');
    assert.match(headers['x-cipher-signature'], /^[A-Za-z0-9+/]+=*$/);
    assert.notEqual(headers['x-cipher-nonce'], '');

    const sent = calls[0].init.body;
    assert.deepEqual(JSON.parse(sent), body);
    const signed = canon(
      'cipher-req-v1',
      'd1',
      'POST',
      '/api/push/subscribe',
      await sha256Hex(sent),
      String(headers['x-cipher-timestamp']),
      headers['x-cipher-nonce']
    );
    assert.equal(await verifyCanonical(signKeys.publicKey, signed, headers['x-cipher-signature']), true);
  } finally {
    globalThis.window = previousWindow;
    globalThis.fetch = previousFetch;
    if (previousWindow === undefined) delete globalThis.window;
    if (previousFetch === undefined) delete globalThis.fetch;
  }
});
