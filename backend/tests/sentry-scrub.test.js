import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { makeApp } from './helpers.js';
import { scrubSentryEvent, sentryEnabled } from '../instrument.js';

test('Sentry is disabled during the test suite', () => {
  assert.equal(sentryEnabled, false);
});

test('Sentry scrub removes request data, identity, and stack-frame locals', () => {
  const event = {
    user: { id: 'user-1', email: 'user@example.com' },
    request: {
      url: 'https://api.example.com/api/messages/abc?token=secret',
      data: { ct: 'ciphertext' },
      headers: { authorization: 'Bearer secret' },
      cookies: { session: 'secret' },
      query_string: 'token=secret'
    },
    exception: {
      values: [
        {
          type: 'Error',
          value: 'boom',
          stacktrace: {
            frames: [{ filename: 'crypto.js', vars: { privateKey: 'secret', plain: 'hello' } }]
          }
        }
      ]
    }
  };

  const out = scrubSentryEvent(event);

  assert.equal(out.user, undefined);
  assert.equal(out.request.url, 'https://api.example.com/api/messages/abc');
  assert.equal(out.request.data, undefined);
  assert.equal(out.request.headers, undefined);
  assert.equal(out.request.cookies, undefined);
  assert.equal(out.request.query_string, undefined);
  assert.equal(out.exception.values[0].stacktrace.frames[0].vars, undefined);
  assert.equal(out.exception.values[0].stacktrace.frames[0].filename, 'crypto.js');
  assert.equal(out.exception.values[0].value, 'boom');
});

test('Sentry scrub removes certificate, signature, bundle and challenge material', () => {
  const certificate = crypto.randomBytes(400).toString('base64');
  const bundle = crypto.randomBytes(500).toString('base64');
  const exceptionValue = `device verification failed: ${certificate}`;

  const event = {
    exception: {
      values: [{ type: 'Error', value: exceptionValue }]
    },
    extra: {
      certificate,
      payment: { bundle, amount: 3 }
    },
    contexts: {
      device: { challenge: 'challenge-secret', bundle }
    },
    tags: { signature: 'signature-secret', release: 'cipher@1.0.0' },
    breadcrumbs: [
      { category: 'crypto', message: `bundle ${bundle}`, data: { bundle } }
    ],
    modules: { 'lib/crypto.js': certificate }
  };

  const out = scrubSentryEvent(event);
  const wire = JSON.stringify(out);

  for (const secret of [certificate, bundle, 'challenge-secret', 'signature-secret']) {
    assert.equal(wire.includes(secret), false, `scrub leaked ${secret.slice(0, 12)}`);
  }

  assert.equal(out.extra.certificate, '[redacted]');
  assert.equal(out.extra.payment.bundle, '[redacted]');
  assert.equal(out.extra.payment.amount, 3);
  assert.equal(out.contexts.device.challenge, '[redacted]');
  assert.equal(out.contexts.device.bundle, '[redacted]');
  assert.equal(out.tags.signature, '[redacted]');
  assert.equal(out.tags.release, 'cipher@1.0.0');
  assert.equal(out.breadcrumbs[0].data.bundle, '[redacted]');
  assert.equal(out.modules['lib/crypto.js'], '[redacted]');
  // A crypto error's text is replaced wholesale, not partially echoed.
  assert.equal(out.exception.values[0].value, 'Cryptographic operation failed');
});

test('Sentry scrub leaves ordinary error text and plain strings intact', () => {
  const event = {
    exception: { values: [{ type: 'Error', value: 'boom' }] },
    extra: { count: 2, note: 'ciphertext parse failed' },
    tags: { area: 'messages' }
  };

  const out = scrubSentryEvent(event);

  assert.equal(out.exception.values[0].value, 'boom');
  assert.equal(out.extra.note, 'ciphertext parse failed');
  assert.equal(out.extra.count, 2);
  assert.equal(out.tags.area, 'messages');
});

test('Sentry tunnel is closed while Sentry is disabled', async () => {
  const res = await request(makeApp())
    .post('/api/sentry-tunnel')
    .set('Content-Type', 'application/x-sentry-envelope')
    .send('{"dsn":"https://key@o1.ingest.sentry.io/1"}\n');
  assert.equal(res.status, 404);
});
