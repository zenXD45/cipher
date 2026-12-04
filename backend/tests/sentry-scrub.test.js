import { test } from 'node:test';
import assert from 'node:assert/strict';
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

test('Sentry tunnel is closed while Sentry is disabled', async () => {
  const res = await request(makeApp())
    .post('/api/sentry-tunnel')
    .set('Content-Type', 'application/x-sentry-envelope')
    .send('{"dsn":"https://key@o1.ingest.sentry.io/1"}\n');
  assert.equal(res.status, 404);
});
