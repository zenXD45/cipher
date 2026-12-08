import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PUSH_BLOCKED, pushFailureGuidance } from '../src/lib/push.js';

test('a blocked push service names the cause and the Helium setting', () => {
  const guidance = pushFailureGuidance(
    Object.assign(new Error('Registration failed'), { name: 'AbortError' })
  );
  assert.match(guidance, /push service/);
  assert.match(guidance, /Helium/);
});

test('a denied permission maps to the blocked-browser message', () => {
  assert.equal(
    pushFailureGuidance(Object.assign(new Error('denied'), { name: 'NotAllowedError' })),
    PUSH_BLOCKED
  );
});

test('a stale subscription tells the user to reload', () => {
  assert.match(
    pushFailureGuidance(Object.assign(new Error('x'), { name: 'InvalidStateError' })),
    /Reload/
  );
});

test('an unknown failure shows the real message, never a bare fallback', () => {
  assert.match(pushFailureGuidance(new Error('Subscribe request failed with status 403')), /403/);
});

test('a failure with no message still returns a sentence', () => {
  assert.match(pushFailureGuidance(null), /Could not update notifications/);
});
