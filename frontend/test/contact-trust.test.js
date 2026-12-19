import { test } from 'node:test';
import assert from 'node:assert/strict';
import { contactTrustStatus } from '../src/lib/contactTrust.js';

const pin = { masterFingerprint: 'aa'.repeat(32) };

test('verified when the local slot matches the pinned identity', () => {
  assert.equal(
    contactTrustStatus({
      pin,
      localVerifiedFingerprint: pin.masterFingerprint,
      legacyVerification: null,
      verificationFingerprint: null
    }),
    'verified'
  );
});

test('verified when a synced verification row matches the pinned identity', () => {
  assert.equal(
    contactTrustStatus({
      pin,
      localVerifiedFingerprint: null,
      legacyVerification: null,
      verificationFingerprint: pin.masterFingerprint
    }),
    'verified'
  );
});

test('a verification for a different identity does not count', () => {
  assert.equal(
    contactTrustStatus({
      pin,
      localVerifiedFingerprint: null,
      legacyVerification: null,
      verificationFingerprint: 'bb'.repeat(32)
    }),
    'unverified'
  );
});

test('old pre-identity verification is shown as legacy only', () => {
  assert.equal(
    contactTrustStatus({
      pin,
      localVerifiedFingerprint: null,
      legacyVerification: 'cc'.repeat(32),
      verificationFingerprint: null
    }),
    'legacy'
  );
  assert.equal(
    contactTrustStatus({
      pin: null,
      localVerifiedFingerprint: null,
      legacyVerification: 'cc'.repeat(32),
      verificationFingerprint: null
    }),
    'legacy'
  );
});

test('no pin and no verification is unverified', () => {
  assert.equal(
    contactTrustStatus({
      pin: null,
      localVerifiedFingerprint: null,
      legacyVerification: null,
      verificationFingerprint: null
    }),
    'unverified'
  );
});
