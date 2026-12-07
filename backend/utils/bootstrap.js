import crypto from 'node:crypto';
import mongoose from 'mongoose';
import { Challenge } from '../models/Challenge.js';
import { User } from '../models/User.js';
import { sha256Hex } from './canonical.js';

const OAEP = crypto.constants.RSA_PKCS1_OAEP_PADDING;

const TOKEN_TTL_MS = 10 * 60 * 1000;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

function timingSafeEqualHex(a, b) {
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// 32 random bytes returned once (base64url, 43 chars); only a SHA-256 hash is
// stored with a 10-minute TTL. A new login rotates it and a successful
// bootstrap deletes it.
export async function issueBootstrapToken(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await User.updateOne(
    { _id: userId },
    {
      $set: {
        bootstrap: {
          tokenHash: sha256Hex(token),
          issuedAt: new Date(),
          expiresAt: new Date(Date.now() + TOKEN_TTL_MS)
        }
      }
    }
  );
  return token;
}

export async function consumeBootstrapToken(userId, token) {
  if (typeof token !== 'string' || token.length === 0) return false;
  const user = await User.findById(userId).select('+bootstrap.tokenHash').lean();
  const bootstrap = user?.bootstrap;
  if (!bootstrap?.tokenHash || !bootstrap.expiresAt) return false;
  if (bootstrap.expiresAt.getTime() < Date.now()) return false;
  return timingSafeEqualHex(bootstrap.tokenHash, sha256Hex(token));
}

// A single-use, hashed challenge. For `bootstrap-key` the plaintext is also
// RSA-OAEP (SHA-256) encrypted to the user's activeKey, so only the holder of
// that private key can recover it. `plaintext` (base64url) is returned so the
// re-auth handler can hand the nonce straight to the client.
export async function issueChallenge(userId, purpose) {
  const plaintext = crypto.randomBytes(32);
  const challenge = await Challenge.create({
    userId,
    purpose,
    nonceHash: sha256Hex(plaintext),
    expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS)
  });

  let ciphertext = null;
  if (purpose === 'bootstrap-key') {
    const user = await User.findById(userId).select('activeKey').lean();
    if (!user?.activeKey?.spki) {
      throw new Error('no active key to challenge');
    }
    const key = crypto.createPublicKey({
      key: Buffer.from(user.activeKey.spki, 'base64'),
      format: 'der',
      type: 'spki'
    });
    ciphertext = crypto
      .publicEncrypt({ key, padding: OAEP, oaepHash: 'sha256' }, plaintext)
      .toString('base64');
  }

  return {
    challengeId: challenge.id,
    ciphertext,
    plaintext: plaintext.toString('base64url'),
    expiresAt: challenge.expiresAt
  };
}

export async function consumeChallenge(userId, purpose, challengeId, plaintext) {
  if (typeof plaintext !== 'string' || !mongoose.isValidObjectId(challengeId)) return false;
  const bytes = Buffer.from(plaintext, 'base64url');
  if (bytes.length !== 32) return false;

  const challenge = await Challenge.findOneAndUpdate(
    {
      _id: challengeId,
      userId,
      purpose,
      nonceHash: sha256Hex(bytes),
      usedAt: null,
      expiresAt: { $gt: new Date() }
    },
    { $set: { usedAt: new Date() } },
    { new: true }
  ).lean();
  return Boolean(challenge);
}

// The re-auth nonce travels inside a Google ID token, so the client cannot
// name the challenge row. Consume it by its hash for this user.
export async function consumeReauthNonce(userId, nonce) {
  if (typeof nonce !== 'string') return false;
  const bytes = Buffer.from(nonce, 'base64url');
  if (bytes.length !== 32) return false;

  const challenge = await Challenge.findOneAndUpdate(
    {
      userId,
      purpose: 'google-reauth',
      nonceHash: sha256Hex(bytes),
      usedAt: null,
      expiresAt: { $gt: new Date() }
    },
    { $set: { usedAt: new Date() } },
    { new: true }
  ).lean();
  return Boolean(challenge);
}
