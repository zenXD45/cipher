import crypto from 'node:crypto';

const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

export function generateToken() {
  return crypto.randomBytes(32).toString('base64url');
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function isValidToken(token) {
  return typeof token === 'string' && TOKEN_RE.test(token);
}
