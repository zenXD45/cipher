import config from '../config/index.js';

const MAX_FRESHNESS_SECONDS = 5 * 60;
const NONCE_RE = /^[A-Za-z0-9_-]{43}$/;

export class GoogleAuthError extends Error {
  constructor(message, status = 401) {
    super(message);
    this.name = 'GoogleAuthError';
    this.status = status;
  }
}

// Verifies a Google ID token with Google's tokeninfo endpoint. Sign-in checks
// audience/issuer/verified email only; re-auth (`nonce: true`) additionally
// requires the server-issued nonce claim and a token no older than five
// minutes, so a replayed credential cannot reset or delete an account.
export async function verifyGoogleCredential(
  credential,
  { nonce = false, expectedGoogleId } = {}
) {
  if (!config.googleClientId || !config.googleClientSecret) {
    throw new GoogleAuthError('Google sign-in is not configured on this server', 501);
  }
  if (typeof credential !== 'string' || credential.length === 0) {
    throw new GoogleAuthError('Google credential is required', 400);
  }

  let profile;
  try {
    const response = await fetch('https://oauth2.googleapis.com/tokeninfo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ id_token: credential })
    });
    if (!response.ok) throw new GoogleAuthError('Google rejected the credential');
    profile = await response.json();
  } catch (err) {
    if (err instanceof GoogleAuthError) throw err;
    throw new GoogleAuthError('Could not reach Google', 502);
  }

  if (profile.aud !== config.googleClientId) {
    throw new GoogleAuthError('Credential is for a different application');
  }
  if (profile.email_verified !== true && profile.email_verified !== 'true') {
    throw new GoogleAuthError('Google account email is not verified');
  }
  if (profile.iss && profile.iss !== 'accounts.google.com' && profile.iss !== 'https://accounts.google.com') {
    throw new GoogleAuthError('Credential was not issued by Google');
  }

  const googleId = typeof profile.sub === 'string' ? profile.sub : '';
  if (!googleId) throw new GoogleAuthError('Google credential is missing an account id');
  if (expectedGoogleId && googleId !== expectedGoogleId) {
    throw new GoogleAuthError('Credential is for a different account');
  }

  if (nonce) {
    if (typeof profile.nonce !== 'string' || !NONCE_RE.test(profile.nonce)) {
      throw new GoogleAuthError('Credential is not bound to this request');
    }
    const issuedAt = Number(profile.auth_time ?? profile.iat);
    const age = Math.floor(Date.now() / 1000) - issuedAt;
    if (!Number.isFinite(issuedAt) || age < -60 || age > MAX_FRESHNESS_SECONDS) {
      throw new GoogleAuthError('Google credential is not fresh');
    }
  }

  return {
    profile,
    googleId,
    email: String(profile.email || '').toLowerCase(),
    nonce: typeof profile.nonce === 'string' ? profile.nonce : null
  };
}
