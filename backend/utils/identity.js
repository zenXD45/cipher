// The eight public fields of an account identity. Private key material never
// enters the server; any other field in an identity payload is rejected.
const IDENTITY_FIELDS = [
  'masterSpki',
  'masterFingerprint',
  'selfSigningSpki',
  'selfSigningFingerprint',
  'selfSigningCert',
  'userSigningSpki',
  'userSigningFingerprint',
  'userSigningCert'
];

const FINGERPRINT_RE = /^[0-9a-f]{64}$/;

export function publicIdentity(user) {
  const identity = user?.identity;
  if (!identity) return null;
  const out = {};
  for (const field of IDENTITY_FIELDS) out[field] = identity[field];
  return out;
}

// Returns an error string, or null when the payload is exactly the public
// identity shape (no extra, private, or malformed fields).
export function validateIdentityPayload(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return 'An identity payload is required';
  }
  for (const key of Object.keys(body)) {
    if (!IDENTITY_FIELDS.includes(key)) return `Unexpected identity field "${key}"`;
  }
  for (const field of IDENTITY_FIELDS) {
    const value = body[field];
    if (typeof value !== 'string' || value.length === 0) return `Identity field "${field}" is required`;
  }
  for (const field of ['masterFingerprint', 'selfSigningFingerprint', 'userSigningFingerprint']) {
    if (!FINGERPRINT_RE.test(body[field])) return `Identity fingerprint "${field}" is invalid`;
  }
  return null;
}
