export const TRUST_LABELS = {
  verified: 'Verified',
  legacy: 'Legacy verification',
  unverified: 'Not verified'
};

// Pinned identity beats everything; a local or synced verification must match
// that exact master fingerprint to count. Old-key verifications stay visible
// as history only.
export function contactTrustStatus({
  pin,
  localVerifiedFingerprint,
  legacyVerification,
  verificationFingerprint
}) {
  const masterFingerprint = pin?.masterFingerprint ?? null;
  if (!masterFingerprint) return legacyVerification ? 'legacy' : 'unverified';
  if (localVerifiedFingerprint === masterFingerprint) return 'verified';
  if (verificationFingerprint === masterFingerprint) return 'verified';
  if (legacyVerification && legacyVerification !== masterFingerprint) return 'legacy';
  return 'unverified';
}
