import { canon, canonicalB64, sha256Hex } from './canonical.js';
import { deviceFingerprint, signCanonical, verifyCanonical } from './deviceCrypto.js';
import { fromB64, toB64 } from './crypto.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const ECDH_PARAMS = { name: 'ECDH', namedCurve: 'P-256' };

// Fixed 64-emoji code table: first 42 bits of the HKDF output index into it,
// seven 6-bit indices at a time. Exported for the pairing UI.
export const EMOJI = [
  '🐶', '🐱', '🐭', '🐹', '🐰', '🦊', '🐻', '🐼',
  '🐨', '🐯', '🦁', '🐮', '🐷', '🐸', '🐵', '🐔',
  '🐧', '🐦', '🦆', '🦅', '🦉', '🦇', '🐺', '🐗',
  '🐴', '🦄', '🐝', '🐛', '🦋', '🐌', '🐚', '🐢',
  '🐍', '🦎', '🐙', '🦑', '🦀', '🐡', '🐠', '🐟',
  '🐬', '🐳', '🦈', '🐊', '🐅', '🐆', '🦓', '🦍',
  '🐘', '🦏', '🐪', '🦒', '🐐', '🐑', '🐎', '🦌',
  '🦜', '🦩', '🦚', '🦃', '🦔', '🦭', '🦥', '🐉'
];

// Ephemeral P-256 ECDH key pair, exported as pkcs8/spki base64.
export async function createEcdhPair() {
  const pair = await crypto.subtle.generateKey(ECDH_PARAMS, true, ['deriveBits']);
  return {
    privateKey: toB64(await crypto.subtle.exportKey('pkcs8', pair.privateKey)),
    publicKey: toB64(await crypto.subtle.exportKey('spki', pair.publicKey))
  };
}

// Shared secret = ECDH(privateKey, peerSpki), base64 of the 32 raw bytes.
export async function deriveEcdhSecret(privateKeyB64, peerSpki) {
  const privateKey = await crypto.subtle.importKey(
    'pkcs8', fromB64(privateKeyB64), ECDH_PARAMS, false, ['deriveBits']
  );
  const publicKey = await crypto.subtle.importKey(
    'spki', fromB64(canonicalB64(peerSpki)), ECDH_PARAMS, false, []
  );
  return toB64(await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256));
}

async function hkdfSha256(secretB64, salt, info) {
  const key = await crypto.subtle.importKey('raw', fromB64(secretB64), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(salt), info: encoder.encode(info) },
    key,
    256
  );
  return new Uint8Array(bits);
}

// 7-emoji code: first 42 bits of HKDF(ephSecret) as seven 6-bit indices.
export async function pairingCode(secret, approverFp, newFp, nonce, pairId) {
  const material = await hkdfSha256(secret, pairId, canon('cipher-pair-v1', approverFp, newFp, nonce));
  return Array.from(material.subarray(0, 7), (byte) => EMOJI[byte & 0x3f]);
}

// The user approved the code derived from these two device key sets. Before
// certifying, re-read the pending row and the approver's own keys and require
// both fingerprints to still match the session that produced the code.
export async function assertPairingTargetBinding({
  session,
  targetMessageSpki,
  targetSignSpki,
  approverMessageSpki,
  approverSignSpki
}) {
  if (!session?.newFp || !session?.approverFp) {
    throw new Error('The pairing code is not ready; wait for the new device and try again');
  }
  if ((await deviceFingerprint(targetMessageSpki, targetSignSpki)) !== session.newFp) {
    throw new Error('The new device key changed after the code was shown; start pairing again');
  }
  if ((await deviceFingerprint(approverMessageSpki, approverSignSpki)) !== session.approverFp) {
    throw new Error('The approving device key changed; start pairing again');
  }
}

// Encrypt the identity bundle with a key derived from the pairing secret,
// bound by AAD and signed by the approver's device signing key.
export async function encryptIdentityBundle({
  secret, pairId, newDeviceId, approverDeviceId, masterFingerprint, epoch, bundle, signPrivateKey
}) {
  const bundleKey = await hkdfSha256(secret, pairId, canon('cipher-keybundle-v1', newDeviceId));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = canon('cipher-bundle-aad-v1', pairId, newDeviceId, approverDeviceId, masterFingerprint, String(epoch));
  const key = await crypto.subtle.importKey('raw', bundleKey, { name: 'AES-GCM' }, false, ['encrypt']);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(aad) },
    key,
    encoder.encode(JSON.stringify(bundle))
  );
  const ciphertextB64 = toB64(ciphertext);
  const signature = await signCanonical(
    signPrivateKey,
    canon(
      'cipher-bundle-sig-v1', pairId, newDeviceId, approverDeviceId,
      masterFingerprint, String(epoch), await sha256Hex(new Uint8Array(ciphertext))
    )
  );
  return { iv: toB64(iv), ciphertext: ciphertextB64, signature };
}

// Verify the approver's signature, then decrypt and parse the bundle.
export async function decryptIdentityBundle({
  secret, pairId, newDeviceId, approverDeviceId, masterFingerprint, epoch, iv, ciphertext, signature
}, approverSignSpki) {
  const signed = canon(
    'cipher-bundle-sig-v1', pairId, newDeviceId, approverDeviceId,
    masterFingerprint, String(epoch), await sha256Hex(fromB64(ciphertext))
  );
  if (!(await verifyCanonical(approverSignSpki, signed, signature))) {
    throw new Error('invalid bundle signature');
  }
  const bundleKey = await hkdfSha256(secret, pairId, canon('cipher-keybundle-v1', newDeviceId));
  const key = await crypto.subtle.importKey('raw', bundleKey, { name: 'AES-GCM' }, false, ['decrypt']);
  const aad = canon('cipher-bundle-aad-v1', pairId, newDeviceId, approverDeviceId, masterFingerprint, String(epoch));
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(iv), additionalData: encoder.encode(aad) },
      key,
      fromB64(ciphertext)
    );
    return JSON.parse(decoder.decode(plaintext));
  } catch {
    throw new Error('bundle decryption failed');
  }
}

// Key transfer ack: the new device confirms receipt, signed by its own key.
export function signKeyAck(pairId, newDeviceId, signPrivateKey) {
  return signCanonical(signPrivateKey, canon('cipher-keyack-v1', pairId, newDeviceId));
}

export function verifyKeyAck(pairId, newDeviceId, signature, newDeviceSignSpki) {
  return verifyCanonical(newDeviceSignSpki, canon('cipher-keyack-v1', pairId, newDeviceId), signature);
}
