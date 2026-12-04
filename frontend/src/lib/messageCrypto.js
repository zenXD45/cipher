import { canon, sha256Hex } from './canonical.js';
import { signCanonical, verifyCanonical } from './deviceCrypto.js';
import {
  sealMessage,
  importPublicKey,
  importPrivateKey,
  fingerprint,
  toB64,
  fromB64,
  MAX_MESSAGE_CHARS,
  WRAPPED_BYTES
} from './crypto.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const AES_ALG = { name: 'AES-GCM', length: 256 };

// Message AAD v2: binds sender, recipient, sending device and nonce.
function v2Aad(senderId, recipientId, senderDeviceId, nonce) {
  return canon('cipher-msg-aad-v1', senderId, recipientId, senderDeviceId, nonce);
}

// SHA-256 over the per-device key entries, sorted by deviceId.
async function keysHash(keys) {
  const sorted = [...keys].sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));
  return sha256Hex(canon('cipher-msg-keys-v1', ...sorted.map((k) => canon(k.userId, k.deviceId, k.keyId, k.wrappedKey))));
}

// The v2 header: every envelope field plus the keysHash and both epochs.
function v2Header({ senderId, recipientId, senderDeviceId, nonce, v, alg, iv, ct, senderEpoch, recipientEpoch, hash }) {
  return canon(
    'cipher-msg-v2',
    senderId,
    recipientId,
    senderDeviceId,
    nonce,
    String(v),
    alg,
    iv,
    ct,
    String(senderEpoch),
    String(recipientEpoch),
    hash
  );
}

export async function sealMessageV2({ text, senderId, recipientId, senderDevice, devices, senderEpoch, recipientEpoch, signPrivateKey }) {
  if (typeof text !== 'string' || text.length === 0) throw new Error('Nothing to send');
  if (text.length > MAX_MESSAGE_CHARS) throw new Error('Message is too long');
  if (!senderId || !recipientId) throw new Error('Message sender and recipient are required');
  if (!senderDevice?.deviceId) throw new Error('Sender device is required');

  const senderDeviceId = senderDevice.deviceId;
  const nonce = toB64(crypto.getRandomValues(new Uint8Array(16)));

  // One content key, one ciphertext, one IV, bound by the AAD.
  const contentKey = await crypto.subtle.generateKey(AES_ALG, true, ['encrypt', 'decrypt']);
  const rawKey = await crypto.subtle.exportKey('raw', contentKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(v2Aad(senderId, recipientId, senderDeviceId, nonce)) },
    contentKey,
    encoder.encode(text)
  );

  const ct = toB64(ciphertext);
  const ivB64 = toB64(iv);
  const alg = 'AES-GCM';

  // One RSA-OAEP wrap per certified device, deduped by deviceId.
  const byId = new Map();
  for (const d of devices ?? []) {
    if (d.status !== 'certified' || !d.deviceId || !d.messageSpki) continue;
    if (!byId.has(d.deviceId)) byId.set(d.deviceId, d);
  }

  const keys = [];
  for (const d of byId.values()) {
    const publicKey = await importPublicKey(d.messageSpki);
    const wrappedKey = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawKey);
    keys.push({ userId: d.userId, deviceId: d.deviceId, keyId: await fingerprint(d.messageSpki), wrappedKey: toB64(wrappedKey) });
  }
  keys.sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));

  const hash = await keysHash(keys);
  const header = v2Header({ senderId, recipientId, senderDeviceId, nonce, v: 2, alg, iv: ivB64, ct, senderEpoch, recipientEpoch, hash });
  const signature = await signCanonical(signPrivateKey, header);

  return { payload: { v: 2, ct, iv: ivB64, alg, keys }, signature, nonce };
}

// Open the copy for (myUserId, myDeviceId): the wrapped key only unwraps with
// that device's private key, so the caller supplies its identity explicitly.
export async function openMessageV2(message, { myUserId, myDeviceId, privateKey }) {
  const payload = message?.payload;
  if (
    !payload ||
    payload.v !== 2 ||
    typeof payload.ct !== 'string' ||
    typeof payload.iv !== 'string' ||
    !Array.isArray(payload.keys)
  ) {
    return { locked: 'malformed' };
  }
  if (!message.senderId || !message.recipientId || !message.senderDeviceId || !message.nonce) {
    return { locked: 'malformed' };
  }
  if (!myUserId || !myDeviceId) return { locked: 'malformed' };

  const entry = payload.keys.find((k) => k && k.userId === myUserId && k.deviceId === myDeviceId);
  if (!entry) return { locked: 'missing-copy' };
  if (typeof entry.wrappedKey !== 'string') return { locked: 'malformed' };

  const wrappedKey = fromB64(entry.wrappedKey);
  if (wrappedKey.length !== WRAPPED_BYTES) return { locked: 'malformed' };

  let key;
  try {
    key = await importPrivateKey(privateKey);
  } catch {
    return { locked: 'malformed' };
  }

  let contentKey;
  try {
    contentKey = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, key, wrappedKey);
  } catch {
    return { locked: 'different-device' };
  }

  try {
    const aad = encoder.encode(v2Aad(message.senderId, message.recipientId, message.senderDeviceId, message.nonce));
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(payload.iv), additionalData: aad },
      await crypto.subtle.importKey('raw', contentKey, AES_ALG, false, ['decrypt']),
      fromB64(payload.ct)
    );
    return { text: decoder.decode(plain) };
  } catch {
    return { locked: 'different-device' };
  }
}

export async function sealLegacySigned({ text, ownSpki, peerSpki, ids, senderDevice, senderEpoch, signPrivateKey }) {
  const { forSender, forRecipient, keyId, nonce } = await sealMessage(text, ownSpki, peerSpki, ids);
  const senderDeviceId = senderDevice?.deviceId;
  const header = canon(
    'cipher-msg-v1-signed',
    ids.senderId,
    ids.recipientId,
    senderDeviceId,
    nonce,
    String(senderEpoch),
    keyId,
    forSender.ct,
    forSender.iv,
    forSender.alg,
    forRecipient.ct,
    forRecipient.iv,
    forRecipient.alg
  );
  const signature = await signCanonical(signPrivateKey, header);
  return { forSender, forRecipient, keyId, nonce, senderDeviceId, senderEpoch, signature };
}

// Verify the self-contained sender chain against the pinned peer MSK.
async function verifyChain(message, pinned) {
  const sd = message?.senderDevice;
  if (!sd || !pinned?.masterSpki || !pinned?.masterFingerprint) return false;
  if (sd.deviceId !== message.senderDeviceId) return false;
  if (sd.masterFingerprint !== pinned.masterFingerprint) return false;
  const roleOk = await verifyCanonical(
    pinned.masterSpki,
    canon('cipher-role-v1', message.senderId, 'self-signing', sd.selfSigningSpki),
    sd.selfSigningCert
  );
  if (!roleOk) return false;
  return verifyCanonical(
    sd.selfSigningSpki,
    canon('cipher-device-v1', message.senderId, sd.deviceId, sd.messageSpki, sd.signSpki),
    sd.certificate
  );
}

export async function verifyLegacySigned(message, peerIdentity) {
  if (
    !message?.senderDevice ||
    !message.forSender ||
    !message.forRecipient ||
    !peerIdentity?.masterSpki
  ) {
    return false;
  }
  const header = canon(
    'cipher-msg-v1-signed',
    message.senderId,
    message.recipientId,
    message.senderDeviceId,
    message.nonce,
    String(message.senderEpoch),
    message.keyId,
    message.forSender.ct,
    message.forSender.iv,
    message.forSender.alg,
    message.forRecipient.ct,
    message.forRecipient.iv,
    message.forRecipient.alg
  );
  return verifyChain(message, peerIdentity) && verifyCanonical(message.senderDevice.signSpki, header, message.signature);
}

export async function verifyV2Message(message, pinnedPeer) {
  const payload = message?.payload;
  if (
    !payload ||
    payload.v !== 2 ||
    typeof payload.ct !== 'string' ||
    typeof payload.iv !== 'string' ||
    typeof payload.alg !== 'string' ||
    !Array.isArray(payload.keys)
  ) {
    return 'locked';
  }
  if (!message.senderId || !message.recipientId || !message.senderDeviceId || !message.nonce || !message.senderDevice) {
    return 'locked';
  }
  if (!pinnedPeer?.masterSpki || !pinnedPeer?.masterFingerprint) return 'locked';
  for (const k of payload.keys) {
    if (
      !k ||
      typeof k.userId !== 'string' ||
      typeof k.deviceId !== 'string' ||
      typeof k.keyId !== 'string' ||
      typeof k.wrappedKey !== 'string'
    ) {
      return 'locked';
    }
  }

  const hash = await keysHash(payload.keys);
  const header = v2Header({
    senderId: message.senderId,
    recipientId: message.recipientId,
    senderDeviceId: message.senderDeviceId,
    nonce: message.nonce,
    v: 2,
    alg: payload.alg,
    iv: payload.iv,
    ct: payload.ct,
    senderEpoch: message.senderEpoch,
    recipientEpoch: message.recipientEpoch,
    hash
  });

  const sigOk = await verifyCanonical(message.senderDevice.signSpki, header, message.signature);
  const chainOk = await verifyChain(message, pinnedPeer);
  if (!sigOk || !chainOk) return 'unverified';

  const list = pinnedPeer.deviceList;
  if (list && !list.devices?.some((d) => d.deviceId === message.senderDevice.deviceId && d.status === 'certified')) {
    return 'device-removed';
  }
  return 'verified';
}
