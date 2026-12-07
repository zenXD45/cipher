import crypto from 'node:crypto';
import { canon, sha256Hex } from '../utils/canonical.js';
import { fingerprintSpki, deviceListCanonical } from '../utils/deviceCrypto.js';

const OAEP = crypto.constants.RSA_PKCS1_OAEP_PADDING;

function genEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function genRsa(bits = 2048) {
  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });
}

function spki(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

function ecdsaSign(privateKey, canonical) {
  return crypto
    .sign('sha256', Buffer.from(canonical, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64');
}

function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString('hex');
}

function randomNonce() {
  return crypto.randomBytes(16).toString('base64');
}

// RSA-OAEP (SHA-256) wrap of the 32-byte content key; returns the raw bytes.
function rsaOaepWrap(spkiB64, contentKey) {
  const key = crypto.createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, padding: OAEP, oaepHash: 'sha256' }, contentKey);
}

// The self-contained sender-device chain carried on v2 and signed-legacy bodies.
function senderChain(senderDevice) {
  const identity = senderDevice.identity;
  return {
    deviceId: senderDevice.device.deviceId,
    messageSpki: senderDevice.device.messageSpki,
    signSpki: senderDevice.device.signSpki,
    certificate: senderDevice.device.certificate,
    selfSigningSpki: identity.selfSigningSpki,
    selfSigningCert: identity.selfSigningCert,
    masterFingerprint: identity.masterFingerprint
  };
}

export function makeIdentity(userId) {
  const master = genEc();
  const selfSigning = genEc();
  const userSigning = genEc();
  const masterSpki = spki(master.publicKey);
  const selfSigningSpki = spki(selfSigning.publicKey);
  const userSigningSpki = spki(userSigning.publicKey);
  const identity = {
    userId,
    masterSpki,
    masterFingerprint: fingerprintSpki(masterSpki),
    selfSigningSpki,
    selfSigningFingerprint: fingerprintSpki(selfSigningSpki),
    selfSigningCert: ecdsaSign(master.privateKey, canon('cipher-role-v1', userId, 'self-signing', selfSigningSpki)),
    userSigningSpki,
    userSigningFingerprint: fingerprintSpki(userSigningSpki),
    userSigningCert: ecdsaSign(master.privateKey, canon('cipher-role-v1', userId, 'user-signing', userSigningSpki))
  };
  return { identity, keys: { master, selfSigning, userSigning } };
}

export function makeDevice(userId, identityResult, name = 'Primary device') {
  const messageKeys = genRsa(2048);
  const signKeys = genEc();
  const deviceId = randomHex(16);
  const messageSpki = spki(messageKeys.publicKey);
  const signSpki = spki(signKeys.publicKey);
  const certificate = ecdsaSign(
    identityResult.keys.selfSigning.privateKey,
    canon('cipher-device-v1', userId, deviceId, messageSpki, signSpki)
  );
  const device = {
    userId,
    deviceId,
    name,
    messageSpki,
    messageFingerprint: fingerprintSpki(messageSpki),
    signSpki,
    signFingerprint: fingerprintSpki(signSpki),
    certificate,
    status: 'certified',
    certifiedEpoch: 1
  };
  return {
    device,
    keys: { messagePrivate: messageKeys.privateKey, signPrivate: signKeys.privateKey },
    identity: identityResult.identity
  };
}

export function makeDeviceList(userId, identityResult, devices, epoch) {
  const statement = {
    v: 1,
    userId,
    epoch,
    masterFingerprint: identityResult.identity.masterFingerprint,
    devices: devices.map((d) => ({
      deviceId: d.device.deviceId,
      messageFingerprint: d.device.messageFingerprint,
      signFingerprint: d.device.signFingerprint,
      status: d.device.status,
      certifiedEpoch: d.device.certifiedEpoch
    }))
  };
  const signature = ecdsaSign(identityResult.keys.master.privateKey, deviceListCanonical(statement));
  return { statement, signature };
}

export function signRequest(deviceResult, method, path, body) {
  const timestamp = Math.floor(Date.now() / 1000);
  const nonce = randomNonce();
  const rawBody = body == null ? '' : typeof body === 'string' ? body : JSON.stringify(body);
  const canonical = canon(
    'cipher-req-v1',
    deviceResult.device.deviceId,
    method,
    path,
    sha256Hex(rawBody),
    String(timestamp),
    nonce
  );
  return {
    'X-Cipher-Device': deviceResult.device.deviceId,
    'X-Cipher-Timestamp': String(timestamp),
    'X-Cipher-Nonce': nonce,
    'X-Cipher-Signature': ecdsaSign(deviceResult.keys.signPrivate, canonical)
  };
}

export function signSocket(deviceResult, token) {
  const timestamp = Math.floor(Date.now() / 1000);
  const nonce = randomNonce();
  const canonical = canon(
    'cipher-socket-v1',
    deviceResult.device.deviceId,
    sha256Hex(token),
    String(timestamp),
    nonce
  );
  return {
    deviceId: deviceResult.device.deviceId,
    timestamp,
    nonce,
    signature: ecdsaSign(deviceResult.keys.signPrivate, canonical)
  };
}

export function sealV2({ senderId, recipientId, senderDevice, devices, senderEpoch, recipientEpoch, text }) {
  const nonce = randomNonce();
  const contentKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const aad = canon('cipher-msg-aad-v1', senderId, recipientId, senderDevice.device.deviceId, nonce);

  const cipher = crypto.createCipheriv('aes-256-gcm', contentKey, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const encrypted = cipher.update(text, 'utf8');
  cipher.final();
  const ct = Buffer.concat([encrypted, cipher.getAuthTag()]);

  const keys = devices
    .map((d) => ({
      userId: d.device.userId,
      deviceId: d.device.deviceId,
      keyId: d.device.messageFingerprint,
      wrappedKey: rsaOaepWrap(d.device.messageSpki, contentKey).toString('base64')
    }))
    .sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));

  const keysHash = sha256Hex(
    canon('cipher-msg-keys-v1', ...keys.map((k) => canon(k.userId, k.deviceId, k.keyId, k.wrappedKey)))
  );

  const alg = 'AES-GCM';
  const ivB64 = iv.toString('base64');
  const ctB64 = ct.toString('base64');
  const header = canon(
    'cipher-msg-v2',
    senderId,
    recipientId,
    senderDevice.device.deviceId,
    nonce,
    String(2),
    alg,
    ivB64,
    ctB64,
    String(senderEpoch),
    String(recipientEpoch),
    keysHash
  );

  return {
    senderDeviceId: senderDevice.device.deviceId,
    nonce,
    senderEpoch,
    recipientEpoch,
    payload: { v: 2, ct: ctB64, iv: ivB64, alg, keys },
    signature: ecdsaSign(senderDevice.keys.signPrivate, header),
    senderDevice: senderChain(senderDevice)
  };
}

// Re-signs a v2 envelope after a mutation. Used by the negative tests so a
// single intended check fails instead of the signature masking it.
export function resignV2(body, senderDevice, senderId, recipientId) {
  const keys = [...body.payload.keys].sort((a, b) =>
    a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0
  );
  const keysHash = sha256Hex(
    canon('cipher-msg-keys-v1', ...keys.map((k) => canon(k.userId, k.deviceId, k.keyId, k.wrappedKey)))
  );
  const header = canon(
    'cipher-msg-v2',
    senderId,
    recipientId,
    body.senderDeviceId,
    body.nonce,
    String(body.payload.v),
    body.payload.alg,
    body.payload.iv,
    body.payload.ct,
    String(body.senderEpoch),
    String(body.recipientEpoch),
    keysHash
  );
  body.signature = ecdsaSign(senderDevice.keys.signPrivate, header);
  return body;
}

export function sealLegacySigned({
  senderId,
  recipientId,
  senderDevice,
  recipientSpki,
  recipientFingerprint,
  senderEpoch,
  text
}) {
  const nonce = randomNonce();
  const keyId = recipientFingerprint;
  const contentKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const aad = JSON.stringify({ v: 1, senderId: String(senderId), recipientId: String(recipientId), keyId, nonce });

  const cipher = crypto.createCipheriv('aes-256-gcm', contentKey, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const encrypted = cipher.update(text, 'utf8');
  cipher.final();
  const ciphertext = Buffer.concat([encrypted, cipher.getAuthTag()]);

  const ivB64 = iv.toString('base64');
  const forSender = {
    ct: Buffer.concat([rsaOaepWrap(senderDevice.device.messageSpki, contentKey), ciphertext]).toString('base64'),
    iv: ivB64,
    alg: 'AES-GCM'
  };
  const forRecipient = {
    ct: Buffer.concat([rsaOaepWrap(recipientSpki, contentKey), ciphertext]).toString('base64'),
    iv: ivB64,
    alg: 'AES-GCM'
  };

  const canonical = canon(
    'cipher-msg-v1-signed',
    senderId,
    recipientId,
    senderDevice.device.deviceId,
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

  return {
    senderDeviceId: senderDevice.device.deviceId,
    nonce,
    senderEpoch,
    keyId,
    forSender,
    forRecipient,
    signature: ecdsaSign(senderDevice.keys.signPrivate, canonical),
    senderDevice: senderChain(senderDevice)
  };
}
