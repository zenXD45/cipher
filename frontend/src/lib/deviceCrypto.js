import { canon, canonicalB64, sha256Hex } from './canonical.js';
import { generateKeyPair as generateRsaKeyPair } from './crypto.js';

const encoder = new TextEncoder();
const ECDSA_PARAMS = { name: 'ECDSA', namedCurve: 'P-256' };
const ECDSA_SIGN = { name: 'ECDSA', hash: 'SHA-256' };

// Chunked base64 so large buffers (wrapped keys, ciphertext) don't blow the
// call stack on String.fromCharCode(...bytes).
function b64encode(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

function b64decode(str) {
  const bin = atob(str);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function fingerprintSpki(spki) {
  return sha256Hex(b64decode(canonicalB64(spki)));
}

async function generateEcKeyPair() {
  const pair = await crypto.subtle.generateKey(ECDSA_PARAMS, true, ['sign', 'verify']);
  return {
    privateKey: b64encode(await crypto.subtle.exportKey('pkcs8', pair.privateKey)),
    publicKey: b64encode(await crypto.subtle.exportKey('spki', pair.publicKey))
  };
}

// Device keys: RSA-OAEP 2048 (message) + ECDSA P-256 (signing).
export async function generateDeviceKeys() {
  const [messageKeys, signKeys] = await Promise.all([generateRsaKeyPair(), generateEcKeyPair()]);
  return { messageKeys, signKeys };
}

// Account identity: MSK, SSK, USK — all ECDSA P-256.
export async function generateIdentityKeys() {
  const [master, selfSigning, userSigning] = await Promise.all([
    generateEcKeyPair(),
    generateEcKeyPair(),
    generateEcKeyPair()
  ]);
  return { master, selfSigning, userSigning };
}

export async function signCanonical(privateKeyB64, canonical) {
  const privateKey = await crypto.subtle.importKey('pkcs8', b64decode(privateKeyB64), ECDSA_PARAMS, false, ['sign']);
  const sig = await crypto.subtle.sign(ECDSA_SIGN, privateKey, encoder.encode(canonical));
  return b64encode(sig);
}

export async function verifyCanonical(spki, canonical, signatureB64) {
  try {
    const publicKey = await crypto.subtle.importKey('spki', b64decode(canonicalB64(spki)), ECDSA_PARAMS, false, ['verify']);
    return await crypto.subtle.verify(ECDSA_SIGN, publicKey, b64decode(signatureB64), encoder.encode(canonical));
  } catch {
    return false;
  }
}

export async function deviceFingerprint(messageSpki, signSpki) {
  return sha256Hex(canon('cipher-device-fp-v1', messageSpki, signSpki));
}

// MSK role certificate: sign(canon("cipher-role-v1", userId, role, spki)).
export function buildRoleCert(role, spki, masterPrivateKey, userId) {
  return signCanonical(masterPrivateKey, canon('cipher-role-v1', userId, role, spki));
}

// SSK device certificate: sign(canon("cipher-device-v1", userId, deviceId, messageSpki, signSpki)).
export function buildDeviceCert({ userId, deviceId, messageSpki, signSpki }, selfSigningPrivateKey) {
  return signCanonical(selfSigningPrivateKey, canon('cipher-device-v1', userId, deviceId, messageSpki, signSpki));
}

export function deviceListCanonical(statement) {
  const devices = [...statement.devices].sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));
  const fields = ['cipher-devicelist-v1', statement.userId, String(statement.epoch), statement.masterFingerprint];
  for (const d of devices) {
    fields.push(canon(d.deviceId, d.messageFingerprint, d.signFingerprint, d.status, String(d.certifiedEpoch)));
  }
  return canon(...fields);
}

export async function buildDeviceList({ userId, epoch, masterFingerprint, devices }, masterPrivateKey) {
  const statement = { v: 1, userId, epoch, masterFingerprint, devices };
  const signature = await signCanonical(masterPrivateKey, deviceListCanonical(statement));
  return { statement, signature };
}

export async function verifyDeviceList(statement, signature, masterSpki) {
  try {
    if ((await fingerprintSpki(masterSpki)) !== statement.masterFingerprint) return false;
    return verifyCanonical(masterSpki, deviceListCanonical(statement), signature);
  } catch {
    return false;
  }
}

// The single add/revoke change between two consecutive signed lists, or null
// if the transition is not a valid one-delta (epoch +1, same identity, exactly
// one device added or revoked, no key/epoch mutation).
export function deviceListDelta(previous, next) {
  if (!previous || !next || next.epoch !== previous.epoch + 1) return null;
  if (next.masterFingerprint !== previous.masterFingerprint || next.userId !== previous.userId) return null;

  const prevById = new Map(previous.devices.map((d) => [d.deviceId, d]));
  const nextById = new Map(next.devices.map((d) => [d.deviceId, d]));
  const ids = [...new Set([...prevById.keys(), ...nextById.keys()])].sort();
  const changes = [];

  for (const id of ids) {
    const p = prevById.get(id);
    const n = nextById.get(id);
    if (p && n) {
      if (p.status === 'certified' && n.status === 'revoked') {
        if (
          p.certifiedEpoch !== n.certifiedEpoch ||
          p.messageFingerprint !== n.messageFingerprint ||
          p.signFingerprint !== n.signFingerprint
        ) {
          return null;
        }
        changes.push({ type: 'revoke', deviceId: id });
      } else if (
        p.status === n.status &&
        p.certifiedEpoch === n.certifiedEpoch &&
        p.messageFingerprint === n.messageFingerprint &&
        p.signFingerprint === n.signFingerprint
      ) {
        // unchanged
      } else {
        return null;
      }
    } else if (n) {
      if (n.status !== 'certified' || n.certifiedEpoch !== next.epoch) return null;
      changes.push({ type: 'add', deviceId: id });
    } else {
      return null;
    }
  }

  return changes.length === 1 ? changes[0] : null;
}
