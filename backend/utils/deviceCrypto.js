import crypto from 'node:crypto';
import { canon, canonicalB64, sha256Hex } from './canonical.js';

// Node reports the P-256 curve by its OpenSSL name.
const P256_CURVE = 'prime256v1';

/**
 * @typedef {object} UserIdentity
 * @property {string} userId
 * @property {string} masterSpki
 * @property {string} masterFingerprint
 * @property {string} selfSigningSpki
 * @property {string} selfSigningFingerprint
 * @property {string} selfSigningCert
 * @property {string} userSigningSpki
 * @property {string} userSigningFingerprint
 * @property {string} userSigningCert
 *
 * @typedef {object} DeviceCertFields
 * @property {string} userId
 * @property {string} deviceId
 * @property {string} messageSpki
 * @property {string} signSpki
 * @property {string} certificate
 *
 * @typedef {object} DeviceListStatement
 * @property {1} v
 * @property {string} userId
 * @property {number} epoch
 * @property {string} masterFingerprint
 * @property {Array<{ deviceId: string, messageFingerprint: string, signFingerprint: string, status: 'certified'|'revoked', certifiedEpoch: number }>} devices
 */

// Parse a canonical-base64 SPKI DER and enforce the key type/size.
export function parseSpki(spki, kind) {
  const der = Buffer.from(canonicalB64(spki), 'base64');
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (kind === 'rsa') {
    if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails?.modulusLength !== 2048) {
      throw new Error('SPKI is not an RSA-2048 key');
    }
  } else if (kind === 'ecdsa') {
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== P256_CURVE) {
      throw new Error('SPKI is not an ECDSA P-256 key');
    }
  } else {
    throw new Error(`unknown key kind: ${kind}`);
  }
  return key;
}

export function fingerprintSpki(spki) {
  return sha256Hex(Buffer.from(canonicalB64(spki), 'base64'));
}

// Verify a WebCrypto-style P-256 signature (raw r||s, ieee-p1363) over a
// canonical string. Returns false on any failure rather than throwing.
export function verifyEcdsa(spki, canonical, signatureB64) {
  try {
    const key = parseSpki(spki, 'ecdsa');
    const sig = Buffer.from(canonicalB64(signatureB64), 'base64');
    return crypto.verify('sha256', Buffer.from(canonical, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, sig);
  } catch {
    return false;
  }
}

export function deviceListCanonical(statement) {
  const devices = [...statement.devices].sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));
  const fields = ['cipher-devicelist-v1', statement.userId, String(statement.epoch), statement.masterFingerprint];
  for (const d of devices) {
    fields.push(canon(d.deviceId, d.messageFingerprint, d.signFingerprint, d.status, String(d.certifiedEpoch)));
  }
  return canon(...fields);
}

export function verifyRoleCert(user, role) {
  const spki = role === 'self-signing' ? user.selfSigningSpki : role === 'user-signing' ? user.userSigningSpki : null;
  const cert = role === 'self-signing' ? user.selfSigningCert : role === 'user-signing' ? user.userSigningCert : null;
  if (!spki || !cert) return false;
  return verifyEcdsa(user.masterSpki, canon('cipher-role-v1', user.userId, role, spki), cert);
}

// Proves the certificate is signed by this user's SSK over this device's keys
// AND that it binds this user's id, so `true` means the device belongs to `user`.
export function verifyDeviceCert(user, device) {
  if (device.userId !== user.userId) return false;
  return verifyEcdsa(
    user.selfSigningSpki,
    canon('cipher-device-v1', device.userId, device.deviceId, device.messageSpki, device.signSpki),
    device.certificate
  );
}

export function verifyDeviceList(statement, signature, masterSpki) {
  try {
    if (fingerprintSpki(masterSpki) !== statement.masterFingerprint) return false;
    return verifyEcdsa(masterSpki, deviceListCanonical(statement), signature);
  } catch {
    return false;
  }
}

// A valid delta is the previous list plus exactly the one expected change at
// epoch + 1 (or the epoch-1 bootstrap list with exactly one certified device).
export function validateDeviceListDelta(previous, next, expected) {
  if (!next || next.v !== 1) return { ok: false, error: 'unsupported device list version' };

  if (previous == null) {
    if (next.epoch !== 1) return { ok: false, error: 'bootstrap list must be epoch 1' };
    if (next.devices.length !== 1) return { ok: false, error: 'bootstrap list must contain exactly one device' };
    const d = next.devices[0];
    if (d.status !== 'certified' || d.certifiedEpoch !== 1) {
      return { ok: false, error: 'bootstrap device must be certified at epoch 1' };
    }
    if (expected.type !== 'add' || expected.deviceId !== d.deviceId) {
      return { ok: false, error: 'unexpected bootstrap change' };
    }
    return { ok: true };
  }

  if (next.epoch !== previous.epoch + 1) return { ok: false, error: 'epoch must advance by exactly one' };
  if (next.masterFingerprint !== previous.masterFingerprint) return { ok: false, error: 'master fingerprint changed' };
  if (next.userId !== previous.userId) return { ok: false, error: 'userId changed' };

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
          return { ok: false, error: `revoked device ${id} changed keys or epoch` };
        }
        changes.push({ type: 'revoke', deviceId: id });
      } else if (
        p.status === n.status &&
        p.certifiedEpoch === n.certifiedEpoch &&
        p.messageFingerprint === n.messageFingerprint &&
        p.signFingerprint === n.signFingerprint
      ) {
        // unchanged entry
      } else {
        return { ok: false, error: `device ${id} changed without a matching operation` };
      }
    } else if (n) {
      if (n.status !== 'certified' || n.certifiedEpoch !== next.epoch) {
        return { ok: false, error: `added device ${id} must be certified at the new epoch` };
      }
      changes.push({ type: 'add', deviceId: id });
    } else {
      return { ok: false, error: `device ${id} removed from the list` };
    }
  }

  if (changes.length !== 1) return { ok: false, error: 'expected exactly one change' };
  const [change] = changes;
  if (change.type !== expected.type || change.deviceId !== expected.deviceId) {
    return { ok: false, error: `expected ${expected.type} of ${expected.deviceId}, got ${change.type} of ${change.deviceId}` };
  }
  return { ok: true };
}
