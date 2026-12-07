import { canon, sha256Hex } from './canonical.js';
import { deviceListCanonical, deviceListDelta, verifyCanonical, verifyDeviceList } from './deviceCrypto.js';
import { fingerprint } from './crypto.js';

// The pin comparison hash. It covers exactly the MSK-signed statement, so the
// same epoch with any different list is detected as a fork.
export async function listStatementHash(statement) {
  if (!statement) return null;
  return sha256Hex(deviceListCanonical(statement));
}

function statementOf(value) {
  return value?.statement ?? value ?? null;
}

function epochOf(value, statement) {
  const epoch = value?.epoch ?? statement?.epoch;
  return Number.isInteger(epoch) ? epoch : null;
}

// D28: the one-delta rule. A first sighting or an identity reset is not a list
// transition; it is handled by the caller's pin/identity flow. Everything that
// moves the pinned list must be exactly the pinned statement plus one device
// addition/removal at epoch + 1. Own changes are never auto-accepted because
// only the user knows whether they initiated the change.
export function decideListUpdate({ isOwn = false, pinned, next, userInitiated = false } = {}) {
  const nextStatement = statementOf(next);

  if (!pinned || !Number.isInteger(pinned.epoch)) return { action: 'accept' };

  const nextFingerprint = nextStatement?.masterFingerprint ?? next?.masterFingerprint ?? null;
  if (pinned.masterFingerprint && nextFingerprint && nextFingerprint !== pinned.masterFingerprint) {
    return { action: 'accept', reason: 'identity-changed' };
  }

  const nextEpoch = epochOf(next, nextStatement);
  if (nextEpoch === null) return { action: 'block', reason: 'missing-epoch' };
  if (nextEpoch < pinned.epoch) return { action: 'block', reason: 'epoch-regression' };

  if (nextEpoch === pinned.epoch) {
    const nextHash = next?.statementHash ?? null;
    if (!nextHash || !pinned.statementHash) {
      return { action: 'block', reason: 'missing-statement-hash' };
    }
    if (nextHash !== pinned.statementHash) {
      return { action: 'block', reason: 'same-epoch-fork' };
    }
    return { action: 'accept' };
  }

  if (nextEpoch !== pinned.epoch + 1) return { action: 'block', reason: 'epoch-skip' };

  const delta = deviceListDelta(pinned.statement, nextStatement);
  if (!delta) return { action: 'block', reason: 'non-one-delta' };
  if (isOwn) {
    // Only the caller's explicit user-initiated context can accept an own-list
    // change; the helper itself never assumes one.
    return userInitiated
      ? { action: 'accept', reason: 'own-change', delta }
      : { action: 'block', reason: 'unexpected-own-change', delta };
  }

  return {
    action: 'notify',
    reason: delta.type === 'add' ? 'device-added' : 'device-removed',
    delta
  };
}

// Certified device IDs from the pinned statement that have no cached message
// key yet. A non-empty result means the caller must refresh the peer profile
// before sealing, otherwise a newly added device cannot be addressed.
export function missingPeerDeviceIds(statement, cachedDeviceIds) {
  const cached = cachedDeviceIds instanceof Set ? cachedDeviceIds : new Set(cachedDeviceIds ?? []);
  return (statement?.devices ?? [])
    .filter(
      (entry) =>
        entry?.status === 'certified' &&
        typeof entry.deviceId === 'string' &&
        !cached.has(entry.deviceId)
    )
    .map((entry) => entry.deviceId);
}

// The server's public device rows are unsigned. Accept one only when the
// pinned signed list has a certified entry for the same deviceId and both SPKIs
// hash to that entry's signed fingerprints. Pending, revoked and unlisted
// devices are ignored.
export async function verifiedPeerDevices(profileDevices, statement) {
  if (!Array.isArray(profileDevices) || !Array.isArray(statement?.devices)) return [];
  const listed = new Map(statement.devices.map((entry) => [entry.deviceId, entry]));
  const verified = [];

  for (const device of profileDevices) {
    if (device?.status !== 'certified' || typeof device.deviceId !== 'string') continue;
    const entry = listed.get(device.deviceId);
    if (!entry || entry.status !== 'certified') continue;
    if (typeof device.messageSpki !== 'string' || typeof device.signSpki !== 'string') continue;

    let messageFingerprint;
    let signFingerprint;
    try {
      messageFingerprint = await fingerprint(device.messageSpki);
      signFingerprint = await fingerprint(device.signSpki);
    } catch {
      continue;
    }
    if (
      messageFingerprint !== entry.messageFingerprint ||
      signFingerprint !== entry.signFingerprint
    ) {
      continue;
    }
    verified.push({ ...device, status: 'certified' });
  }

  return verified;
}

// D18: once a peer identity has been seen, legacy is never an option again.// `legacySupported` is the caller's statement that the peer still has a legacy
// key (no identity) and this browser can seal to it.
export function chooseSendShape(peer = {}, own = {}) {
  if (peer.blocked) return 'blocked';

  const identitySeen = Boolean(peer.identitySeen || peer.identity);
  const ownHasIdentity = Boolean(own.identity || own.identityKeys || own.hasIdentity);

  if (identitySeen) return ownHasIdentity ? 'v2' : 'blocked';
  if (ownHasIdentity) return peer.legacySupported === false ? 'blocked' : 'legacy-signed';
  return own.legacySupported === false ? 'blocked' : 'legacy';
}

// Verify the peer profile's signed device list under the peer MSK. A pinned
// peer that later omits its identity is rejected so a server cannot force a
// downgrade to legacy. A missing identity without a pin is a pre-identity peer
// and is allowed through the legacy path.
export async function verifyPeerProfile(profile, pinned) {
  if (!profile || typeof profile !== 'object') {
    return { ok: false, identity: null, deviceList: null, reason: 'profile-missing' };
  }

  const identity = profile.identity ?? null;
  const deviceList = profile.deviceList ?? null;

  if (!identity) {
    if (pinned) return { ok: false, identity: null, deviceList: null, reason: 'identity-missing' };
    return { ok: true, identity: null, deviceList: null };
  }
  if (typeof identity.masterSpki !== 'string' || typeof identity.masterFingerprint !== 'string') {
    return { ok: false, identity, deviceList: null, reason: 'identity-malformed' };
  }
  if (pinned?.masterFingerprint && pinned.masterFingerprint !== identity.masterFingerprint) {
    return { ok: false, identity, deviceList: null, reason: 'identity-changed' };
  }

  let computedFingerprint;
  try {
    computedFingerprint = await fingerprint(identity.masterSpki);
  } catch {
    return { ok: false, identity, deviceList: null, reason: 'identity-malformed' };
  }
  if (computedFingerprint !== identity.masterFingerprint) {
    return { ok: false, identity, deviceList: null, reason: 'identity-malformed' };
  }

  if (!deviceList?.statement || typeof deviceList.signature !== 'string') {
    return { ok: false, identity, deviceList: null, reason: 'device-list-missing' };
  }
  if (!(await verifyDeviceList(deviceList.statement, deviceList.signature, identity.masterSpki))) {
    return { ok: false, identity, deviceList: null, reason: 'bad-device-list-signature' };
  }
  if (profile.id && String(deviceList.statement.userId) !== String(profile.id)) {
    return { ok: false, identity, deviceList: null, reason: 'device-list-user-mismatch' };
  }

  return { ok: true, identity, deviceList };
}

function seenKey(userId, peerId) {
  return `cipher:peer-identity-seen:${userId}:${peerId}`;
}

function storageOf(storage) {
  if (storage) return storage;
  return typeof localStorage === 'undefined' ? null : localStorage;
}

// Sticky per peer: once a peer identity is observed, legacy is refused for that
// peer even if a later profile drops the identity.
export function peerIdentitySeen(userId, peerId, storage) {
  const target = storageOf(storage);
  if (!target) return false;
  try {
    return target.getItem(seenKey(userId, peerId)) === '1';
  } catch {
    return false;
  }
}

export function markPeerIdentitySeen(userId, peerId, storage) {
  const target = storageOf(storage);
  if (!target) return;
  try {
    target.setItem(seenKey(userId, peerId), '1');
  } catch {
    /* storage unavailable; the caller still has the in-memory pin */
  }
}

// The canonical an outgoing verification signature covers. `deviceEpoch` is
// the signer device's certified epoch — the server stamps the same value on the
// stored row, so it is fixed at certification and never the current list epoch.
export function verificationCanonical({
  userId,
  peerId,
  peerMasterSpki,
  signerDeviceId,
  deviceEpoch
}) {
  return canon(
    'cipher-user-verify-v1',
    String(userId),
    String(peerId),
    peerMasterSpki,
    signerDeviceId,
    String(deviceEpoch)
  );
}

// A synced row is this user's own outgoing USK signature over the pinned peer
// MSK. It only counts when its signer is still certified in our signed list and
// the signature verifies with our own user-signing key.
export async function verifyVerificationRow(row, pin, { userId, uskSpki, certifiedSigners } = {}) {
  if (!row || !pin?.identity?.masterSpki || !uskSpki) return false;
  if (!certifiedSigners?.has(row.signerDeviceId)) return false;
  if (pin.masterFingerprint !== row.peerMasterFingerprint) return false;
  if (!Number.isInteger(row.deviceEpoch)) return false;

  const signed = verificationCanonical({
    userId,
    peerId: row.peerId,
    peerMasterSpki: pin.identity.masterSpki,
    signerDeviceId: row.signerDeviceId,
    deviceEpoch: row.deviceEpoch
  });
  return verifyCanonical(uskSpki, signed, row.signature);
}
