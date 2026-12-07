import { sha256Hex } from './canonical.js';
import { deviceListCanonical, deviceListDelta, verifyDeviceList } from './deviceCrypto.js';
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

// D18: once a peer identity has been seen, legacy is never an option again.
// `legacySupported` is the caller's statement that the peer still has a legacy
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
