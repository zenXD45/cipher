import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDeviceList,
  buildRoleCert,
  generateDeviceKeys,
  generateIdentityKeys,
  signCanonical
} from '../src/lib/deviceCrypto.js';
import { fingerprint } from '../src/lib/crypto.js';
import {
  chooseSendShape,
  decideListUpdate,
  listStatementHash,
  markPeerIdentitySeen,
  missingPeerDeviceIds,
  peerIdentitySeen,
  verificationCanonical,
  verifiedPeerDevices,
  verifyPeerProfile,
  verifyVerificationRow
} from '../src/lib/peerTrust.js';

const USER_ID = '64b000000000000000000001';
const PEER_ID = '64b000000000000000000002';
const MASTER_FP = 'f'.repeat(64);

function device(deviceId, certifiedEpoch = 1, status = 'certified') {
  return {
    deviceId,
    messageFingerprint: 'a'.repeat(64),
    signFingerprint: 'b'.repeat(64),
    status,
    certifiedEpoch
  };
}

function statement(epoch, devices) {
  return { v: 1, userId: PEER_ID, epoch, masterFingerprint: MASTER_FP, devices };
}

function memoryStorage() {
  const values = new Map();
  return {
    getItem: (key) => (values.has(key) ? values.get(key) : null),
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key)
  };
}

async function pinnedFrom(nextStatement, statementValue) {
  return {
    epoch: nextStatement.epoch,
    masterFingerprint: nextStatement.masterFingerprint,
    statementHash: await listStatementHash(nextStatement),
    statement: statementValue
  };
}

test('an unchanged list is accepted, and a user-initiated own change may pass', async () => {
  const previous = statement(1, [device('device-a')]);
  const pinned = await pinnedFrom(previous, previous);
  const sameHash = await listStatementHash(previous);

  assert.equal(
    decideListUpdate({
      isOwn: false,
      pinned,
      next: { statement: previous, epoch: 1, statementHash: sameHash }
    }).action,
    'accept'
  );

  const next = statement(2, [device('device-a'), device('device-b', 2)]);
  assert.equal(
    decideListUpdate({
      isOwn: true,
      userInitiated: true,
      pinned,
      next: { statement: next, epoch: 2, statementHash: await listStatementHash(next) }
    }).action,
    'accept'
  );
});

test('a peer one-delta addition is accepted with a notice, not a block', async () => {
  const previous = statement(1, [device('device-a')]);
  const next = statement(2, [device('device-a'), device('device-b', 2)]);
  const pinned = await pinnedFrom(previous, previous);

  const decision = decideListUpdate({
    isOwn: false,
    pinned,
    next: {
      statement: next,
      epoch: next.epoch,
      statementHash: await listStatementHash(next)
    }
  });

  assert.equal(decision.action, 'notify');
  assert.equal(decision.reason, 'device-added');
});

test('an unexpected own-list change blocks', async () => {
  const previous = statement(1, [device('device-a')]);
  const next = statement(2, [device('device-a'), device('device-b', 2)]);
  const pinned = await pinnedFrom(previous, previous);

  const decision = decideListUpdate({
    isOwn: true,
    pinned,
    next: {
      statement: next,
      epoch: next.epoch,
      statementHash: await listStatementHash(next)
    }
  });

  assert.equal(decision.action, 'block');
  assert.equal(decision.reason, 'unexpected-own-change');
});

test('a peer fork or epoch regression blocks', async () => {
  const previous = statement(3, [device('device-a', 1)]);
  const pinned = await pinnedFrom(previous, previous);

  const fork = statement(3, [device('device-a', 1), device('device-b', 2)]);
  const forkDecision = decideListUpdate({
    isOwn: false,
    pinned,
    next: { statement: fork, epoch: fork.epoch, statementHash: await listStatementHash(fork) }
  });
  assert.equal(forkDecision.action, 'block');
  assert.equal(forkDecision.reason, 'same-epoch-fork');

  const regressed = statement(2, [device('device-a', 1)]);
  const regressionDecision = decideListUpdate({
    isOwn: false,
    pinned,
    next: { statement: regressed, epoch: regressed.epoch, statementHash: await listStatementHash(regressed) }
  });
  assert.equal(regressionDecision.action, 'block');
  assert.equal(regressionDecision.reason, 'epoch-regression');

  const skip = statement(5, [device('device-a', 1), device('device-c', 5)]);
  const skipDecision = decideListUpdate({
    isOwn: false,
    pinned,
    next: { statement: skip, epoch: skip.epoch, statementHash: await listStatementHash(skip) }
  });
  assert.equal(skipDecision.action, 'block');
  assert.equal(skipDecision.reason, 'epoch-skip');
});

test('the same epoch with a different statement hash blocks', async () => {
  const previous = statement(1, [device('device-a')]);
  const pinned = await pinnedFrom(previous, previous);

  const decision = decideListUpdate({
    isOwn: false,
    pinned,
    next: { statement: previous, epoch: 1, statementHash: '0'.repeat(64) }
  });

  assert.equal(decision.action, 'block');
  assert.equal(decision.reason, 'same-epoch-fork');
});

test('once identity is seen, chooseSendShape never returns legacy', () => {
  const storage = memoryStorage();
  markPeerIdentitySeen(USER_ID, PEER_ID, storage);

  const peer = {
    identitySeen: peerIdentitySeen(USER_ID, PEER_ID, storage),
    identity: null,
    deviceList: null
  };
  const own = { identity: { masterSpki: 'x' } };

  assert.equal(peerIdentitySeen(USER_ID, PEER_ID, storage), true);
  assert.equal(chooseSendShape(peer, own), 'v2');
  assert.notEqual(chooseSendShape(peer, own), 'legacy-signed');
  assert.notEqual(chooseSendShape(peer, own), 'legacy');
  assert.notEqual(chooseSendShape({ identitySeen: true }, {}), 'legacy');
});

test('sticky identity rejects a later profile that omits the identity', async () => {
  const storage = memoryStorage();
  markPeerIdentitySeen(USER_ID, PEER_ID, storage);

  const result = await verifyPeerProfile(
    { id: PEER_ID, identity: null, deviceList: null },
    peerIdentitySeen(USER_ID, PEER_ID, storage) ? { seen: true } : null
  );

  assert.equal(result.ok, false);
  assert.equal(result.reason, 'identity-missing');
});

test('verifyPeerProfile accepts a signed list and rejects a bad list signature', async () => {
  const { master, selfSigning, userSigning } = await generateIdentityKeys();
  const { messageKeys, signKeys } = await generateDeviceKeys();
  const masterFingerprint = await fingerprint(master.publicKey);
  const identity = {
    masterSpki: master.publicKey,
    masterFingerprint,
    selfSigningSpki: selfSigning.publicKey,
    selfSigningFingerprint: await fingerprint(selfSigning.publicKey),
    selfSigningCert: await buildRoleCert('self-signing', selfSigning.publicKey, master.privateKey, PEER_ID),
    userSigningSpki: userSigning.publicKey,
    userSigningFingerprint: await fingerprint(userSigning.publicKey),
    userSigningCert: await buildRoleCert('user-signing', userSigning.publicKey, master.privateKey, PEER_ID)
  };
  const build = await buildDeviceList(
    {
      userId: PEER_ID,
      epoch: 1,
      masterFingerprint,
      devices: [
        {
          deviceId: 'device-a',
          messageFingerprint: await fingerprint(messageKeys.publicKey),
          signFingerprint: await fingerprint(signKeys.publicKey),
          status: 'certified',
          certifiedEpoch: 1
        }
      ]
    },
    master.privateKey
  );
  const profile = {
    id: PEER_ID,
    identity,
    deviceList: { statement: build.statement, signature: build.signature, epoch: 1 }
  };

  const accepted = await verifyPeerProfile(profile, null);
  assert.equal(accepted.ok, true);
  assert.equal(accepted.deviceList.statement.epoch, 1);

  const badSignature = await signCanonical(userSigning.privateKey, 'not the device list');
  const rejected = await verifyPeerProfile(
    { ...profile, deviceList: { ...profile.deviceList, signature: badSignature } },
    null
  );
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, 'bad-device-list-signature');
});

test('verifiedPeerDevices accepts only SPKIs that match the signed list', async () => {
  const { messageKeys, signKeys } = await generateDeviceKeys();
  const other = await generateDeviceKeys();
  const messageFingerprint = await fingerprint(messageKeys.publicKey);
  const signFingerprint = await fingerprint(signKeys.publicKey);
  const signedList = {
    v: 1,
    userId: PEER_ID,
    epoch: 1,
    masterFingerprint: MASTER_FP,
    devices: [
      {
        deviceId: 'device-a',
        messageFingerprint,
        signFingerprint,
        status: 'certified',
        certifiedEpoch: 1
      }
    ]
  };
  const row = {
    deviceId: 'device-a',
    messageSpki: messageKeys.publicKey,
    messageFingerprint,
    signSpki: signKeys.publicKey,
    signFingerprint,
    certificate: 'cert',
    status: 'certified',
    certifiedEpoch: 1
  };

  const accepted = await verifiedPeerDevices([row], signedList);
  assert.equal(accepted.length, 1);
  assert.equal(accepted[0].messageSpki, messageKeys.publicKey);

  const swapped = await verifiedPeerDevices(
    [{ ...row, messageSpki: other.messageKeys.publicKey }],
    signedList
  );
  assert.equal(swapped.length, 0);

  const swappedSign = await verifiedPeerDevices(
    [{ ...row, signSpki: other.signKeys.publicKey }],
    signedList
  );
  assert.equal(swappedSign.length, 0);

  const pending = await verifiedPeerDevices([{ ...row, status: 'pending' }], signedList);
  assert.equal(pending.length, 0);

  const unlisted = await verifiedPeerDevices([{ ...row, deviceId: 'device-b' }], signedList);
  assert.equal(unlisted.length, 0);
});

test('a stale peer key cache is detected and refilled from verified profile devices', async () => {
  const first = await generateDeviceKeys();
  const second = await generateDeviceKeys();
  const makeRow = async (deviceId, keys) => ({
    deviceId,
    messageSpki: keys.messageKeys.publicKey,
    messageFingerprint: await fingerprint(keys.messageKeys.publicKey),
    signSpki: keys.signKeys.publicKey,
    signFingerprint: await fingerprint(keys.signKeys.publicKey),
    certificate: `cert-${deviceId}`,
    status: 'certified',
    certifiedEpoch: 2
  });
  const rowA = await makeRow('device-a', first);
  const rowB = await makeRow('device-b', second);
  const signedList = {
    v: 1,
    userId: PEER_ID,
    epoch: 2,
    masterFingerprint: MASTER_FP,
    devices: [rowA, rowB].map(({ deviceId, messageFingerprint, signFingerprint }) => ({
      deviceId,
      messageFingerprint,
      signFingerprint,
      status: 'certified',
      certifiedEpoch: 2
    }))
  };

  assert.deepEqual(missingPeerDeviceIds(signedList, new Set(['device-a'])), ['device-b']);

  // The send path refetches profile.devices, filters them through the signed
  // list, and only then considers the new device addressable.
  const verified = await verifiedPeerDevices([rowA, rowB], signedList);
  assert.deepEqual(
    verified.map((row) => row.deviceId).sort(),
    ['device-a', 'device-b']
  );
  const cacheAfterRefresh = new Set(verified.map((row) => row.deviceId));
  assert.deepEqual(missingPeerDeviceIds(signedList, cacheAfterRefresh), []);
});

test('a changed master fingerprint blocks until the user accepts it', async () => {
  const { master } = await generateIdentityKeys();
  const identity = {
    masterSpki: master.publicKey,
    masterFingerprint: await fingerprint(master.publicKey)
  };

  const result = await verifyPeerProfile(
    { id: PEER_ID, identity, deviceList: null },
    { masterFingerprint: '0'.repeat(64) }
  );

  assert.equal(result.ok, false);
  assert.equal(result.reason, 'identity-changed');
});

test('the verification canonical binds account, peer MSK, signer and certified epoch', () => {
  const spki = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE';
  const canonical = verificationCanonical({
    userId: USER_ID,
    peerId: PEER_ID,
    peerMasterSpki: spki,
    signerDeviceId: 'device-a',
    deviceEpoch: 2
  });

  const encode = (value) => `${new TextEncoder().encode(value).length}:${value}`;
  assert.equal(
    canonical,
    ['cipher-user-verify-v1', USER_ID, PEER_ID, spki, 'device-a', '2'].map(encode).join('')
  );
  assert.notEqual(
    canonical,
    verificationCanonical({
      userId: USER_ID,
      peerId: PEER_ID,
      peerMasterSpki: spki,
      signerDeviceId: 'device-a',
      deviceEpoch: 3
    })
  );
});

test('a verification row must be the own USK signature from a certified signer', async () => {
  const own = await generateIdentityKeys();
  const peer = await generateIdentityKeys();
  const peerMasterFingerprint = await fingerprint(peer.master.publicKey);
  const pin = {
    masterFingerprint: peerMasterFingerprint,
    identity: { masterSpki: peer.master.publicKey }
  };
  const signed = verificationCanonical({
    userId: USER_ID,
    peerId: PEER_ID,
    peerMasterSpki: peer.master.publicKey,
    signerDeviceId: 'device-a',
    deviceEpoch: 2
  });
  const row = {
    peerId: PEER_ID,
    peerMasterFingerprint,
    signerDeviceId: 'device-a',
    deviceEpoch: 2,
    signature: await signCanonical(own.userSigning.privateKey, signed)
  };
  const context = {
    userId: USER_ID,
    uskSpki: own.userSigning.publicKey,
    certifiedSigners: new Set(['device-a'])
  };

  assert.equal(await verifyVerificationRow(row, pin, context), true);

  // The signer must still be certified in our own signed list.
  assert.equal(
    await verifyVerificationRow(row, pin, { ...context, certifiedSigners: new Set(['device-b']) }),
    false
  );

  // A tampered epoch or signature no longer verifies.
  assert.equal(await verifyVerificationRow({ ...row, deviceEpoch: 3 }, pin, context), false);
  const flipped = row.signature.slice(0, -4) + (row.signature.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  assert.equal(await verifyVerificationRow({ ...row, signature: flipped }, pin, context), false);

  // A row signed by the peer's USK is not ours and must be rejected.
  assert.equal(
    await verifyVerificationRow(
      { ...row, signature: await signCanonical(peer.userSigning.privateKey, signed) },
      pin,
      context
    ),
    false
  );

  // The peer fingerprint in the row must match the pin.
  assert.equal(
    await verifyVerificationRow({ ...row, peerMasterFingerprint: 'a'.repeat(64) }, pin, context),
    false
  );
});
