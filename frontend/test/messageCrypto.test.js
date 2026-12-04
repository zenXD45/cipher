import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256Hex } from '../src/lib/canonical.js';
import { fromB64, openMessage, buildAad } from '../src/lib/crypto.js';
import {
  generateDeviceKeys,
  generateIdentityKeys,
  buildRoleCert,
  buildDeviceCert
} from '../src/lib/deviceCrypto.js';
import {
  sealMessageV2,
  openMessageV2,
  sealLegacySigned,
  verifyLegacySigned,
  verifyV2Message
} from '../src/lib/messageCrypto.js';

const SENDER_ID = '64b000000000000000000001';
const RECIPIENT_ID = '64b000000000000000000002';

async function makeIdentity(userId) {
  const { master, selfSigning } = await generateIdentityKeys();
  const masterFingerprint = await sha256Hex(fromB64(master.publicKey));
  const selfSigningCert = await buildRoleCert(
    'self-signing',
    selfSigning.publicKey,
    master.privateKey,
    userId
  );
  return { userId, master, selfSigning, masterFingerprint, selfSigningCert };
}

async function makeDevice(userId, identity, deviceId) {
  const { messageKeys, signKeys } = await generateDeviceKeys();
  const certificate = await buildDeviceCert(
    { userId, deviceId, messageSpki: messageKeys.publicKey, signSpki: signKeys.publicKey },
    identity.selfSigning.privateKey
  );
  return { userId, deviceId, messageKeys, signKeys, certificate };
}

// The self-contained sender chain carried inside a message.
function senderChain(identity, device) {
  return {
    deviceId: device.deviceId,
    messageSpki: device.messageKeys.publicKey,
    signSpki: device.signKeys.publicKey,
    certificate: device.certificate,
    selfSigningSpki: identity.selfSigning.publicKey,
    selfSigningCert: identity.selfSigningCert,
    masterFingerprint: identity.masterFingerprint
  };
}

// The pinned peer identity: public identity plus the (already-verified) current list.
function pinnedPeer(identity, deviceList) {
  return {
    masterSpki: identity.master.publicKey,
    masterFingerprint: identity.masterFingerprint,
    selfSigningSpki: identity.selfSigning.publicKey,
    selfSigningCert: identity.selfSigningCert,
    deviceList
  };
}

// A certified-device entry for sealMessageV2's `devices` argument.
function sealDevice(userId, device) {
  return { userId, deviceId: device.deviceId, messageSpki: device.messageKeys.publicKey, status: 'certified' };
}

async function sealFullV2({ senderIdentity, senderDevice, recipientId, devices, senderEpoch, recipientEpoch, text }) {
  const { payload, signature, nonce } = await sealMessageV2({
    text,
    senderId: senderIdentity.userId,
    recipientId,
    senderDevice: senderChain(senderIdentity, senderDevice),
    devices,
    senderEpoch,
    recipientEpoch,
    signPrivateKey: senderDevice.signKeys.privateKey
  });
  return {
    senderId: senderIdentity.userId,
    recipientId,
    senderDeviceId: senderDevice.deviceId,
    senderEpoch,
    recipientEpoch,
    nonce,
    signature,
    senderDevice: senderChain(senderIdentity, senderDevice),
    payload
  };
}

test('v2 round-trips on every certified device and locks a missing copy', async () => {
  const senderIdentity = await makeIdentity(SENDER_ID);
  const recipientIdentity = await makeIdentity(RECIPIENT_ID);
  const senderA = await makeDevice(SENDER_ID, senderIdentity, 'sender-a');
  const senderB = await makeDevice(SENDER_ID, senderIdentity, 'sender-b');
  const recipA = await makeDevice(RECIPIENT_ID, recipientIdentity, 'recip-a');
  const recipB = await makeDevice(RECIPIENT_ID, recipientIdentity, 'recip-b');

  const message = await sealFullV2({
    senderIdentity,
    senderDevice: senderA,
    recipientId: RECIPIENT_ID,
    devices: [
      sealDevice(SENDER_ID, senderA),
      sealDevice(SENDER_ID, senderB),
      sealDevice(RECIPIENT_ID, recipA),
      sealDevice(RECIPIENT_ID, recipB)
    ],
    senderEpoch: 2,
    recipientEpoch: 3,
    text: 'hello multi-device'
  });

  assert.equal(message.payload.v, 2);
  assert.equal(message.payload.alg, 'AES-GCM');
  assert.equal(message.payload.keys.length, 4);

  for (const device of [senderA, senderB, recipA, recipB]) {
    const opened = await openMessageV2(message, {
      myUserId: device.userId,
      myDeviceId: device.deviceId,
      privateKey: device.messageKeys.privateKey
    });
    assert.deepEqual(opened, { text: 'hello multi-device' });
  }

  const outsider = await makeDevice(SENDER_ID, senderIdentity, 'outsider');
  const locked = await openMessageV2(message, {
    myUserId: outsider.userId,
    myDeviceId: outsider.deviceId,
    privateKey: outsider.messageKeys.privateKey
  });
  assert.deepEqual(locked, { locked: 'missing-copy' });
});

test('openMessageV2 reports different-device when the copy key does not match', async () => {
  const senderIdentity = await makeIdentity(SENDER_ID);
  const senderA = await makeDevice(SENDER_ID, senderIdentity, 'sender-a');
  const recipientIdentity = await makeIdentity(RECIPIENT_ID);
  const recipA = await makeDevice(RECIPIENT_ID, recipientIdentity, 'recip-a');
  const otherDevice = await makeDevice(RECIPIENT_ID, recipientIdentity, 'other-recip');

  const message = await sealFullV2({
    senderIdentity,
    senderDevice: senderA,
    recipientId: RECIPIENT_ID,
    devices: [sealDevice(SENDER_ID, senderA), sealDevice(RECIPIENT_ID, recipA)],
    senderEpoch: 1,
    recipientEpoch: 1,
    text: 'key mismatch'
  });

  // an entry exists for recipA.deviceId, but we present a different private key
  const wrong = await openMessageV2(message, {
    myUserId: recipA.userId,
    myDeviceId: recipA.deviceId,
    privateKey: otherDevice.messageKeys.privateKey
  });
  assert.deepEqual(wrong, { locked: 'different-device' });
});

test('tampering with iv, ct, alg, v, keysHash or the copy set fails verification', async () => {
  const senderIdentity = await makeIdentity(SENDER_ID);
  const senderA = await makeDevice(SENDER_ID, senderIdentity, 'sender-a');
  const recipientIdentity = await makeIdentity(RECIPIENT_ID);
  const recipA = await makeDevice(RECIPIENT_ID, recipientIdentity, 'recip-a');

  const devices = [sealDevice(SENDER_ID, senderA), sealDevice(RECIPIENT_ID, recipA)];
  const message = await sealFullV2({
    senderIdentity,
    senderDevice: senderA,
    recipientId: RECIPIENT_ID,
    devices,
    senderEpoch: 1,
    recipientEpoch: 1,
    text: 'tamper me'
  });

  const peer = pinnedPeer(senderIdentity, {
    devices: [{ deviceId: senderA.deviceId, status: 'certified' }]
  });

  assert.equal(await verifyV2Message(message, peer), 'verified');

  const withPayload = (patch) => ({ ...message, payload: { ...message.payload, ...patch } });

  // structural tamper of v -> locked
  assert.equal(await verifyV2Message(withPayload({ v: 3 }), peer), 'locked');
  // field tampering -> signature no longer verifies -> unverified
  assert.equal(await verifyV2Message(withPayload({ iv: 'AAAA' }), peer), 'unverified');
  assert.equal(await verifyV2Message(withPayload({ ct: 'AAAA' }), peer), 'unverified');
  assert.equal(await verifyV2Message(withPayload({ alg: 'AES-CBC' }), peer), 'unverified');

  // tampering the copy set (and therefore keysHash) -> unverified
  const extraKey = {
    ...message.payload.keys[0],
    wrappedKey: message.payload.keys[0].wrappedKey.slice(0, -2) + 'AA'
  };
  assert.equal(await verifyV2Message(withPayload({ keys: [...message.payload.keys, extraKey] }), peer), 'unverified');
  assert.equal(await verifyV2Message(withPayload({ keys: message.payload.keys.slice(1) }), peer), 'unverified');
});

test('signed legacy round-trips, decrypts, and every signed field is covered', async () => {
  const senderIdentity = await makeIdentity(SENDER_ID);
  const senderDevice = await makeDevice(SENDER_ID, senderIdentity, 'sender-a');
  const recipientIdentity = await makeIdentity(RECIPIENT_ID);
  const recipDevice = await makeDevice(RECIPIENT_ID, recipientIdentity, 'recip-a');

  const result = await sealLegacySigned({
    text: 'legacy hello',
    ownSpki: senderDevice.messageKeys.publicKey,
    peerSpki: recipDevice.messageKeys.publicKey,
    ids: { senderId: SENDER_ID, recipientId: RECIPIENT_ID },
    senderDevice: senderChain(senderIdentity, senderDevice),
    senderEpoch: 1,
    signPrivateKey: senderDevice.signKeys.privateKey
  });

  assert.equal(result.senderDeviceId, senderDevice.deviceId);
  assert.equal(result.senderEpoch, 1);
  assert.ok(result.signature);
  assert.equal(result.forSender.alg, 'AES-GCM');
  assert.equal(result.forRecipient.alg, 'AES-GCM');

  // the legacy copy still decrypts on both sides
  const aad = buildAad({ senderId: SENDER_ID, recipientId: RECIPIENT_ID, keyId: result.keyId, nonce: result.nonce });
  assert.deepEqual(await openMessage(result.forRecipient, recipDevice.messageKeys.privateKey, aad), {
    text: 'legacy hello',
    authenticated: true
  });
  assert.deepEqual(await openMessage(result.forSender, senderDevice.messageKeys.privateKey, aad), {
    text: 'legacy hello',
    authenticated: true
  });

  const peerIdentity = { masterSpki: senderIdentity.master.publicKey, masterFingerprint: senderIdentity.masterFingerprint };

  const message = {
    senderId: SENDER_ID,
    recipientId: RECIPIENT_ID,
    senderDeviceId: result.senderDeviceId,
    senderEpoch: result.senderEpoch,
    keyId: result.keyId,
    nonce: result.nonce,
    forSender: result.forSender,
    forRecipient: result.forRecipient,
    signature: result.signature,
    senderDevice: senderChain(senderIdentity, senderDevice)
  };

  assert.equal(await verifyLegacySigned(message, peerIdentity), true);

  // a malformed body returns false instead of throwing
  assert.equal(await verifyLegacySigned({ senderId: SENDER_ID }, peerIdentity), false);

  // every field in the signed canonical is covered: mutating any one fails
  const mutate = (patch) => ({ ...message, ...patch });
  assert.equal(await verifyLegacySigned(mutate({ senderId: RECIPIENT_ID }), peerIdentity), false);
  assert.equal(await verifyLegacySigned(mutate({ recipientId: SENDER_ID }), peerIdentity), false);
  assert.equal(await verifyLegacySigned(mutate({ senderDeviceId: 'other' }), peerIdentity), false);
  assert.equal(await verifyLegacySigned(mutate({ nonce: 'AAAA' }), peerIdentity), false);
  assert.equal(await verifyLegacySigned(mutate({ senderEpoch: 2 }), peerIdentity), false);
  assert.equal(await verifyLegacySigned(mutate({ keyId: 'AAAA' }), peerIdentity), false);
  assert.equal(
    await verifyLegacySigned(mutate({ forSender: { ...result.forSender, ct: 'AAAA' } }), peerIdentity),
    false
  );
  assert.equal(
    await verifyLegacySigned(mutate({ forSender: { ...result.forSender, iv: 'AAAA' } }), peerIdentity),
    false
  );
  assert.equal(
    await verifyLegacySigned(mutate({ forSender: { ...result.forSender, alg: 'AES-CBC' } }), peerIdentity),
    false
  );
  assert.equal(
    await verifyLegacySigned(mutate({ forRecipient: { ...result.forRecipient, ct: 'AAAA' } }), peerIdentity),
    false
  );
  assert.equal(
    await verifyLegacySigned(mutate({ forRecipient: { ...result.forRecipient, iv: 'AAAA' } }), peerIdentity),
    false
  );
  assert.equal(
    await verifyLegacySigned(mutate({ forRecipient: { ...result.forRecipient, alg: 'AES-CBC' } }), peerIdentity),
    false
  );
  assert.equal(
    await verifyLegacySigned(mutate({ senderDevice: { ...message.senderDevice, signSpki: 'AAAA' } }), peerIdentity),
    false
  );
});

test('verifyV2Message reports verified, device-removed, unverified and locked', async () => {
  const senderIdentity = await makeIdentity(SENDER_ID);
  const senderA = await makeDevice(SENDER_ID, senderIdentity, 'sender-a');
  const recipientIdentity = await makeIdentity(RECIPIENT_ID);
  const recipA = await makeDevice(RECIPIENT_ID, recipientIdentity, 'recip-a');

  const devices = [sealDevice(SENDER_ID, senderA), sealDevice(RECIPIENT_ID, recipA)];
  const message = await sealFullV2({
    senderIdentity,
    senderDevice: senderA,
    recipientId: RECIPIENT_ID,
    devices,
    senderEpoch: 1,
    recipientEpoch: 1,
    text: 'attribution'
  });

  // verified: sender device certified in the current list
  assert.equal(
    await verifyV2Message(message, pinnedPeer(senderIdentity, { devices: [{ deviceId: senderA.deviceId, status: 'certified' }] })),
    'verified'
  );

  // device-removed: chain verifies but the sender device is revoked in the current list
  assert.equal(
    await verifyV2Message(message, pinnedPeer(senderIdentity, { devices: [{ deviceId: senderA.deviceId, status: 'revoked' }] })),
    'device-removed'
  );

  // unverified: tampered certificate breaks the chain
  assert.equal(
    await verifyV2Message(
      { ...message, senderDevice: { ...message.senderDevice, certificate: 'AAAA' } },
      pinnedPeer(senderIdentity, { devices: [{ deviceId: senderA.deviceId, status: 'certified' }] })
    ),
    'unverified'
  );

  // unverified: a different master fingerprint breaks the chain-to-pin
  assert.equal(
    await verifyV2Message(
      { ...message, senderDevice: { ...message.senderDevice, masterFingerprint: 'f'.repeat(64) } },
      pinnedPeer(senderIdentity, { devices: [{ deviceId: senderA.deviceId, status: 'certified' }] })
    ),
    'unverified'
  );

  // locked: malformed payload
  assert.equal(await verifyV2Message({ ...message, payload: null }, pinnedPeer(senderIdentity)), 'locked');
});
