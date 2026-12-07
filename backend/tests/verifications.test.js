import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { connectTestDb, closeTestDb, makeApp, signup } from './helpers.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Verification } from '../models/Verification.js';
import { canon } from '../utils/canonical.js';
import { makeIdentity, makeDevice, makeDeviceList, signRequest } from './deviceFixtures.js';

let app;

const uniq = () => crypto.randomBytes(6).toString('hex');
const auth = (token) => ({ Authorization: `Bearer ${token}` });

function signEc(privateKey, canonical) {
  return crypto
    .sign('sha256', Buffer.from(canonical, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64');
}

function publicIdentityPayload(identity) {
  const { userId, ...rest } = identity;
  return rest;
}

// Bootstrap a real account with a certified device and its epoch-1 signed list.
async function bootstrapUser(prefix) {
  const reg = await signup(app, `${prefix}${uniq()}`);
  const userId = reg.user.id;
  const identityResult = makeIdentity(userId);
  const approver = makeDevice(userId, identityResult, 'Primary');
  approver.device.status = 'certified';
  approver.device.certifiedEpoch = 1;
  const { statement, signature } = makeDeviceList(userId, identityResult, [approver], 1);
  const res = await request(app)
    .post('/api/identity/bootstrap')
    .set(auth(reg.token))
    .send({
      bootstrapToken: reg.bootstrapToken,
      identity: publicIdentityPayload(identityResult.identity),
      device: {
        deviceId: approver.device.deviceId,
        name: 'Primary',
        messageSpki: approver.device.messageSpki,
        signSpki: approver.device.signSpki,
        certificate: approver.device.certificate
      },
      deviceList: statement,
      statementSignature: signature
    });
  assert.equal(res.status, 201);
  return { reg, userId, identityResult, approver };
}

// A peer needs only a current identity; it never acts in these tests.
async function createPeer(prefix) {
  const user = await User.create({ username: `${prefix}${uniq()}` });
  const { identity } = makeIdentity(String(user._id));
  await User.updateOne({ _id: user._id }, { $set: { identity: publicIdentityPayload(identity) } });
  return { userId: String(user._id), identity };
}

function uskSignature({ signingKey, signerId, peerId, peerMasterSpki, signerDeviceId, epoch }) {
  return signEc(
    signingKey,
    canon('cipher-user-verify-v1', signerId, peerId, peerMasterSpki, signerDeviceId, String(epoch))
  );
}

function signedPut({ token, device, peerId, body }) {
  const raw = JSON.stringify(body);
  return request(app)
    .put(`/api/verifications/${peerId}`)
    .set(auth(token))
    .set(signRequest(device, 'PUT', `/api/verifications/${peerId}`, raw))
    .set('content-type', 'application/json')
    .send(raw);
}

async function seedDevice(userId, identityResult, status) {
  const device = makeDevice(userId, identityResult, status === 'pending' ? 'Pending' : 'Second');
  device.device.status = status;
  if (status === 'pending') {
    device.device.certifiedEpoch = undefined;
    device.device.expiresAt = new Date(Date.now() + 60 * 60 * 1000);
  } else {
    device.device.certifiedEpoch = 2;
  }
  await Device.create({ ...device.device });
  return device;
}

describe('contact verification signatures', () => {
  before(async () => {
    await connectTestDb();
    app = makeApp();
  });
  after(closeTestDb);

  test('a valid USK signature is stored with the signer device and epoch', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser('vok');
    const peer = await createPeer('vpeer');
    const signature = uskSignature({
      signingKey: identityResult.keys.userSigning.privateKey,
      signerId: userId,
      peerId: peer.userId,
      peerMasterSpki: peer.identity.masterSpki,
      signerDeviceId: approver.device.deviceId,
      epoch: 1
    });
    const body = { peerMasterFingerprint: peer.identity.masterFingerprint, signature };

    const res = await signedPut({ token: reg.token, device: approver, peerId: peer.userId, body });
    assert.equal(res.status, 200);
    assert.equal(res.body.verification.peerMasterFingerprint, peer.identity.masterFingerprint);
    assert.equal(res.body.verification.signerDeviceId, approver.device.deviceId);
    assert.equal(res.body.verification.deviceEpoch, 1);
    assert.equal(res.body.verification.signature, signature);

    const row = await Verification.findOne({ userId, peerId: peer.userId }).lean();
    assert.ok(row);
    assert.equal(row.peerMasterFingerprint, peer.identity.masterFingerprint);
    assert.equal(row.signerDeviceId, approver.device.deviceId);
    assert.equal(row.deviceEpoch, 1);
    assert.equal(row.signature, signature);

    // A re-verification replaces the row rather than creating a second one.
    const again = await signedPut({ token: reg.token, device: approver, peerId: peer.userId, body });
    assert.equal(again.status, 200);
    assert.equal(await Verification.countDocuments({ userId, peerId: peer.userId }), 1);
  });

  test('a wrong USK, wrong peer MSK, or pending/revoked signer is rejected', async () => {
    const { reg, userId, identityResult, approver } = await bootstrapUser('vbad');
    const peer = await createPeer('vbadpeer');
    const validSignature = uskSignature({
      signingKey: identityResult.keys.userSigning.privateKey,
      signerId: userId,
      peerId: peer.userId,
      peerMasterSpki: peer.identity.masterSpki,
      signerDeviceId: approver.device.deviceId,
      epoch: 1
    });

    const wrongUsk = await signedPut({
      token: reg.token,
      device: approver,
      peerId: peer.userId,
      body: {
        peerMasterFingerprint: peer.identity.masterFingerprint,
        signature: uskSignature({
          signingKey: identityResult.keys.selfSigning.privateKey,
          signerId: userId,
          peerId: peer.userId,
          peerMasterSpki: peer.identity.masterSpki,
          signerDeviceId: approver.device.deviceId,
          epoch: 1
        })
      }
    });
    assert.equal(wrongUsk.status, 403, 'SSK must not stand in for the USK');

    const wrongPeerMsk = await signedPut({
      token: reg.token,
      device: approver,
      peerId: peer.userId,
      body: { peerMasterFingerprint: 'b'.repeat(64), signature: validSignature }
    });
    assert.equal(wrongPeerMsk.status, 409);

    const wrongSignerDevice = await signedPut({
      token: reg.token,
      device: approver,
      peerId: peer.userId,
      body: {
        peerMasterFingerprint: peer.identity.masterFingerprint,
        signature: uskSignature({
          signingKey: identityResult.keys.userSigning.privateKey,
          signerId: userId,
          peerId: peer.userId,
          peerMasterSpki: peer.identity.masterSpki,
          signerDeviceId: crypto.randomBytes(16).toString('hex'),
          epoch: 1
        })
      }
    });
    assert.equal(wrongSignerDevice.status, 403, 'the signed signer device must be the request device');

    const pending = await seedDevice(userId, identityResult, 'pending');
    const pendingRes = await signedPut({
      token: reg.token,
      device: pending,
      peerId: peer.userId,
      body: {
        peerMasterFingerprint: peer.identity.masterFingerprint,
        signature: uskSignature({
          signingKey: identityResult.keys.userSigning.privateKey,
          signerId: userId,
          peerId: peer.userId,
          peerMasterSpki: peer.identity.masterSpki,
          signerDeviceId: pending.device.deviceId,
          epoch: 2
        })
      }
    });
    assert.equal(pendingRes.status, 403, 'a pending device cannot upload verifications');

    const revoked = await seedDevice(userId, identityResult, 'revoked');
    const revokedRes = await signedPut({
      token: reg.token,
      device: revoked,
      peerId: peer.userId,
      body: {
        peerMasterFingerprint: peer.identity.masterFingerprint,
        signature: uskSignature({
          signingKey: identityResult.keys.userSigning.privateKey,
          signerId: userId,
          peerId: peer.userId,
          peerMasterSpki: peer.identity.masterSpki,
          signerDeviceId: revoked.device.deviceId,
          epoch: 2
        })
      }
    });
    assert.equal(revokedRes.status, 403, 'a revoked device cannot upload verifications');

    // Certified in the Device table but absent from the MSK-signed list: the
    // spec requires the signer to be currently certified in the signed list.
    const unlisted = await seedDevice(userId, identityResult, 'certified');
    const unlistedRes = await signedPut({
      token: reg.token,
      device: unlisted,
      peerId: peer.userId,
      body: {
        peerMasterFingerprint: peer.identity.masterFingerprint,
        signature: uskSignature({
          signingKey: identityResult.keys.userSigning.privateKey,
          signerId: userId,
          peerId: peer.userId,
          peerMasterSpki: peer.identity.masterSpki,
          signerDeviceId: unlisted.device.deviceId,
          epoch: 2
        })
      }
    });
    assert.equal(unlistedRes.status, 403, 'the signer must be certified in the signed list');

    assert.equal(await Verification.countDocuments({ userId }), 0);
  });

  test('listVerifications returns only the caller rows', async () => {
    const alice = await bootstrapUser('valice');
    const bob = await bootstrapUser('vbob');
    const peerC = await createPeer('vpeerc');
    const peerD = await createPeer('vpeerd');

    for (const [actor, peer] of [
      [alice, peerC],
      [alice, peerD],
      [bob, peerC]
    ]) {
      const body = {
        peerMasterFingerprint: peer.identity.masterFingerprint,
        signature: uskSignature({
          signingKey: actor.identityResult.keys.userSigning.privateKey,
          signerId: actor.userId,
          peerId: peer.userId,
          peerMasterSpki: peer.identity.masterSpki,
          signerDeviceId: actor.approver.device.deviceId,
          epoch: 1
        })
      };
      const res = await signedPut({
        token: actor.reg.token,
        device: actor.approver,
        peerId: peer.userId,
        body
      });
      assert.equal(res.status, 200);
    }

    const aliceList = await request(app).get('/api/verifications').set(auth(alice.reg.token));
    assert.equal(aliceList.headers['cache-control'], 'no-store');
    assert.equal(aliceList.status, 200);
    const alicePeers = new Set(aliceList.body.verifications.map((row) => row.peerId));
    assert.deepEqual(alicePeers, new Set([peerC.userId, peerD.userId]));
    for (const row of aliceList.body.verifications) {
      assert.equal(row.signerDeviceId, alice.approver.device.deviceId);
      assert.equal(row.deviceEpoch, 1);
      assert.ok(row.peerMasterFingerprint);
      assert.ok(row.signature);
    }

    const bobList = await request(app).get('/api/verifications').set(auth(bob.reg.token));
    assert.equal(bobList.status, 200);
    assert.equal(bobList.body.verifications.length, 1);
    assert.equal(bobList.body.verifications[0].peerId, peerC.userId);
    assert.equal(bobList.body.verifications[0].signerDeviceId, bob.approver.device.deviceId);
  });

  test('rejects a body over the 2 KB cap', async () => {
    const oversized = JSON.stringify({ peerMasterFingerprint: 'a'.repeat(64), signature: 'x'.repeat(3000) });
    const res = await request(app)
      .put(`/api/verifications/${crypto.randomBytes(12).toString('hex')}`)
      .set('content-type', 'application/json')
      .send(oversized);
    assert.equal(res.status, 413);
  });
});
