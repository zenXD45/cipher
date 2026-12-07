import mongoose from 'mongoose';
import { User } from '../models/User.js';
import { Verification } from '../models/Verification.js';
import { canon } from '../utils/canonical.js';
import { fingerprintSpki, verifyEcdsa, verifyRoleCert } from '../utils/deviceCrypto.js';

const FINGERPRINT_RE = /^[0-9a-f]{64}$/;
const BODY_FIELDS = ['peerMasterFingerprint', 'signature'];

function publicVerification(row) {
  return {
    peerId: String(row.peerId),
    peerMasterFingerprint: row.peerMasterFingerprint,
    signerDeviceId: row.signerDeviceId,
    deviceEpoch: row.deviceEpoch,
    signature: row.signature,
    createdAt: row.createdAt
  };
}

// A USK signature over the peer's current MSK, uploaded by a certified device.
// The signed epoch is the signer device's certified epoch; the client re-checks
// that the signer is still in the signed list before applying the row.
export async function putVerification(req, res) {
  const body = req.body;
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return res.status(400).json({ error: 'A verification body is required' });
  }
  for (const key of Object.keys(body)) {
    if (!BODY_FIELDS.includes(key)) return res.status(400).json({ error: `Unexpected field "${key}"` });
  }
  if (typeof body.peerMasterFingerprint !== 'string' || !FINGERPRINT_RE.test(body.peerMasterFingerprint)) {
    return res.status(400).json({ error: 'A valid peer master fingerprint is required' });
  }
  if (typeof body.signature !== 'string' || body.signature.length === 0) {
    return res.status(400).json({ error: 'A signature is required' });
  }

  const identity = req.user.identity;
  if (!identity) return res.status(400).json({ error: 'Account has no identity' });
  const signerIdentity = { userId: req.userId, ...identity };
  if (!verifyRoleCert(signerIdentity, 'user-signing')) {
    return res.status(403).json({ error: 'Invalid user signing certificate' });
  }

  const statement = req.user.deviceList?.statement;
  const listed = Array.isArray(statement?.devices)
    ? statement.devices.find((device) => device.deviceId === req.device.deviceId)
    : null;
  if (!listed || listed.status !== 'certified') {
    return res.status(403).json({ error: 'Signer device is not certified in the device list' });
  }

  const deviceEpoch = req.device.certifiedEpoch;
  if (!Number.isInteger(deviceEpoch)) {
    return res.status(409).json({ error: 'Signer device has no certified epoch' });
  }

  if (!mongoose.isValidObjectId(req.params.peerId)) {
    return res.status(404).json({ error: 'No such user' });
  }
  const peer = await User.findById(req.params.peerId).select('identity').lean();
  if (!peer) return res.status(404).json({ error: 'No such user' });
  if (!peer.identity) return res.status(409).json({ error: 'Peer has no identity' });

  let peerMasterFingerprint;
  try {
    peerMasterFingerprint = fingerprintSpki(peer.identity.masterSpki);
  } catch {
    return res.status(409).json({ error: 'Peer identity is invalid' });
  }
  if (peerMasterFingerprint !== body.peerMasterFingerprint) {
    return res.status(409).json({ error: 'Peer identity does not match' });
  }

  const canonical = canon(
    'cipher-user-verify-v1',
    String(req.userId),
    String(peer._id),
    peer.identity.masterSpki,
    req.device.deviceId,
    String(deviceEpoch)
  );
  if (!verifyEcdsa(identity.userSigningSpki, canonical, body.signature)) {
    return res.status(403).json({ error: 'Invalid verification signature' });
  }

  const row = await Verification.findOneAndUpdate(
    { userId: req.userId, peerId: peer._id },
    {
      $set: {
        peerMasterFingerprint,
        signerDeviceId: req.device.deviceId,
        deviceEpoch,
        signature: body.signature,
        createdAt: new Date()
      }
    },
    { new: true, upsert: true, setDefaultsOnInsert: true }
  ).lean();

  res.json({ verification: publicVerification(row) });
}

// Own outgoing verification memory only; the client filters signers that are
// no longer certified in its pinned signed list.
export async function listVerifications(req, res) {
  const rows = await Verification.find({ userId: req.userId }).sort({ createdAt: 1 }).lean();
  res.json({ verifications: rows.map(publicVerification) });
}
