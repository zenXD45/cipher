import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { PushSubscription } from '../models/PushSubscription.js';
import { User } from '../models/User.js';
import { Verification } from '../models/Verification.js';
import {
  parseSpki,
  fingerprintSpki,
  verifyRoleCert,
  verifyDeviceCert,
  verifyDeviceList,
  validateDeviceListDelta,
  deviceListCanonical
} from '../utils/deviceCrypto.js';
import {
  issueChallenge,
  consumeChallenge,
  consumeBootstrapToken,
  consumeReauthNonce
} from '../utils/bootstrap.js';
import { publicIdentity, validateIdentityPayload } from '../utils/identity.js';
import { storeStatement, currentStatement, assertOneDelta, DeviceListError } from '../utils/deviceLists.js';
import { signToken } from '../utils/token.js';
import {
  bindSessionToDevice,
  createSession,
  revokeDeviceSessions,
  revokeUserSessions
} from '../utils/sessions.js';
import { verifyGoogleCredential, GoogleAuthError } from '../utils/google.js';
import { profilePeers } from './users.controller.js';
import { disconnectUserSockets } from '../sockets/index.js';
import { DEVICE_LIMITS } from '../config/limits.js';

const PENDING_TTL_MS = 24 * 60 * 60 * 1000;
const PAIR_TTL_MS = 10 * 60 * 1000;
const DEVICE_ID_RE = /^[0-9a-f]{32}$/;

// NFC-normalize and strip Cf/Cc/bidi controls; clamp to the 40 UTF-16 units
// Device.name stores. Untrusted metadata, never used for trust decisions.
function normalizeName(value) {
  if (typeof value !== 'string') return null;
  let name = value.normalize('NFC');
  name = name.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f]/g, '');
  name = name.trim();
  if (name.length > 40) {
    name = name.slice(0, 40);
    // Do not leave half of an astral code point at the cut.
    if (/[\ud800-\udbff]$/.test(name)) name = name.slice(0, -1);
    name = name.trim();
  }
  if (name.length === 0) return null;
  return name;
}

function publicDevice(device) {
  return {
    deviceId: device.deviceId,
    name: device.name,
    messageSpki: device.messageSpki,
    messageFingerprint: device.messageFingerprint,
    signSpki: device.signSpki,
    signFingerprint: device.signFingerprint,
    certificate: device.certificate || null,
    status: device.status,
    certifiedBy: device.certifiedBy ?? null,
    certifiedEpoch: device.certifiedEpoch ?? null,
    revokedEpoch: device.revokedEpoch ?? null,
    lastSeenAt: device.lastSeenAt ?? null,
    createdAt: device.createdAt ?? null
  };
}

export async function registerDevice(req, res) {
  const body = req.body || {};
  const name = normalizeName(body.name);
  if (!name) return res.status(400).json({ error: 'A device name (up to 40 characters) is required' });

  let messageFingerprint;
  let signFingerprint;
  try {
    parseSpki(body.messageSpki, 'rsa');
    parseSpki(body.signSpki, 'ecdsa');
    messageFingerprint = fingerprintSpki(body.messageSpki);
    signFingerprint = fingerprintSpki(body.signSpki);
  } catch {
    return res.status(400).json({ error: 'Invalid device keys' });
  }

  const existing = await Device.findOne({
    userId: req.userId,
    $or: [{ messageFingerprint }, { signFingerprint }]
  }).lean();

  if (existing) {
    const samePair =
      existing.messageFingerprint === messageFingerprint &&
      existing.signFingerprint === signFingerprint;
    if (!samePair) return res.status(409).json({ error: 'A key is already registered to another device' });
    if (existing.status === 'revoked') return res.status(409).json({ error: 'This device has been revoked' });

    const update = { lastSeenAt: new Date() };
    if (existing.status === 'pending') update.expiresAt = new Date(Date.now() + PENDING_TTL_MS);
    const refreshed = await Device.findOneAndUpdate(
      { _id: existing._id },
      { $set: update },
      { new: true }
    ).lean();
    await bindSessionToDevice(req.sessionId, req.userId, existing.deviceId);
    return res.status(200).json({ device: publicDevice(refreshed) });
  }

  const pending = await Device.countDocuments({
    userId: req.userId,
    status: 'pending',
    expiresAt: { $gt: new Date() }
  });
  if (pending >= DEVICE_LIMITS.pending) return res.status(429).json({ error: 'Too many pending devices' });

  const device = await Device.create({
    userId: req.userId,
    deviceId: crypto.randomBytes(16).toString('hex'),
    name,
    messageSpki: body.messageSpki,
    messageFingerprint,
    signSpki: body.signSpki,
    signFingerprint,
    status: 'pending',
    lastSeenAt: new Date(),
    expiresAt: new Date(Date.now() + PENDING_TTL_MS)
  });
  await bindSessionToDevice(req.sessionId, req.userId, device.deviceId);

  res.status(201).json({ device: publicDevice(device) });
}

export async function renameDevice(req, res) {
  const name = normalizeName(req.body?.name);
  if (!name) return res.status(400).json({ error: 'A device name (up to 40 characters) is required' });

  const device = await Device.findByIdAndUpdate(req.device._id, { $set: { name } }, { new: true }).lean();
  res.json({ device: publicDevice(device) });
}

export async function listDevices(req, res) {
  const [devices, user] = await Promise.all([
    Device.find({
      userId: req.userId,
      $or: [{ status: { $ne: 'pending' } }, { expiresAt: { $gt: new Date() } }]
    })
      .sort({ createdAt: 1 })
      .lean(),
    User.findById(req.userId).select('deviceList').lean()
  ]);

  const deviceList = user?.deviceList
    ? { statement: user.deviceList.statement, signature: user.deviceList.signature, epoch: user.deviceList.epoch }
    : null;

  res.json({ devices: devices.map(publicDevice), deviceList });
}

export async function createBootstrapChallenge(req, res) {
  if (req.user.identity) return res.status(409).json({ error: 'Identity already bootstrapped' });
  if (!req.user.activeKey) return res.status(400).json({ error: 'No legacy key to challenge' });

  const { challengeId, ciphertext } = await issueChallenge(req.userId, 'bootstrap-key');
  res.status(201).json({ challengeId, ciphertext });
}

export async function createReauthChallenge(req, res) {
  if (!req.user.googleId) return res.status(400).json({ error: 'Re-auth challenge requires a Google account' });

  const { plaintext, expiresAt } = await issueChallenge(req.userId, 'google-reauth');
  res.status(201).json({ nonce: plaintext, expiresAt });
}

function validateDevicePayload(device) {
  if (!device || typeof device !== 'object' || Array.isArray(device)) {
    return 'A device payload is required';
  }
  const allowed = ['deviceId', 'name', 'messageSpki', 'signSpki', 'certificate'];
  for (const key of Object.keys(device)) {
    if (!allowed.includes(key)) return `Unexpected device field "${key}"`;
  }
  if (typeof device.deviceId !== 'string' || !DEVICE_ID_RE.test(device.deviceId)) {
    return 'Invalid deviceId';
  }
  if (!normalizeName(device.name)) return 'Invalid device name';
  if (typeof device.messageSpki !== 'string' || typeof device.signSpki !== 'string') {
    return 'Device keys are required';
  }
  if (typeof device.certificate !== 'string' || device.certificate.length === 0) {
    return 'A device certificate is required';
  }
  return null;
}

function validateDeviceListPayload(deviceList, statementSignature) {
  if (!deviceList || typeof deviceList !== 'object' || Array.isArray(deviceList)) {
    return 'A device list is required';
  }
  if (typeof statementSignature !== 'string' || statementSignature.length === 0) {
    return 'A statement signature is required';
  }
  return null;
}

// Validates the identity + device + epoch-1 signed list carried by bootstrap and
// reset. Returns `{ error }` or the parsed public bundle.
function parseNewIdentityBundle(userId, body) {
  const identityError = validateIdentityPayload(body.identity);
  if (identityError) return { error: identityError };

  const deviceError = validateDevicePayload(body.device);
  if (deviceError) return { error: deviceError };

  const listError = validateDeviceListPayload(body.deviceList, body.statementSignature);
  if (listError) return { error: listError };

  const statement = body.deviceList;
  const signature = body.statementSignature;
  const identity = { userId, ...body.identity };

  try {
    parseSpki(identity.masterSpki, 'ecdsa');
    parseSpki(identity.selfSigningSpki, 'ecdsa');
    parseSpki(identity.userSigningSpki, 'ecdsa');
    parseSpki(body.device.messageSpki, 'rsa');
    parseSpki(body.device.signSpki, 'ecdsa');
  } catch {
    return { error: 'Invalid identity or device key' };
  }

  if (
    fingerprintSpki(identity.masterSpki) !== identity.masterFingerprint ||
    fingerprintSpki(identity.selfSigningSpki) !== identity.selfSigningFingerprint ||
    fingerprintSpki(identity.userSigningSpki) !== identity.userSigningFingerprint
  ) {
    return { error: 'Identity fingerprint mismatch' };
  }

  if (!verifyRoleCert(identity, 'self-signing') || !verifyRoleCert(identity, 'user-signing')) {
    return { error: 'Invalid role certificate' };
  }

  if (
    !verifyDeviceCert(identity, {
      userId,
      deviceId: body.device.deviceId,
      messageSpki: body.device.messageSpki,
      signSpki: body.device.signSpki,
      certificate: body.device.certificate
    })
  ) {
    return { error: 'Invalid device certificate' };
  }

  if (statement.userId !== userId) return { error: 'Device list userId mismatch' };
  if (!verifyDeviceList(statement, signature, identity.masterSpki)) {
    return { error: 'Invalid device list signature' };
  }
  const delta = validateDeviceListDelta(null, statement, {
    type: 'add',
    deviceId: body.device.deviceId
  });
  if (!delta.ok) return { error: delta.error };

  const messageFingerprint = fingerprintSpki(body.device.messageSpki);
  const signFingerprint = fingerprintSpki(body.device.signSpki);
  const listed = statement.devices[0];
  if (listed.messageFingerprint !== messageFingerprint || listed.signFingerprint !== signFingerprint) {
    return { error: 'Device list does not match the device' };
  }

  return { identity, statement, signature, messageFingerprint, signFingerprint };
}

function identityDocument(identity) {
  return {
    masterSpki: identity.masterSpki,
    masterFingerprint: identity.masterFingerprint,
    selfSigningSpki: identity.selfSigningSpki,
    selfSigningFingerprint: identity.selfSigningFingerprint,
    selfSigningCert: identity.selfSigningCert,
    userSigningSpki: identity.userSigningSpki,
    userSigningFingerprint: identity.userSigningFingerprint,
    userSigningCert: identity.userSigningCert
  };
}

// Fresh re-auth for account-level actions (D23). Password accounts prove the
// password; Google accounts must present a fresh ID token bound to a live
// server nonce. confirmUsername is never authentication.
async function freshReauth(req) {
  const body = req.body || {};

  if (req.user.passwordHash) {
    const password = typeof body.password === 'string' ? body.password : '';
    if (!(await bcrypt.compare(password, req.user.passwordHash))) {
      return { status: 401, error: 'Password is incorrect' };
    }
    return null;
  }

  if (!req.user.googleId) {
    return { status: 400, error: 'Re-authentication is not available for this account' };
  }
  if (typeof body.googleCredential !== 'string' || body.googleCredential.length === 0) {
    return { status: 401, error: 'A fresh Google credential is required' };
  }

  let verified;
  try {
    verified = await verifyGoogleCredential(body.googleCredential, {
      nonce: true,
      expectedGoogleId: req.user.googleId
    });
  } catch (err) {
    if (err instanceof GoogleAuthError) return { status: err.status, error: err.message };
    throw err;
  }
  if (!(await consumeReauthNonce(req.userId, verified.nonce))) {
    return { status: 401, error: 'Re-authentication required' };
  }
  return null;
}

// An already-bootstrapped account: an identical retry is 200, anything else 409.
async function respondToRetry(req, res, user) {
  const body = req.body || {};
  const identityError = validateIdentityPayload(body.identity);
  if (identityError) return res.status(400).json({ error: identityError });

  const storedIdentity = publicIdentity(user);
  for (const key of Object.keys(storedIdentity)) {
    if (body.identity[key] !== storedIdentity[key]) {
      return res.status(409).json({ error: 'Identity mismatch' });
    }
  }

  const device = await Device.findOne({ userId: req.userId, certifiedEpoch: 1 }).lean();
  const submitted = body.device;
  if (
    !device ||
    !submitted ||
    typeof submitted !== 'object' ||
    submitted.deviceId !== device.deviceId ||
    submitted.messageSpki !== device.messageSpki ||
    submitted.signSpki !== device.signSpki ||
    submitted.certificate !== device.certificate
  ) {
    return res.status(409).json({ error: 'Device mismatch' });
  }

  const storedList = user.deviceList;
  let sameList = false;
  if (storedList && storedList.signature === body.statementSignature) {
    try {
      sameList =
        deviceListCanonical(storedList.statement) === deviceListCanonical(body.deviceList);
    } catch {
      sameList = false;
    }
  }
  if (!sameList) return res.status(409).json({ error: 'Device list mismatch' });

  res.status(200).json({
    identity: storedIdentity,
    device: publicDevice(device),
    deviceList: { statement: storedList.statement, signature: storedList.signature, epoch: storedList.epoch }
  });
}

export async function bootstrapIdentity(req, res) {
  const userId = req.userId;
  const user = await User.findById(userId).lean();
  if (!user) return res.status(401).json({ error: 'Account no longer exists' });
  if (user.identity) return respondToRetry(req, res, user);

  const body = req.body || {};

  const bundle = parseNewIdentityBundle(userId, body);
  if (bundle.error) return res.status(400).json({ error: bundle.error });

  const { identity, statement, signature, messageFingerprint, signFingerprint } = bundle;

  if (user.activeKey) {
    if (messageFingerprint !== user.activeKey.fingerprint) {
      return res.status(409).json({ error: 'Device key does not match the legacy key' });
    }
    if (!(await consumeChallenge(userId, 'bootstrap-key', body.challengeId, body.challenge))) {
      return res.status(400).json({ error: 'Invalid or expired challenge' });
    }
  } else if (!(await consumeBootstrapToken(userId, body.bootstrapToken))) {
    return res.status(400).json({ error: 'Invalid or expired bootstrap token' });
  }

  const deviceDoc = await Device.findOneAndUpdate(
    { userId, deviceId: body.device.deviceId },
    {
      $set: {
        name: normalizeName(body.device.name),
        messageSpki: body.device.messageSpki,
        messageFingerprint,
        signSpki: body.device.signSpki,
        signFingerprint,
        certificate: body.device.certificate,
        status: 'certified',
        certifiedEpoch: 1,
        lastSeenAt: new Date()
      },
      $unset: { expiresAt: 1, revokedEpoch: 1 }
    },
    { new: true, upsert: true, setDefaultsOnInsert: true }
  ).lean();

  const identityDoc = identityDocument(identity);

  await User.updateOne(
    { _id: userId },
    {
      $set: { identity: identityDoc, deviceList: { statement, signature, epoch: statement.epoch } },
      $unset: { bootstrap: 1 }
    }
  );

  res.status(201).json({
    identity: identityDoc,
    device: publicDevice(deviceDoc),
    deviceList: { statement, signature, epoch: statement.epoch }
  });
}

// Identity reset: fresh re-auth, a brand-new identity/device key set, and a
// full revocation of the old trust state. Used when every certified device is
// lost or a key is believed compromised; contacts must re-verify the new root.
export async function resetIdentity(req, res) {
  const body = req.body || {};

  const reauthError = await freshReauth(req);
  if (reauthError) return res.status(reauthError.status).json({ error: reauthError.error });

  const bundle = parseNewIdentityBundle(req.userId, body);
  if (bundle.error) return res.status(400).json({ error: bundle.error });

  const { identity, statement, signature, messageFingerprint, signFingerprint } = bundle;
  const legacyFingerprint = req.user.activeKey?.fingerprint;
  const reusesLegacyKey =
    Boolean(legacyFingerprint) &&
    (messageFingerprint === legacyFingerprint || signFingerprint === legacyFingerprint);
  if (
    reusesLegacyKey ||
    (await Device.exists({
      userId: req.userId,
      $or: [{ messageFingerprint }, { signFingerprint }]
    }))
  ) {
    return res.status(409).json({ error: 'Reset device keys must be new' });
  }

  const identityDoc = identityDocument(identity);

  // Retire the old trust root first, then install the new device and identity.
  // Every device row (certified and pending) is kept for attribution.
  await Device.updateMany(
    { userId: req.userId, status: { $ne: 'revoked' } },
    { $set: { status: 'revoked' }, $unset: { expiresAt: 1 } }
  );
  await Pairing.deleteMany({ userId: req.userId });
  await Verification.deleteMany({ $or: [{ userId: req.userId }, { peerId: req.userId }] });
  // Every device is revoked below, so no old subscription may survive the reset.
  await PushSubscription.deleteMany({ userId: req.userId });

  const deviceDoc = await Device.findOneAndUpdate(
    { userId: req.userId, deviceId: body.device.deviceId },
    {
      $set: {
        name: normalizeName(body.device.name),
        messageSpki: body.device.messageSpki,
        messageFingerprint,
        signSpki: body.device.signSpki,
        signFingerprint,
        certificate: body.device.certificate,
        status: 'certified',
        certifiedEpoch: 1,
        lastSeenAt: new Date()
      },
      $unset: { expiresAt: 1, revokedEpoch: 1 }
    },
    { new: true, upsert: true, setDefaultsOnInsert: true }
  ).lean();

  const user = await User.findOneAndUpdate(
    { _id: req.userId },
    {
      $set: {
        identity: identityDoc,
        deviceList: { statement, signature, epoch: statement.epoch },
        activeKey: {
          spki: body.device.messageSpki,
          fingerprint: messageFingerprint,
          updatedAt: new Date()
        }
      },
      $unset: { bootstrap: 1 },
      $inc: { tokenVersion: 1 }
    },
    { new: true }
  ).lean();

  await revokeUserSessions(req.userId);
  const sid = await createSession(req.userId, deviceDoc.deviceId);

  const io = req.app.get('io');
  io?.in(`user:${req.userId}`).disconnectSockets(true);
  await disconnectUserSockets(io, req.userId);

  res.json({
    token: signToken(req.userId, user.tokenVersion, sid),
    identity: identityDoc,
    device: publicDevice(deviceDoc),
    deviceList: { statement, signature, epoch: statement.epoch }
  });
}

// Starts a pairing for a pending device, signed by a certified approver.
// Replaces any existing pairing for the same target so a retry works; join is
// bound to the current pairId.
export async function startPairing(req, res) {
  const approver = req.device;
  const target = await Device.findOne({ userId: req.userId, deviceId: req.params.id }).lean();
  if (!target) return res.status(404).json({ error: 'Device not found' });
  if (target.deviceId === approver.deviceId) {
    return res.status(400).json({ error: 'Cannot pair a device with itself' });
  }
  if (target.status !== 'pending') return res.status(409).json({ error: 'Device is not pending' });
  if (target.expiresAt && target.expiresAt.getTime() < Date.now()) {
    return res.status(409).json({ error: 'Pending device has expired' });
  }

  const approverEphPub = req.body?.approverEphPub;
  if (typeof approverEphPub !== 'string') {
    return res.status(400).json({ error: 'approverEphPub is required' });
  }
  try {
    parseSpki(approverEphPub, 'ecdsa');
  } catch {
    return res.status(400).json({ error: 'Invalid approver ephemeral key' });
  }

  const pairId = crypto.randomBytes(16).toString('hex');
  const nonce = crypto.randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + PAIR_TTL_MS);
  const pairing = await Pairing.findOneAndUpdate(
    { userId: req.userId, newDeviceId: target.deviceId },
    {
      $set: {
        pairId,
        approverDeviceId: approver.deviceId,
        approverEphPub,
        nonce,
        expiresAt,
        createdAt: new Date()
      },
      $unset: { newDeviceEphPub: 1 }
    },
    { new: true, upsert: true, setDefaultsOnInsert: true }
  ).lean();

  // Wake the waiting device. Only the pairId travels; eph keys and nonce stay
  // behind the authenticated fetch.
  const io = req.app.get('io');
  io?.to(`device:${target.deviceId}`).emit('device:pair', { pairId });

  res.status(201).json({ pairId, nonce, expiresAt: pairing.expiresAt });
}

// Reads the active pairing for the caller's pending device. No device
// signature: both the pending device and the named approver share the owner's
// session.
export async function getPairing(req, res) {
  const target = await Device.findOne({ userId: req.userId, deviceId: req.params.id }).lean();
  if (!target) return res.status(404).json({ error: 'Device not found' });
  if (target.status !== 'pending') return res.status(409).json({ error: 'Device is not pending' });

  const pairing = await Pairing.findOne({
    userId: req.userId,
    newDeviceId: target.deviceId,
    expiresAt: { $gt: new Date() }
  }).lean();
  if (!pairing) return res.status(404).json({ error: 'No active pairing' });

  res.json({
    pairId: pairing.pairId,
    approverDeviceId: pairing.approverDeviceId,
    approverEphPub: pairing.approverEphPub,
    newDeviceEphPub: pairing.newDeviceEphPub ?? null,
    nonce: pairing.nonce,
    expiresAt: pairing.expiresAt
  });
}

// The pending device contributes its ephemeral key. Only that device can join
// (mustMatchParam binds the signature to `:id`); it may re-join with a new key.
export async function joinPairing(req, res) {
  const newDevice = req.device;
  const body = req.body || {};

  if (typeof body.pairId !== 'string') return res.status(400).json({ error: 'pairId is required' });
  const pairing = await Pairing.findOne({
    userId: req.userId,
    newDeviceId: newDevice.deviceId,
    pairId: body.pairId,
    expiresAt: { $gt: new Date() }
  }).lean();
  if (!pairing) return res.status(404).json({ error: 'No active pairing' });

  const newDeviceEphPub = body.newDeviceEphPub;
  if (typeof newDeviceEphPub !== 'string') {
    return res.status(400).json({ error: 'newDeviceEphPub is required' });
  }
  try {
    parseSpki(newDeviceEphPub, 'ecdsa');
  } catch {
    return res.status(400).json({ error: 'Invalid new device ephemeral key' });
  }

  await Pairing.updateOne({ _id: pairing._id }, { $set: { newDeviceEphPub } });

  // Tell the named approver to read the joined pairing once. No keys in the
  // signal; the approver fetches and compares the ephemeral key itself.
  const io = req.app.get('io');
  io?.to(`device:${pairing.approverDeviceId}`).emit('device:pair-joined', { pairId: pairing.pairId });

  res.json({ ok: true });
}

// Certifies a pending device: verifies the certificate chain and the MSK-signed
// one-delta list, then marks the device certified, stores the new list, and
// keeps the pairing until the bundle ack. Replay fails because the device is no
// longer pending and the list has already advanced.
export async function certifyDevice(req, res) {
  const approver = req.device;
  const body = req.body || {};

  if (!req.user.identity) return res.status(400).json({ error: 'Account has no identity' });

  const target = await Device.findOne({ userId: req.userId, deviceId: req.params.id }).lean();
  if (!target) return res.status(404).json({ error: 'Device not found' });
  if (target.status !== 'pending') return res.status(409).json({ error: 'Device is not pending' });

  if (typeof body.pairId !== 'string') return res.status(400).json({ error: 'pairId is required' });
  const pairing = await Pairing.findOne({
    userId: req.userId,
    newDeviceId: target.deviceId,
    pairId: body.pairId,
    expiresAt: { $gt: new Date() }
  }).lean();
  if (!pairing) return res.status(404).json({ error: 'No active pairing' });
  if (pairing.approverDeviceId !== approver.deviceId) {
    return res.status(403).json({ error: 'Only the named approver may certify this device' });
  }

  const { certificate, deviceList, statementSignature } = body;
  if (typeof certificate !== 'string' || certificate.length === 0) {
    return res.status(400).json({ error: 'A device certificate is required' });
  }
  const listError = validateDeviceListPayload(deviceList, statementSignature);
  if (listError) return res.status(400).json({ error: listError });

  const identity = { userId: req.userId, ...publicIdentity(req.user) };
  if (!verifyRoleCert(identity, 'self-signing') || !verifyDeviceCert(identity, {
    userId: req.userId,
    deviceId: target.deviceId,
    messageSpki: target.messageSpki,
    signSpki: target.signSpki,
    certificate
  })) {
    return res.status(400).json({ error: 'Invalid device certificate' });
  }
  if (!verifyDeviceList(deviceList, statementSignature, identity.masterSpki)) {
    return res.status(400).json({ error: 'Invalid device list signature' });
  }

  const previousList = req.user.deviceList; // { statement, signature, epoch } snapshot
  try {
    assertOneDelta(previousList?.statement ?? null, deviceList, { type: 'add', deviceId: target.deviceId });
  } catch (err) {
    if (err instanceof DeviceListError) return res.status(err.status).json({ error: err.message });
    throw err;
  }

  const added = deviceList.devices.find((d) => d.deviceId === target.deviceId);
  if (!added || added.messageFingerprint !== target.messageFingerprint || added.signFingerprint !== target.signFingerprint) {
    return res.status(400).json({ error: 'Device list does not match the device' });
  }

  const newEpoch = deviceList.epoch;

  // D15: refuse an eleventh certified device before touching the signed list or
  // the device row, so the account cannot grow past the v2 envelope cap.
  const certifiedCount = await Device.countDocuments({ userId: req.userId, status: 'certified' });
  if (certifiedCount >= DEVICE_LIMITS.certified) {
    return res.status(409).json({ error: 'This account already has the maximum number of devices' });
  }

  // Store the signed list first, with a compare-and-swap on the previous epoch,
  // so a concurrent certify loses the race cleanly instead of leaving a device
  // certified but absent from the signed list (D11/D21).
  try {
    await storeStatement(req.userId, deviceList, statementSignature);
  } catch (err) {
    if (err instanceof DeviceListError) return res.status(err.status).json({ error: err.message });
    throw err;
  }

  try {
    await Device.updateOne(
      { _id: target._id },
      {
        $set: {
          certificate,
          status: 'certified',
          certifiedBy: approver.deviceId,
          certifiedEpoch: newEpoch,
          lastSeenAt: new Date()
        },
        $unset: { expiresAt: 1, revokedEpoch: 1 }
      }
    );
  } catch (err) {
    // Roll the signed list back so a failed device write cannot strand a
    // certified-but-unlisted device. Best-effort: only reverts if the epoch has
    // not advanced again since our write.
    if (previousList) {
      await User.updateOne(
        { _id: req.userId, 'deviceList.epoch': newEpoch },
        { $set: { deviceList: previousList } }
      ).catch(() => {});
    }
    throw err;
  }

  const certified = await Device.findOne({ _id: target._id }).lean();

  const io = req.app.get('io');
  if (io) {
    io.to(`user:${req.userId}`).emit('device:certified', publicDevice(certified));
    io.to(`device:${target.deviceId}`).emit('device:certified', publicDevice(certified));

    const user = await User.findById(req.userId).lean();
    const peers = await profilePeers(req.userId);
    const payload = {
      id: String(user._id),
      username: user.username,
      avatar: user.avatar || '',
      publicKey: user.activeKey
        ? { spki: user.activeKey.spki, fingerprint: user.activeKey.fingerprint }
        : null,
      identity: publicIdentity(user),
      deviceList: user.deviceList
        ? { statement: user.deviceList.statement, signature: user.deviceList.signature, epoch: user.deviceList.epoch }
        : null
    };
    for (const peerId of peers) io.to(`user:${peerId}`).emit('profile:update', payload);
  }

  res.json({
    device: publicDevice(certified),
    deviceList: { statement: deviceList, signature: statementSignature, epoch: newEpoch }
  });
}

// Revokes a device, signed by a certified device of the same user. A certified
// target must be removed from the signed list at epoch + 1 (MSK-signed, CAS
// stored); a pending target is a denial authorized by the caller's signature
// alone. Revoked rows and their certificates are kept for attribution.
export async function revokeDevice(req, res) {
  const body = req.body || {};

  if (!req.user.identity) return res.status(400).json({ error: 'Account has no identity' });

  const target = await Device.findOne({ userId: req.userId, deviceId: req.params.id }).lean();
  if (!target) return res.status(404).json({ error: 'Device not found' });
  if (target.status === 'revoked') return res.status(409).json({ error: 'Device already revoked' });

  let newList = null;
  if (target.status === 'certified') {
    const certifiedCount = await Device.countDocuments({ userId: req.userId, status: 'certified' });
    if (certifiedCount <= 1) {
      return res.status(409).json({ error: 'The last certified device cannot be revoked' });
    }

    const listError = validateDeviceListPayload(body.deviceList, body.statementSignature);
    if (listError) return res.status(400).json({ error: listError });

    const identity = { userId: req.userId, ...publicIdentity(req.user) };
    if (!verifyDeviceList(body.deviceList, body.statementSignature, identity.masterSpki)) {
      return res.status(400).json({ error: 'Invalid device list signature' });
    }

    try {
      assertOneDelta(currentStatement(req.user), body.deviceList, {
        type: 'revoke',
        deviceId: target.deviceId
      });
    } catch (err) {
      if (err instanceof DeviceListError) return res.status(err.status).json({ error: err.message });
      throw err;
    }

    const previousList = req.user.deviceList; // { statement, signature, epoch } snapshot
    try {
      await storeStatement(req.userId, body.deviceList, body.statementSignature);
    } catch (err) {
      if (err instanceof DeviceListError) return res.status(err.status).json({ error: err.message });
      throw err;
    }

    try {
      const result = await Device.updateOne(
        { _id: target._id },
        { $set: { status: 'revoked', revokedEpoch: body.deviceList.epoch }, $unset: { expiresAt: 1 } }
      );
      if (result.matchedCount !== 1) throw new Error('Device revoke matched no device');
    } catch (err) {
      // Roll the signed list back so a failed device write cannot strand a
      // revoked-in-list device that still holds full signed-write access.
      // Best-effort: only reverts if the epoch has not advanced again.
      if (previousList) {
        await User.updateOne(
          { _id: req.userId, 'deviceList.epoch': body.deviceList.epoch },
          { $set: { deviceList: previousList } }
        ).catch(() => {});
      }
      throw err;
    }

    newList = { statement: body.deviceList, signature: body.statementSignature, epoch: body.deviceList.epoch };
  } else {
    // Pending denial: the target is not in the signed list, so the epoch is not
    // advanced and no list statement is required (D13/D16).
    await Device.updateOne({ _id: target._id }, { $set: { status: 'revoked' }, $unset: { expiresAt: 1 } });
    await Pairing.deleteOne({ userId: req.userId, newDeviceId: target.deviceId });
  }

  // The revoked device was the legacy activeKey owner (device #1): clear the
  // mirror and any pre-migration subscriptions that carry no deviceId.
  if (req.user.activeKey && target.messageFingerprint === req.user.activeKey.fingerprint) {
    await User.updateOne(
      { _id: req.userId, 'activeKey.fingerprint': target.messageFingerprint },
      { $unset: { activeKey: 1 } }
    );
    await PushSubscription.deleteMany({
      userId: req.userId,
      $or: [{ deviceId: { $exists: false } }, { deviceId: null }]
    });
  }

  await PushSubscription.deleteMany({ userId: req.userId, deviceId: target.deviceId });
  await revokeDeviceSessions(req.userId, target.deviceId);

  const revoked = await Device.findOne({ _id: target._id }).lean();

  const io = req.app.get('io');
  if (io) {
    io.to(`device:${target.deviceId}`).emit('device:revoked', { deviceId: target.deviceId });
    io.to(`user:${req.userId}`).emit('device:revoked', { deviceId: target.deviceId });

    const user = await User.findById(req.userId).lean();
    const peers = await profilePeers(req.userId);
    const payload = {
      id: String(user._id),
      username: user.username,
      avatar: user.avatar || '',
      publicKey: user.activeKey
        ? { spki: user.activeKey.spki, fingerprint: user.activeKey.fingerprint }
        : null,
      identity: publicIdentity(user),
      deviceList: user.deviceList
        ? { statement: user.deviceList.statement, signature: user.deviceList.signature, epoch: user.deviceList.epoch }
        : null
    };
    for (const peerId of peers) io.to(`user:${peerId}`).emit('profile:update', payload);

    io.in(`device:${target.deviceId}`).disconnectSockets(true);
    const sockets = await io.in(`user:${req.userId}`).fetchSockets();
    for (const socket of sockets) {
      if (socket.deviceId === target.deviceId) socket.disconnect(true);
    }
  }

  if (newList) return res.json({ deviceList: newList });
  return res.json({ device: publicDevice(revoked) });
}
