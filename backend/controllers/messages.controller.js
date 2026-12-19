import mongoose from 'mongoose';
import { Message } from '../models/Message.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Connection } from '../models/Connection.js';
import { ConversationSetting } from '../models/ConversationSetting.js';
import { canAccessPeer, connectionPair, hiddenPeerIds } from '../utils/access.js';
import { notifyNewMessage } from '../utils/push.js';
import { canon, canonicalB64, sha256Hex } from '../utils/canonical.js';
import {
  parseSpki,
  fingerprintSpki,
  verifyEcdsa,
  verifyRoleCert,
  verifyDeviceCert
} from '../utils/deviceCrypto.js';

const THREAD_PAGE = 30;
const THREAD_MAX = 100;

const SEALED_KEYS = new Set(['ct', 'iv', 'alg']);
const V2_KEYS = new Set(['v', 'ct', 'iv', 'alg', 'keys']);
const V2_KEY_FIELDS = ['userId', 'deviceId', 'keyId', 'wrappedKey'];
const CHAIN_FIELDS = [
  'deviceId',
  'messageSpki',
  'signSpki',
  'certificate',
  'selfSigningSpki',
  'selfSigningCert',
  'masterFingerprint'
];
const DEVICE_ID_RE = /^[0-9a-f]{32}$/;
const FINGERPRINT_RE = /^[0-9a-f]{64}$/;
const MAX_KEYS = 20;
const WRAPPED_KEY_BYTES = 256;
const LEGACY_UPDATED = 'This contact needs the updated Cipher.';
const NO_DEVICE = 'No active device for this account.';
const STALE_EPOCHS = 'Device list changed. Reload the conversation and try again.';
const DISAPPEAR_OPTIONS = new Set([0, 3600, 86400, 604800]);

function liveMessageClause(now = new Date()) {
  return { $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] };
}

async function disappearAfterFor(userId, peerId) {
  const { a, b } = connectionPair(userId, peerId);
  const row = await ConversationSetting.findOne({ a, b }).select('disappearAfter').lean();
  return row?.disappearAfter || 0;
}

function bad(message) {
  return { status: 400, message };
}

function validateSealed(value, path) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return `${path} must be a sealed envelope`;
  }
  for (const key of Object.keys(value)) {
    if (!SEALED_KEYS.has(key)) return `${path} contains an unexpected field "${key}"`;
  }
  if (typeof value.ct !== 'string' || value.ct.length === 0 || value.ct.length > 48_000) {
    return `${path}.ct must be a ciphertext string`;
  }
  if (typeof value.iv !== 'string' || value.iv.length === 0 || value.iv.length > 256) {
    return `${path}.iv must be an IV string`;
  }
  if (value.alg !== undefined && (typeof value.alg !== 'string' || value.alg.length > 32)) {
    return `${path}.alg is invalid`;
  }
  return null;
}

// A nonce is 16 bytes of canonical base64 (also used by signed legacy).
function validNonce(value) {
  if (typeof value !== 'string') return false;
  try {
    if (canonicalB64(value) !== value) return false;
  } catch {
    return false;
  }
  return Buffer.from(value, 'base64').length === 16;
}

function validEpoch(value) {
  return Number.isInteger(value) && value >= 1;
}

function canonicalBytes(value, length) {
  if (typeof value !== 'string') return false;
  try {
    if (canonicalB64(value) !== value) return false;
  } catch {
    return false;
  }
  return Buffer.from(value, 'base64').length === length;
}

function sortByDeviceId(entries) {
  return [...entries].sort((a, b) => (a.deviceId < b.deviceId ? -1 : a.deviceId > b.deviceId ? 1 : 0));
}

// The copy set hash is computed from the keys exactly as received, so a
// tampered copy makes the header signature fail.
function v2KeysHash(keys) {
  const ordered = sortByDeviceId(keys);
  return sha256Hex(
    canon(
      'cipher-msg-keys-v1',
      ...ordered.map((k) => canon(k.userId, k.deviceId, k.keyId, k.wrappedKey))
    )
  );
}

function v2Header({ senderId, recipientId, senderDeviceId, nonce, payload, senderEpoch, recipientEpoch, keysHash }) {
  return canon(
    'cipher-msg-v2',
    senderId,
    recipientId,
    senderDeviceId,
    nonce,
    String(payload.v),
    payload.alg,
    payload.iv,
    payload.ct,
    String(senderEpoch),
    String(recipientEpoch),
    keysHash
  );
}

function legacyHeader({ senderId, recipientId, senderDeviceId, nonce, senderEpoch, keyId, forSender, forRecipient }) {
  return canon(
    'cipher-msg-v1-signed',
    senderId,
    recipientId,
    senderDeviceId,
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
}

// Strict v2 payload shape. Unknown v/alg/IV lengths are rejected, not coerced.
function parseV2Payload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { error: 'A v2 payload is required' };
  }
  for (const key of Object.keys(payload)) {
    if (!V2_KEYS.has(key)) return { error: `payload contains an unexpected field "${key}"` };
  }
  if (payload.v !== 2) return { error: 'payload.v must be 2' };
  if (payload.alg !== 'AES-GCM') return { error: 'payload.alg must be AES-GCM' };
  if (typeof payload.ct !== 'string' || payload.ct.length === 0 || payload.ct.length > 48_000) {
    return { error: 'payload.ct must be a ciphertext string' };
  }
  if (!canonicalBytes(payload.iv, 12)) {
    return { error: 'payload.iv must be a 12-byte base64 IV' };
  }
  if (!Array.isArray(payload.keys) || payload.keys.length < 1 || payload.keys.length > MAX_KEYS) {
    return { error: `payload.keys must have 1 to ${MAX_KEYS} entries` };
  }

  const seen = new Set();
  const keys = [];
  for (const entry of payload.keys) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { error: 'Each payload key copy must be an object' };
    }
    for (const key of Object.keys(entry)) {
      if (!V2_KEY_FIELDS.includes(key)) {
        return { error: `A payload key copy contains an unexpected field "${key}"` };
      }
    }
    if (!mongoose.isValidObjectId(entry.userId)) {
      return { error: 'Each payload key copy needs a valid userId' };
    }
    if (typeof entry.deviceId !== 'string' || !DEVICE_ID_RE.test(entry.deviceId)) {
      return { error: 'Each payload key copy needs a valid deviceId' };
    }
    if (typeof entry.keyId !== 'string' || !FINGERPRINT_RE.test(entry.keyId)) {
      return { error: 'Each payload key copy needs a message fingerprint as keyId' };
    }
    if (!canonicalBytes(entry.wrappedKey, WRAPPED_KEY_BYTES)) {
      return { error: 'Each wrappedKey must be 256 bytes of base64' };
    }
    if (seen.has(entry.deviceId)) return { error: 'payload.keys contains a duplicate deviceId' };
    seen.add(entry.deviceId);
    keys.push({
      userId: String(entry.userId),
      deviceId: entry.deviceId,
      keyId: entry.keyId,
      wrappedKey: entry.wrappedKey
    });
  }

  return {
    payload: {
      v: 2,
      ct: payload.ct,
      iv: payload.iv,
      alg: payload.alg,
      keys: keys.map((k) => ({
        userId: new mongoose.Types.ObjectId(k.userId),
        deviceId: k.deviceId,
        keyId: k.keyId,
        wrappedKey: k.wrappedKey
      }))
    },
    keys,
    keysHash: v2KeysHash(keys)
  };
}

// The self-contained chain must bind senderId/senderDeviceId/both SPKIs to the
// sender's trusted MSK and match the server's stored device row. Returns an
// error string or null.
function verifySenderChain({ senderId, senderIdentity, deviceId, chain, stored }) {
  if (!senderIdentity) return 'Sender has no identity';
  if (!chain || typeof chain !== 'object' || Array.isArray(chain)) {
    return 'A sender device chain is required';
  }
  const fields = Object.keys(chain);
  if (fields.length !== CHAIN_FIELDS.length || !CHAIN_FIELDS.every((f) => typeof chain[f] === 'string' && chain[f].length > 0)) {
    return 'The sender device chain is malformed';
  }
  if (chain.deviceId !== deviceId) return 'The sender device chain does not match senderDeviceId';
  if (chain.masterFingerprint !== senderIdentity.masterFingerprint) {
    return 'The sender device chain does not match the sender identity';
  }
  try {
    parseSpki(chain.messageSpki, 'rsa');
    parseSpki(chain.signSpki, 'ecdsa');
    parseSpki(chain.selfSigningSpki, 'ecdsa');
  } catch {
    return 'The sender device chain contains invalid keys';
  }
  if (
    stored.messageSpki !== chain.messageSpki ||
    stored.signSpki !== chain.signSpki ||
    stored.certificate !== chain.certificate
  ) {
    return 'The sender device chain does not match the stored device';
  }
  if (
    fingerprintSpki(chain.messageSpki) !== stored.messageFingerprint ||
    fingerprintSpki(chain.signSpki) !== stored.signFingerprint
  ) {
    return 'The sender device fingerprints do not match the stored device';
  }

  const chainIdentity = {
    userId: senderId,
    masterSpki: senderIdentity.masterSpki,
    selfSigningSpki: chain.selfSigningSpki,
    selfSigningCert: chain.selfSigningCert
  };
  if (!verifyRoleCert(chainIdentity, 'self-signing')) {
    return 'The sender self-signing certificate is invalid';
  }
  if (
    !verifyDeviceCert(chainIdentity, {
      userId: senderId,
      deviceId,
      messageSpki: chain.messageSpki,
      signSpki: chain.signSpki,
      certificate: chain.certificate
    })
  ) {
    return 'The sender device certificate is invalid';
  }
  return null;
}

// Certified devices from a user's trusted signed list.
function certifiedFromList(user) {
  const devices = user?.deviceList?.statement?.devices;
  if (!Array.isArray(devices)) return [];
  return devices
    .filter((d) => d.status === 'certified')
    .map((d) => ({ userId: String(user._id), deviceId: d.deviceId, keyId: d.messageFingerprint }));
}

function listEpoch(user) {
  return user?.deviceList?.epoch;
}

// The v2 copy set is exactly the union of both sides' current certified
// devices, with each keyId equal to that device's message fingerprint.
function copiesMatch(keys, sender, recipient) {
  const expected = new Map();
  for (const copy of [...certifiedFromList(sender), ...certifiedFromList(recipient)]) {
    if (expected.has(copy.deviceId)) return false;
    expected.set(copy.deviceId, copy);
  }
  if (expected.size !== keys.length) return false;
  for (const key of keys) {
    const want = expected.get(key.deviceId);
    if (!want) return false;
    if (want.userId !== key.userId) return false;
    if (want.keyId !== key.keyId) return false;
  }
  return true;
}

async function findSenderDevice(senderId, deviceId) {
  if (typeof deviceId !== 'string' || !DEVICE_ID_RE.test(deviceId)) return null;
  return Device.findOne({ userId: senderId, deviceId }).lean();
}

// Post-insert race guard: a certify or revoke that lands between the set read
// and the insert advances an epoch; the caller deletes the message on false.
export async function assertEpochsUnchanged(senderId, { recipientId, senderEpoch, recipientEpoch }) {
  const [sender, recipient] = await Promise.all([
    User.findById(senderId).select('deviceList.epoch').lean(),
    User.findById(recipientId).select('deviceList.epoch').lean()
  ]);
  return listEpoch(sender) === senderEpoch && listEpoch(recipient) === recipientEpoch;
}

function messageBase(doc) {
  return {
    id: String(doc._id),
    senderId: String(doc.senderId),
    recipientId: String(doc.recipientId),
    payload: doc.payload ?? null,
    keyId: doc.keyId || '',
    nonce: doc.nonce || '',
    senderDeviceId: doc.senderDeviceId || '',
    senderDevice: doc.senderDevice || null,
    senderEpoch: doc.senderEpoch ?? null,
    recipientEpoch: doc.recipientEpoch ?? null,
    signature: doc.signature || '',
    read: Boolean(doc.readAt),
    expiresAt: doc.expiresAt || null,
    deleted: Boolean(doc.deletedAt),
    deletedAt: doc.deletedAt || null,
    createdAt: doc.createdAt
  };
}

function emitMessage(req, doc) {
  const base = messageBase(doc);
  const io = req.app.get('io');
  if (io) {
    io.to(`user:${req.userId}`).emit('message:new', { ...base, mine: true });
    io.to(`user:${doc.recipientId}`).emit('message:new', { ...base, mine: false });
  }
  notifyNewMessage(String(doc.recipientId));
}

export async function listConversations(req, res) {
  const me = new mongoose.Types.ObjectId(req.userId);
  const rows = await Message.aggregate([
    {
      $match: {
        $and: [{ $or: [{ senderId: me }, { recipientId: me }] }, liveMessageClause()]
      }
    },
    {
      $project: {
        peer: { $cond: [{ $eq: ['$senderId', me] }, '$recipientId', '$senderId'] },
        mine: { $eq: ['$senderId', me] },
        readAt: 1,
        deletedAt: { $ifNull: ['$deletedAt', null] },
        createdAt: 1
      }
    },
    { $sort: { createdAt: -1 } },
    {
      $group: {
        _id: '$peer',
        lastMine: { $first: '$mine' },
        lastAt: { $first: '$createdAt' },
        unread: {
          $sum: {
            $cond: [
              {
                $and: [
                  { $eq: ['$mine', false] },
                  { $eq: ['$readAt', null] },
                  { $eq: ['$deletedAt', null] }
                ]
              },
              1,
              0
            ]
          }
        }
      }
    },
    { $sort: { lastAt: -1 } },
    { $lookup: { from: 'users', localField: '_id', foreignField: '_id', as: 'peer' } },
    { $unwind: '$peer' },
    {
      $project: {
        _id: 0,
        peerId: '$_id',
        peerName: { $ifNull: ['$peer.username', 'unknown'] },
        peerAvatar: { $ifNull: ['$peer.avatar', ''] },
        peerHasKey: {
          $toBool: { $ifNull: ['$peer.identity', '$peer.activeKey', null] }
        },
        lastMine: 1,
        lastAt: 1,
        unread: 1
      }
    }
  ]);

  const present = new Set(rows.map((row) => String(row.peerId)));
  const connections = await Connection.find({ $or: [{ a: me }, { b: me }] }).lean();
  const missing = connections
    .map((conn) => (String(conn.a) === req.userId ? conn.b : conn.a))
    .filter((peerId) => !present.has(String(peerId)));

  if (missing.length) {
    const users = await User.find({ _id: { $in: missing } })
      .select('username avatar activeKey identity')
      .lean();
    const byId = new Map(users.map((user) => [String(user._id), user]));

    for (const conn of connections) {
      const peerId = String(conn.a) === req.userId ? String(conn.b) : String(conn.a);
      if (present.has(peerId)) continue;
      const peer = byId.get(peerId);
      if (!peer) continue;
      rows.push({
        peerId,
        peerName: peer.username || 'unknown',
        peerAvatar: peer.avatar || '',
        peerHasKey: Boolean(peer.identity || peer.activeKey),
        lastMine: false,
        lastAt: conn.createdAt,
        unread: 0
      });
      present.add(peerId);
    }
    rows.sort((x, y) => new Date(y.lastAt) - new Date(x.lastAt));
  }

  const hidden = await hiddenPeerIds(req.userId);
  const visible = rows.filter((row) => !hidden.has(String(row.peerId)));

  res.json({
    conversations: visible.map((r) => ({
      peerId: String(r.peerId),
      peerName: r.peerName,
      peerAvatar: r.peerAvatar,
      peerHasKey: r.peerHasKey,
      lastMine: r.lastMine,
      lastAt: r.lastAt,
      unread: Number(r.unread) || 0
    }))
  });
}

export async function getThread(req, res) {
  const peerId = req.params.userId;
  if (!mongoose.isValidObjectId(peerId)) return res.status(400).json({ error: 'Invalid user id' });

  if ((await canAccessPeer(req.userId, peerId)) !== 'ok') {
    return res.status(403).json({ error: 'You are not connected to this user' });
  }

  const scope = [
    { senderId: req.userId, recipientId: peerId },
    { senderId: peerId, recipientId: req.userId }
  ];
  const before = req.query.before;
  if (before && mongoose.isValidObjectId(before)) {
    const cursor = await Message.findOne({ _id: before, $or: scope })
      .select('createdAt')
      .lean();
    if (cursor) scope.forEach((clause) => (clause.createdAt = { $lt: cursor.createdAt }));
  }
  const filter = { $and: [{ $or: scope }, liveMessageClause()] };
  const limit = Math.min(Math.max(Number(req.query.limit) || THREAD_PAGE, 1), THREAD_MAX);

  const [peer, disappearAfter] = await Promise.all([
    User.findById(peerId).select('settings.readReceipts').lean(),
    disappearAfterFor(req.userId, peerId)
  ]);
  const peerReceipts = peer?.settings?.readReceipts !== false;

  const messages = await Message.find(filter).sort({ createdAt: -1, _id: -1 }).limit(limit).lean();
  const docs = messages.reverse().map((m) => ({
    id: String(m._id),
    mine: String(m.senderId) === req.userId,
    payload: m.payload ?? null,
    keyId: m.keyId || '',
    nonce: m.nonce || '',
    senderDeviceId: m.senderDeviceId || '',
    senderDevice: m.senderDevice || null,
    senderEpoch: m.senderEpoch ?? null,
    recipientEpoch: m.recipientEpoch ?? null,
    signature: m.signature || '',
    read: Boolean(m.readAt) && (String(m.senderId) !== req.userId || peerReceipts),
    expiresAt: m.expiresAt || null,
    deleted: Boolean(m.deletedAt),
    deletedAt: m.deletedAt || null,
    createdAt: m.createdAt
  }));

  res.json({ messages: docs, settings: { disappearAfter } });
}

// v2: both sides must be identity-enabled with certified devices; the body is
// the exact per-device fan-out signed by the sending device.
async function sendV2(req, res, recipient, sender, body, expiresAt) {
  if (!sender.identity) return res.status(400).json({ error: 'v2 messages require an account identity' });
  if (!recipient.identity) return res.status(409).json({ error: LEGACY_UPDATED });
  if (certifiedFromList(sender).length === 0 || certifiedFromList(recipient).length === 0) {
    return res.status(409).json({ error: NO_DEVICE });
  }

  const parsed = parseV2Payload(body.payload);
  if (parsed.error) return res.status(400).json({ error: parsed.error });

  const { senderDeviceId, nonce, senderEpoch, recipientEpoch, signature, senderDevice } = body;
  if (typeof senderDeviceId !== 'string' || !DEVICE_ID_RE.test(senderDeviceId)) {
    return res.status(400).json({ error: 'senderDeviceId is required' });
  }
  if (!validNonce(nonce)) {
    return res.status(400).json({ error: 'nonce must be a 16-byte base64 value' });
  }
  if (!validEpoch(senderEpoch) || !validEpoch(recipientEpoch)) {
    return res.status(400).json({ error: 'senderEpoch and recipientEpoch are required' });
  }

  const stored = await findSenderDevice(req.userId, senderDeviceId);
  if (!stored || stored.status !== 'certified') {
    return res.status(403).json({ error: 'The sending device is not certified' });
  }

  const chainError = verifySenderChain({
    senderId: req.userId,
    senderIdentity: sender.identity,
    deviceId: senderDeviceId,
    chain: senderDevice,
    stored
  });
  if (chainError) return res.status(403).json({ error: chainError });

  const header = v2Header({
    senderId: req.userId,
    recipientId: String(recipient._id),
    senderDeviceId,
    nonce,
    payload: parsed.payload,
    senderEpoch,
    recipientEpoch,
    keysHash: parsed.keysHash
  });
  if (typeof signature !== 'string' || !verifyEcdsa(senderDevice.signSpki, header, signature)) {
    return res.status(403).json({ error: 'Invalid message signature' });
  }

  if (!copiesMatch(parsed.keys, sender, recipient)) {
    return res.status(409).json({ error: STALE_EPOCHS });
  }

  if (listEpoch(sender) !== senderEpoch || listEpoch(recipient) !== recipientEpoch) {
    return res.status(409).json({ error: STALE_EPOCHS });
  }

  const message = await Message.create({
    senderId: req.userId,
    recipientId: recipient._id,
    payload: parsed.payload,
    senderDeviceId,
    senderDevice,
    senderEpoch,
    recipientEpoch,
    signature,
    nonce,
    readAt: null,
    expiresAt
  });

  // Race: a certify/revoke may land between the epoch read and the insert.
  const unchanged = await assertEpochsUnchanged(req.userId, {
    recipientId: String(recipient._id),
    senderEpoch,
    recipientEpoch
  });
  if (!unchanged) {
    await Message.deleteOne({ _id: message._id });
    return res.status(409).json({ error: STALE_EPOCHS });
  }

  const doc = await Message.findById(message._id).lean();
  emitMessage(req, doc);
  res.status(201).json({ message: { ...messageBase(doc), mine: true } });
}

// Legacy D18: rejected outright once the recipient has identity; a sender with
// identity must sign the envelope and carry its device chain.
async function sendLegacy(req, res, recipient, body, expiresAt) {
  // D18 mandates the 409 shape regardless of how malformed the legacy body is.
  if (recipient.identity) {
    if (certifiedFromList(recipient).length === 0) {
      return res.status(409).json({ error: NO_DEVICE });
    }
    return res.status(409).json({ error: LEGACY_UPDATED });
  }

  const forSender = validateSealed(body.forSender, 'forSender');
  const forRecipient = validateSealed(body.forRecipient, 'forRecipient');
  if (forSender) return res.status(400).json({ error: forSender });
  if (forRecipient) return res.status(400).json({ error: forRecipient });

  if (!recipient.activeKey) {
    return res.status(400).json({ error: 'Recipient has not set up encryption yet' });
  }

  const keyId = body.keyId;
  if (typeof keyId !== 'string' || !FINGERPRINT_RE.test(keyId)) {
    return res.status(400).json({ error: 'keyId must be the 64-hex fingerprint of the key used' });
  }
  if (keyId !== recipient.activeKey.fingerprint) {
    return res.status(409).json({ error: 'Recipient key has changed. Reload the conversation and try again.' });
  }
  if (!validNonce(body.nonce)) {
    return res.status(400).json({ error: 'nonce must be a 16-byte base64 value' });
  }

  const sealed = {
    forSender: { ct: body.forSender.ct, iv: body.forSender.iv, alg: body.forSender.alg || 'AES-GCM' },
    forRecipient: {
      ct: body.forRecipient.ct,
      iv: body.forRecipient.iv,
      alg: body.forRecipient.alg || 'AES-GCM'
    }
  };

  if (!req.user.identity) {
    // Pre-identity sender to pre-identity recipient keeps the old unsigned path.
    const message = await Message.create({
      senderId: req.userId,
      recipientId: recipient._id,
      payload: sealed,
      keyId,
      nonce: body.nonce,
      readAt: null,
      expiresAt
    });
    const doc = await Message.findById(message._id).lean();
    emitMessage(req, doc);
    return res.status(201).json({ message: { ...messageBase(doc), mine: true } });
  }

  if (certifiedFromList(req.user).length === 0) {
    return res.status(409).json({ error: NO_DEVICE });
  }
  const { senderDeviceId, senderEpoch, signature, senderDevice } = body;
  if (typeof senderDeviceId !== 'string' || !DEVICE_ID_RE.test(senderDeviceId)) {
    return res.status(400).json({ error: 'senderDeviceId is required' });
  }
  if (!validEpoch(senderEpoch)) {
    return res.status(400).json({ error: 'senderEpoch is required' });
  }
  if (typeof signature !== 'string' || signature.length === 0) {
    return res.status(400).json({ error: 'A signed legacy envelope requires a signature' });
  }

  const stored = await findSenderDevice(req.userId, senderDeviceId);
  if (!stored || stored.status !== 'certified') {
    return res.status(403).json({ error: 'The sending device is not certified' });
  }

  const chainError = verifySenderChain({
    senderId: req.userId,
    senderIdentity: req.user.identity,
    deviceId: senderDeviceId,
    chain: senderDevice,
    stored
  });
  if (chainError) return res.status(403).json({ error: chainError });

  const header = legacyHeader({
    senderId: req.userId,
    recipientId: String(recipient._id),
    senderDeviceId,
    nonce: body.nonce,
    senderEpoch,
    keyId,
    forSender: sealed.forSender,
    forRecipient: sealed.forRecipient
  });
  if (!verifyEcdsa(senderDevice.signSpki, header, signature)) {
    return res.status(403).json({ error: 'Invalid message signature' });
  }

  const message = await Message.create({
    senderId: req.userId,
    recipientId: recipient._id,
    payload: sealed,
    keyId,
    nonce: body.nonce,
    senderDeviceId,
    senderDevice,
    senderEpoch,
    signature,
    readAt: null,
    expiresAt
  });
  const doc = await Message.findById(message._id).lean();
  emitMessage(req, doc);
  return res.status(201).json({ message: { ...messageBase(doc), mine: true } });
}

export async function send(req, res) {
  const recipientId = req.params.userId;
  if (!mongoose.isValidObjectId(recipientId)) {
    return res.status(400).json({ error: 'Invalid user id' });
  }
  if (String(recipientId) === String(req.userId)) {
    return res.status(400).json({ error: 'You cannot message yourself' });
  }

  const recipient = await User.findById(recipientId).select('activeKey identity deviceList').lean();
  if (!recipient) return res.status(404).json({ error: 'No such user' });

  if ((await canAccessPeer(req.userId, recipientId)) !== 'ok') {
    return res.status(403).json({ error: 'You are not connected to this user' });
  }

  const body = req.body || {};
  if (Object.prototype.hasOwnProperty.call(body, 'text')) {
    return res.status(400).json({ error: 'Plaintext fields are not accepted' });
  }

  const hasPayload = Object.prototype.hasOwnProperty.call(body, 'payload');
  const hasLegacy = Object.prototype.hasOwnProperty.call(body, 'forSender') ||
    Object.prototype.hasOwnProperty.call(body, 'forRecipient');
  if (hasPayload && hasLegacy) {
    return res.status(400).json({ error: 'Send exactly one message shape' });
  }
  if (!hasPayload && !hasLegacy) {
    return res.status(400).json({ error: 'A sealed message is required' });
  }

  const disappearAfter = await disappearAfterFor(req.userId, recipientId);
  const expiresAt =
    disappearAfter > 0 ? new Date(Date.now() + disappearAfter * 1000) : null;

  // req.user is the sender; it carries identity and the current signed list.
  return hasPayload
    ? sendV2(req, res, recipient, req.user, body, expiresAt)
    : sendLegacy(req, res, recipient, body, expiresAt);
}

export async function markRead(req, res) {
  const messageId = req.params.id;
  if (!mongoose.isValidObjectId(messageId)) return res.status(400).json({ error: 'Invalid message id' });

  const message = await Message.findOne({ _id: messageId, recipientId: req.userId });
  if (!message) return res.status(404).json({ error: 'Message not found in your inbox' });

  if (!message.readAt) {
    message.readAt = new Date();
    await message.save();
    const receiptsOff = req.user?.settings?.readReceipts === false;
    if (req.app.get('io') && !receiptsOff) {
      req.app.get('io')
        .to(`user:${message.senderId}`)
        .emit('read:update', { id: String(message._id), readAt: message.readAt });
    }
  }

  res.json({ id: String(message._id), read: Boolean(message.readAt) });
}

export async function setDisappearing(req, res) {
  const peerId = req.params.peerId;
  if (!mongoose.isValidObjectId(peerId)) return res.status(400).json({ error: 'Invalid user id' });
  if ((await canAccessPeer(req.userId, peerId)) !== 'ok') {
    return res.status(403).json({ error: 'You are not connected to this user' });
  }
  const seconds = req.body?.seconds;
  if (!Number.isInteger(seconds) || !DISAPPEAR_OPTIONS.has(seconds)) {
    return res.status(400).json({ error: 'Invalid disappearing message duration' });
  }

  const { a, b } = connectionPair(req.userId, peerId);
  await ConversationSetting.findOneAndUpdate(
    { a, b },
    { $set: { disappearAfter: seconds, updatedBy: req.userId, updatedAt: new Date() } },
    { upsert: true }
  );

  const io = req.app.get('io');
  if (io) {
    io.to(`user:${a}`).emit('conversation:settings', { peerId: String(b), disappearAfter: seconds });
    io.to(`user:${b}`).emit('conversation:settings', { peerId: String(a), disappearAfter: seconds });
  }
  res.json({ disappearAfter: seconds });
}

export async function deleteMessage(req, res) {
  const id = req.params.id;
  if (!mongoose.isValidObjectId(id)) return res.status(400).json({ error: 'Invalid message id' });

  const existing = await Message.findById(id).lean();
  const mine = existing && String(existing.senderId) === req.userId;
  const theirs = existing && String(existing.recipientId) === req.userId;
  if (!existing || (!mine && !theirs)) {
    return res.status(404).json({ error: 'Message not found' });
  }

  if (!existing.deletedAt) {
    await Message.updateOne(
      { _id: id },
      {
        $set: { deletedAt: new Date() },
        $unset: {
          payload: 1,
          senderDevice: 1,
          senderDeviceId: 1,
          senderEpoch: 1,
          recipientEpoch: 1,
          signature: 1,
          keyId: 1,
          nonce: 1
        }
      }
    );
  }

  const doc = await Message.findById(id).lean();
  const base = messageBase(doc);
  const io = req.app.get('io');
  if (io) {
    io.to(`user:${doc.senderId}`).emit('message:deleted', { ...base, mine: true });
    io.to(`user:${doc.recipientId}`).emit('message:deleted', { ...base, mine: false });
  }
  res.json({ message: { ...base, mine: String(doc.senderId) === req.userId } });
}
