import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';
import { User } from '../models/User.js';
import { Message } from '../models/Message.js';
import { Invite } from '../models/Invite.js';
import { Connection } from '../models/Connection.js';
import { Block } from '../models/Block.js';
import { Challenge } from '../models/Challenge.js';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { PushSubscription } from '../models/PushSubscription.js';
import { Session } from '../models/Session.js';
import { Verification } from '../models/Verification.js';
import { canAccessPeer, connectionPair, hiddenPeerIds } from '../utils/access.js';
import { consumeReauthNonce } from '../utils/bootstrap.js';
import { verifyGoogleCredential, GoogleAuthError } from '../utils/google.js';
import { publicIdentity } from '../utils/identity.js';
import { sanitizeAvatar, validateUsername } from './auth.controller.js';

function signedDeviceList(user) {
  if (!user.deviceList) return null;
  const { statement, signature, epoch } = user.deviceList;
  return { statement, signature, epoch };
}

function profileFor(user, devices = []) {
  return {
    id: String(user._id),
    username: user.username,
    avatar: user.avatar || '',
    hasKey: Boolean(user.identity || user.activeKey),
    publicKey: user.activeKey
      ? { spki: user.activeKey.spki, fingerprint: user.activeKey.fingerprint }
      : null,
    identity: publicIdentity(user),
    // The signed list only ever lists certified and revoked devices; pending
    // devices are deliberately not part of the public profile.
    deviceList: signedDeviceList(user),
    // Certified device public keys let a sender wrap to every certified device.
    // Each SPKI must be checked against the signed list fingerprints by the
    // client; this field is never trusted on its own.
    devices: devices.map((device) => ({
      deviceId: device.deviceId,
      messageSpki: device.messageSpki,
      messageFingerprint: device.messageFingerprint,
      signSpki: device.signSpki,
      signFingerprint: device.signFingerprint,
      certificate: device.certificate || null,
      status: device.status,
      certifiedEpoch: device.certifiedEpoch ?? null
    })),
    createdAt: user.createdAt
  };
}

export async function profilePeers(userId) {
  const connections = await Connection.find({ $or: [{ a: userId }, { b: userId }] })
    .select('a b')
    .lean();
  const peers = new Set(
    connections.map((conn) => (String(conn.a) === String(userId) ? String(conn.b) : String(conn.a)))
  );

  const [sent, received] = await Promise.all([
    Message.distinct('recipientId', { senderId: userId }),
    Message.distinct('senderId', { recipientId: userId })
  ]);
  for (const id of [...sent, ...received]) peers.add(String(id));

  peers.delete(String(userId));
  const hidden = await hiddenPeerIds(userId);
  return [...peers].filter((id) => !hidden.has(id));
}

async function hasRelationship(me, peerId) {
  if (await Connection.exists(connectionPair(me, peerId))) return true;
  return Boolean(
    await Message.exists({
      $or: [
        { senderId: me, recipientId: peerId },
        { senderId: peerId, recipientId: me }
      ]
    })
  );
}

export async function getUser(req, res) {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: 'No such user' });
  const user = await User.findById(req.params.id)
    .select('username avatar activeKey identity deviceList createdAt')
    .lean();
  if (!user) return res.status(404).json({ error: 'No such user' });

  if (String(user._id) !== req.userId) {
    const access = await canAccessPeer(req.userId, user._id);
    if (access !== 'ok') return res.status(403).json({ error: 'You are not connected to this user' });
  }

  // Certified device public keys for message wrapping. Pending and revoked
  // devices are excluded; the signed list remains the source of truth.
  const devices = await Device.find({ userId: user._id, status: 'certified' })
    .select('deviceId messageSpki messageFingerprint signSpki signFingerprint certificate status certifiedEpoch')
    .lean();

  res.json({ user: profileFor(user, devices) });
}

export async function listBlocked(req, res) {
  const blocks = await Block.find({ blockerId: req.userId })
    .sort({ createdAt: -1 })
    .select('blockedId')
    .lean();
  const users = await User.find({ _id: { $in: blocks.map((block) => block.blockedId) } })
    .select('username')
    .lean();
  const names = new Map(users.map((user) => [String(user._id), user.username]));

  res.json({
    blocked: blocks
      .map((block) => ({ id: String(block.blockedId), username: names.get(String(block.blockedId)) }))
      .filter((person) => person.username)
  });
}

export async function blockUser(req, res) {
  const peerId = req.params.id;
  if (!mongoose.isValidObjectId(peerId)) return res.status(404).json({ error: 'No such user' });
  if (String(peerId) === String(req.userId)) {
    return res.status(400).json({ error: 'You cannot block yourself' });
  }
  if (!(await User.exists({ _id: peerId }))) return res.status(404).json({ error: 'No such user' });
  if (!(await hasRelationship(req.userId, peerId))) {
    return res.status(403).json({ error: 'You are not connected to this user' });
  }

  try {
    await Block.updateOne(
      { blockerId: req.userId, blockedId: peerId },
      { $setOnInsert: { createdAt: new Date() } },
      { upsert: true }
    );
  } catch (err) {
    if (err?.code !== 11000) throw err;
  }

  // An invite either side already holds must not reconnect a blocked pair.
  await Invite.updateMany(
    { creatorId: { $in: [req.userId, peerId] }, usedAt: null, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );

  res.json({ ok: true });
}

export async function unblockUser(req, res) {
  const peerId = req.params.id;
  if (!mongoose.isValidObjectId(peerId)) return res.status(404).json({ error: 'No such user' });
  if (String(peerId) === String(req.userId)) {
    return res.status(400).json({ error: 'You cannot unblock yourself' });
  }

  // Only the blocker can lift their own block; deleting someone else's row is a no-op.
  await Block.deleteOne({ blockerId: req.userId, blockedId: peerId });
  res.json({ ok: true });
}

export async function removeConnection(req, res) {
  const peerId = req.params.id;
  if (!mongoose.isValidObjectId(peerId)) return res.status(404).json({ error: 'No such user' });
  if (String(peerId) === String(req.userId)) {
    return res.status(400).json({ error: 'You cannot remove yourself' });
  }

  const pair = connectionPair(req.userId, peerId);
  if (!(await Connection.exists(pair))) {
    return res.status(404).json({ error: 'You are not connected to this user' });
  }

  await Connection.updateOne(pair, { $set: { removedAt: new Date() } });
  res.json({ ok: true });
}

export async function updateAccount(req, res) {
  const patch = {};
  if (req.body.username !== undefined) {
    const username = String(req.body.username).trim().toLowerCase();
    const error = validateUsername(username);
    if (error) return res.status(400).json({ error });
    if (username !== req.user.username) {
      const taken = await User.exists({ username });
      if (taken) return res.status(409).json({ error: 'That username is taken' });
    }
    patch.username = username;
  }
  if (req.body.avatar !== undefined) patch.avatar = sanitizeAvatar(req.body.avatar);

  const user = await User.findByIdAndUpdate(req.userId, { $set: patch }, { new: true }).lean();

  const io = req.app.get('io');
  if (io) {
    const peers = await profilePeers(req.userId);
    const payload = {
      id: String(user._id),
      username: user.username,
      avatar: user.avatar || '',
      publicKey: user.activeKey
        ? { spki: user.activeKey.spki, fingerprint: user.activeKey.fingerprint }
        : null,
      identity: publicIdentity(user),
      deviceList: signedDeviceList(user)
    };
    for (const peerId of peers) io.to(`user:${peerId}`).emit('profile:update', payload);
  }

  res.json({ user: { id: String(user._id), username: user.username, avatar: user.avatar || '' } });
}

export async function deleteAccount(req, res) {
  const body = req.body || {};

  // Deletion needs the same fresh re-auth as identity reset; typing the
  // username is not authentication (D23).
  if (req.user.passwordHash) {
    const password = typeof body.password === 'string' ? body.password : '';
    if (!(await bcrypt.compare(password, req.user.passwordHash))) {
      return res.status(401).json({ error: 'Password is incorrect' });
    }
  } else if (req.user.googleId) {
    if (typeof body.googleCredential !== 'string' || body.googleCredential.length === 0) {
      return res.status(401).json({ error: 'A fresh Google credential is required' });
    }
    let verified;
    try {
      verified = await verifyGoogleCredential(body.googleCredential, {
        nonce: true,
        expectedGoogleId: req.user.googleId
      });
    } catch (err) {
      if (err instanceof GoogleAuthError) return res.status(err.status).json({ error: err.message });
      throw err;
    }
    if (!(await consumeReauthNonce(req.userId, verified.nonce))) {
      return res.status(401).json({ error: 'Re-authentication required' });
    }
  } else {
    return res.status(400).json({ error: 'Re-authentication is not available for this account' });
  }

  await Invite.deleteMany({ $or: [{ creatorId: req.userId }, { usedBy: req.userId }] });
  await Connection.deleteMany({ $or: [{ a: req.userId }, { b: req.userId }] });
  await Block.deleteMany({ $or: [{ blockerId: req.userId }, { blockedId: req.userId }] });
  await Message.deleteMany({ $or: [{ senderId: req.userId }, { recipientId: req.userId }] });
  await Device.deleteMany({ userId: req.userId });
  await Pairing.deleteMany({ userId: req.userId });
  await Challenge.deleteMany({ userId: req.userId });
  await Verification.deleteMany({ $or: [{ userId: req.userId }, { peerId: req.userId }] });
  await PushSubscription.deleteMany({ userId: req.userId });
  await Session.deleteMany({ userId: req.userId });
  await User.deleteOne({ _id: req.userId });
  res.json({ ok: true });
}
