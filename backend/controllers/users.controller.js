import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';
import { User } from '../models/User.js';
import { Message } from '../models/Message.js';
import { Invite } from '../models/Invite.js';
import { Connection } from '../models/Connection.js';
import { PushSubscription } from '../models/PushSubscription.js';
import { canAccessPeer } from '../utils/access.js';
import { sanitizeAvatar, validateUsername } from './auth.controller.js';

function profileFor(user) {
  return {
    id: String(user._id),
    username: user.username,
    avatar: user.avatar || '',
    hasKey: Boolean(user.activeKey),
    publicKey: user.activeKey
      ? { spki: user.activeKey.spki, fingerprint: user.activeKey.fingerprint }
      : null,
    createdAt: user.createdAt
  };
}

async function profilePeers(userId) {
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
  return [...peers];
}

export async function getUser(req, res) {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: 'No such user' });
  const user = await User.findById(req.params.id).select('username avatar activeKey createdAt').lean();
  if (!user) return res.status(404).json({ error: 'No such user' });

  if (String(user._id) !== req.userId) {
    const access = await canAccessPeer(req.userId, user._id);
    if (access !== 'ok') return res.status(403).json({ error: 'You are not connected to this user' });
  }

  res.json({ user: profileFor(user) });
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
        : null
    };
    for (const peerId of peers) io.to(`user:${peerId}`).emit('profile:update', payload);
  }

  res.json({ user: { id: String(user._id), username: user.username, avatar: user.avatar || '' } });
}

export async function deleteAccount(req, res) {
  if (req.user.passwordHash) {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!(await bcrypt.compare(password, req.user.passwordHash))) {
      return res.status(401).json({ error: 'Password is incorrect' });
    }
  } else if (req.body?.confirmUsername !== req.user.username) {
    return res.status(400).json({ error: 'Type your username to confirm deletion' });
  }

  await Invite.deleteMany({ $or: [{ creatorId: req.userId }, { usedBy: req.userId }] });
  await Connection.deleteMany({ $or: [{ a: req.userId }, { b: req.userId }] });
  await Message.deleteMany({ $or: [{ senderId: req.userId }, { recipientId: req.userId }] });
  await PushSubscription.deleteMany({ userId: req.userId });
  await User.deleteOne({ _id: req.userId });
  res.json({ ok: true });
}
