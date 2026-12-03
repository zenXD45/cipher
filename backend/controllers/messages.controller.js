import mongoose from 'mongoose';
import { Message } from '../models/Message.js';
import { User } from '../models/User.js';
import { Connection } from '../models/Connection.js';
import { canAccessPeer, hiddenPeerIds } from '../utils/access.js';
import { notifyNewMessage } from '../utils/push.js';

const THREAD_PAGE = 30;
const THREAD_MAX = 100;

const SEALED_KEYS = new Set(['ct', 'iv', 'alg']);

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

export async function listConversations(req, res) {
  const me = new mongoose.Types.ObjectId(req.userId);
  const rows = await Message.aggregate([
    { $match: { $or: [{ senderId: me }, { recipientId: me }] } },
    {
      $project: {
        peer: { $cond: [{ $eq: ['$senderId', me] }, '$recipientId', '$senderId'] },
        mine: { $eq: ['$senderId', me] },
        readAt: 1,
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
          $sum: { $cond: [{ $and: [{ $eq: ['$mine', false] }, { $eq: ['$readAt', null] }] }, 1, 0] }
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
        peerHasKey: { $toBool: { $ifNull: ['$peer.activeKey', null] } },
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
      .select('username avatar activeKey')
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
        peerHasKey: Boolean(peer.activeKey),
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

  const filter = {
    $or: [
      { senderId: req.userId, recipientId: peerId },
      { senderId: peerId, recipientId: req.userId }
    ]
  };
  const before = req.query.before;
  if (before && mongoose.isValidObjectId(before)) {
    const cursor = await Message.findOne({
      _id: before,
      $or: [
        { senderId: req.userId, recipientId: peerId },
        { senderId: peerId, recipientId: req.userId }
      ]
    })
      .select('createdAt')
      .lean();
    if (cursor) filter.$or.forEach((clause) => (clause.createdAt = { $lt: cursor.createdAt }));
  }
  const limit = Math.min(Math.max(Number(req.query.limit) || THREAD_PAGE, 1), THREAD_MAX);

  const peer = await User.findById(peerId).select('settings.readReceipts').lean();
  const peerReceipts = peer?.settings?.readReceipts !== false;

  const messages = await Message.find(filter).sort({ createdAt: -1, _id: -1 }).limit(limit).lean();
  const docs = messages.reverse().map((m) => ({
    id: String(m._id),
    mine: String(m.senderId) === req.userId,
    payload: m.payload,
    keyId: m.keyId || '',
    nonce: m.nonce || '',
    read: Boolean(m.readAt) && (String(m.senderId) !== req.userId || peerReceipts),
    createdAt: m.createdAt
  }));

  res.json({ messages: docs });
}

export async function send(req, res) {
  const recipientId = req.params.userId;
  if (!mongoose.isValidObjectId(recipientId)) {
    return res.status(400).json({ error: 'Invalid user id' });
  }
  if (String(recipientId) === String(req.userId)) {
    return res.status(400).json({ error: 'You cannot message yourself' });
  }

  const recipient = await User.findById(recipientId).select('activeKey').lean();
  if (!recipient) return res.status(404).json({ error: 'No such user' });

  if ((await canAccessPeer(req.userId, recipientId)) !== 'ok') {
    return res.status(403).json({ error: 'You are not connected to this user' });
  }

  if (!recipient.activeKey) {
    return res.status(400).json({ error: 'Recipient has not set up encryption yet' });
  }

  if (req.body && Object.prototype.hasOwnProperty.call(req.body, 'text')) {
    return res.status(400).json({ error: 'Plaintext fields are not accepted' });
  }

  const forSender = validateSealed(req.body?.forSender, 'forSender');
  const forRecipient = validateSealed(req.body?.forRecipient, 'forRecipient');
  if (forSender) return res.status(400).json({ error: forSender });
  if (forRecipient) return res.status(400).json({ error: forRecipient });

  const keyId = req.body?.keyId;
  if (typeof keyId !== 'string' || !/^[0-9a-f]{64}$/.test(keyId)) {
    return res.status(400).json({ error: 'keyId must be the 64-hex fingerprint of the key used' });
  }
  if (keyId !== recipient.activeKey.fingerprint) {
    return res.status(409).json({ error: 'Recipient key has changed. Reload the conversation and try again.' });
  }

  const nonce = req.body?.nonce;
  if (
    typeof nonce !== 'string' ||
    !/^[A-Za-z0-9+/]{22}==$/.test(nonce) ||
    Buffer.from(nonce, 'base64').length !== 16
  ) {
    return res.status(400).json({ error: 'nonce must be a 16-byte base64 value' });
  }

  const message = await Message.create({
    senderId: req.userId,
    recipientId,
    payload: {
      forSender: { ct: req.body.forSender.ct, iv: req.body.forSender.iv, alg: req.body.forSender.alg || 'AES-GCM' },
      forRecipient: { ct: req.body.forRecipient.ct, iv: req.body.forRecipient.iv, alg: req.body.forRecipient.alg || 'AES-GCM' }
    },
    keyId: keyId || '',
    nonce,
    readAt: null
  });

  const doc = await Message.findById(message._id).lean();
  const base = {
    id: String(doc._id),
    senderId: String(doc.senderId),
    recipientId: String(doc.recipientId),
    payload: doc.payload,
    keyId: doc.keyId || '',
    nonce: doc.nonce || '',
    read: Boolean(doc.readAt),
    createdAt: doc.createdAt
  };

  const senderRoom = `user:${req.userId}`;
  const recipientRoom = `user:${recipientId}`;
  if (req.app.get('io')) {
    req.app.get('io').to(senderRoom).emit('message:new', { ...base, mine: true });
    req.app.get('io').to(recipientRoom).emit('message:new', { ...base, mine: false });
  }

  notifyNewMessage(recipientId);

  res.status(201).json({ message: { ...base, mine: String(doc.senderId) === req.userId } });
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