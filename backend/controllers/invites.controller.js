import mongoose from 'mongoose';
import { Invite } from '../models/Invite.js';
import { Connection } from '../models/Connection.js';
import { User } from '../models/User.js';
import { canAccessPeer, connectionPair, isBlocked } from '../utils/access.js';
import { generateToken, hashToken, isValidToken } from '../utils/invite.js';

const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_ACTIVE = 10;

function invalid(res) {
  return res.status(410).json({ state: 'invalid' });
}

function inviteStatus(invite, now) {
  if (invite.revokedAt) return 'revoked';
  if (invite.usedAt) return 'used';
  if (invite.expiresAt <= now) return 'expired';
  return 'active';
}

async function upsertConnection(me, peerId, now) {
  const pair = connectionPair(me, peerId);
  try {
    await Connection.updateOne(
      pair,
      { $setOnInsert: { createdAt: now }, $set: { removedAt: null } },
      { upsert: true }
    );
  } catch (err) {
    if (err?.code !== 11000) throw err;
  }
}

export async function createInvite(req, res) {
  const now = new Date();
  const active = await Invite.countDocuments({
    creatorId: req.userId,
    usedAt: null,
    revokedAt: null,
    expiresAt: { $gt: now }
  });
  if (active >= MAX_ACTIVE) {
    return res.status(429).json({ error: 'You have too many active invites' });
  }

  const token = generateToken();
  const invite = await Invite.create({
    tokenHash: hashToken(token),
    creatorId: req.userId,
    expiresAt: new Date(now.getTime() + INVITE_TTL_MS)
  });

  res.status(201).json({
    invite: { id: String(invite._id), token, expiresAt: invite.expiresAt }
  });
}

export async function previewInvite(req, res) {
  const token = req.body?.token;
  if (!isValidToken(token)) return invalid(res);

  const now = new Date();
  const invite = await Invite.findOne({ tokenHash: hashToken(token) }).lean();
  if (!invite || invite.usedAt || invite.revokedAt || invite.expiresAt <= now) {
    return invalid(res);
  }

  const inviter = await User.findById(invite.creatorId).select('username avatar').lean();
  if (!inviter) return invalid(res);

  const payload = { username: inviter.username, avatar: inviter.avatar || '' };
  let state = 'ok';
  if (req.userId) {
    payload.id = String(inviter._id);
    if (String(inviter._id) === req.userId) state = 'self';
    else if (await isBlocked(req.userId, inviter._id)) return invalid(res);
    else if ((await canAccessPeer(req.userId, inviter._id)) === 'ok') state = 'connected';
  }

  res.json({ state, inviter: payload, expiresAt: invite.expiresAt });
}

export async function acceptInvite(req, res) {
  const token = req.body?.token;
  if (!isValidToken(token)) return invalid(res);

  const me = req.userId;
  const tokenHash = hashToken(token);
  const now = new Date();

  const claimed = await Invite.findOneAndUpdate(
    {
      tokenHash,
      creatorId: { $ne: me },
      usedAt: null,
      revokedAt: null,
      expiresAt: { $gt: now }
    },
    { $set: { usedAt: now, usedBy: me } },
    { new: true }
  );

  let creatorId;
  if (claimed) {
    creatorId = claimed.creatorId;
  } else {
    const existing = await Invite.findOne({ tokenHash }).lean();
    if (!existing) return invalid(res);
    if (String(existing.creatorId) === me) {
      return res.status(400).json({ error: 'You cannot accept your own invite' });
    }
    if (!existing.usedBy || String(existing.usedBy) !== me) return invalid(res);
    creatorId = existing.creatorId;
  }

  const inviter = await User.findById(creatorId).select('username avatar activeKey identity').lean();
  if (!inviter) return invalid(res);
  if (await isBlocked(me, creatorId)) return invalid(res);

  await upsertConnection(me, inviter._id, now);

  res.json({
    peer: {
      id: String(inviter._id),
      username: inviter.username,
      avatar: inviter.avatar || '',
      hasKey: Boolean(inviter.identity || inviter.activeKey)
    }
  });
}

export async function listInvites(req, res) {
  const now = new Date();
  const invites = await Invite.find({ creatorId: req.userId }).sort({ createdAt: -1 }).lean();

  res.json({
    invites: invites.map((invite) => ({
      id: String(invite._id),
      createdAt: invite.createdAt,
      expiresAt: invite.expiresAt,
      usedAt: invite.usedAt,
      revokedAt: invite.revokedAt,
      status: inviteStatus(invite, now)
    }))
  });
}

export async function revokeInvite(req, res) {
  if (!mongoose.isValidObjectId(req.params.id)) {
    return res.status(404).json({ error: 'No such invite' });
  }

  const revoked = await Invite.findOneAndUpdate(
    { _id: req.params.id, creatorId: req.userId },
    { $set: { revokedAt: new Date() } }
  );
  if (!revoked) return res.status(404).json({ error: 'No such invite' });

  res.json({ ok: true });
}
