import crypto from 'node:crypto';
import config from '../config/index.js';
import { Session } from '../models/Session.js';

export async function createSession(userId, deviceId = null) {
  const sid = crypto.randomBytes(24).toString('hex');
  const expiresAt = new Date(Date.now() + config.jwtTtlDays * 24 * 60 * 60 * 1000);
  await Session.create({ sid, userId, deviceId, expiresAt });
  return sid;
}

export async function activeSession(sid, userId) {
  if (typeof sid !== 'string' || !sid) return null;
  const session = await Session.findOne({ sid, userId }).lean();
  if (!session || session.revokedAt) return null;
  return session;
}

export async function revokeSession(sid, userId) {
  await Session.updateMany(
    { sid, userId, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );
}

export async function revokeUserSessions(userId) {
  await Session.updateMany({ userId, revokedAt: null }, { $set: { revokedAt: new Date() } });
}

export async function revokeDeviceSessions(userId, deviceId) {
  await Session.updateMany(
    { userId, deviceId, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );
}

export async function bindSessionToDevice(sid, userId, deviceId) {
  if (!sid) return;
  await Session.updateOne({ sid, userId }, { $set: { deviceId } });
}
