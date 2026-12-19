import mongoose from 'mongoose';
import { verifyToken } from '../utils/token.js';
import { User } from '../models/User.js';
import { Device } from '../models/Device.js';
import { Pairing } from '../models/Pairing.js';
import { canAccessPeer } from '../utils/access.js';
import { canon, sha256Hex } from '../utils/canonical.js';
import { verifyEcdsa } from '../utils/deviceCrypto.js';
import { activeSession } from '../utils/sessions.js';

const TYPING_WINDOW_MS = 1000;
const TYPING_MAX = 15;
const CLOCK_SKEW_S = 300;
const LAST_SEEN_THROTTLE_MS = 5 * 60 * 1000;
const DEVICE_EVENT_WINDOW_MS = 60_000;
const DEVICE_EVENT_MAX = 30;

// 30 device:keys / device:keys-ack events per minute per user, shared across
// that user's sockets. Single-process only (documented limit).
const deviceEventTimes = new Map();

function allowDeviceEvent(userId) {
  const key = String(userId);
  const now = Date.now();
  const times = deviceEventTimes.get(key) || [];
  while (times.length && now - times[0] >= DEVICE_EVENT_WINDOW_MS) times.shift();
  if (times.length >= DEVICE_EVENT_MAX) return false;
  times.push(now);
  deviceEventTimes.set(key, times);
  return true;
}

// Pending devices are only in their device room, so a room-scoped disconnect
// misses them; auth lifecycle events must drop every socket for the user.
export async function disconnectUserSockets(io, userId) {
  if (!io) return;
  const id = String(userId);
  const sockets = await io.fetchSockets();
  for (const socket of sockets) {
    if (String(socket.data.userId) === id) socket.disconnect(true);
  }
}

export async function disconnectSessionSockets(io, sessionId) {
  if (!io || !sessionId) return;
  const sockets = await io.fetchSockets();
  for (const socket of sockets) {
    if (socket.data.sessionId === sessionId) socket.disconnect(true);
  }
}

export default function initSockets(io) {
  io.use(async (socket, next) => {
    const auth = socket.handshake.auth || {};
    const token = auth.token;
    const payload = typeof token === 'string' ? verifyToken(token) : null;
    if (!payload) return next(new Error('You must be signed in'));

    let user;
    try {
      user = await User.findById(payload.sub).select('_id tokenVersion identity').lean();
    } catch (err) {
      return next(err);
    }
    if (!user) return next(new Error('Account no longer exists'));
    if ((payload.tv ?? 0) !== (user.tokenVersion ?? 0)) return next(new Error('Session expired'));

    if (payload.sid) {
      let session;
      try {
        session = await activeSession(payload.sid, payload.sub);
      } catch {
        return next(new Error('Session invalid'));
      }
      if (!session) return next(new Error('Session expired'));
      socket.data.sessionId = payload.sid;
    }

    socket.userId = payload.sub;
    socket.data.userId = payload.sub;

    // Legacy accounts (no identity yet) keep the JWT-only handshake and are
    // joined to the owner room only; they can never be addressed per device.
    if (!user.identity) return next();

    const { deviceId, timestamp, nonce, signature } = auth;
    if (
      typeof deviceId !== 'string' ||
      (typeof timestamp !== 'string' && typeof timestamp !== 'number') ||
      typeof nonce !== 'string' ||
      typeof signature !== 'string' ||
      !deviceId ||
      !nonce ||
      !signature
    ) {
      return next(new Error('Device signature required'));
    }

    const ts = Number(timestamp);
    if (!Number.isInteger(ts) || Math.abs(Date.now() / 1000 - ts) > CLOCK_SKEW_S) {
      return next(new Error('Device signature expired'));
    }

    let device;
    try {
      device = await Device.findOne({ deviceId, userId: payload.sub }).lean();
    } catch {
      return next(new Error('Session invalid'));
    }
    if (!device) return next(new Error('Unknown device'));
    if (device.status === 'revoked') return next(new Error('Device is not authorized'));

    const canonical = canon('cipher-socket-v1', deviceId, sha256Hex(token), String(ts), nonce);
    if (!verifyEcdsa(device.signSpki, canonical, signature)) {
      return next(new Error('Invalid device signature'));
    }

    socket.deviceId = device.deviceId;
    socket.data.deviceId = device.deviceId;
    socket.data.deviceStatus = device.status;

    // Presence is best-effort and throttled; a failed write never blocks the handshake.
    if (!device.lastSeenAt || Date.now() - device.lastSeenAt.getTime() >= LAST_SEEN_THROTTLE_MS) {
      try {
        await Device.updateOne({ _id: device._id }, { $set: { lastSeenAt: new Date() } });
      } catch {
        // ignore
      }
    }

    next();
  });

  io.on('connection', (socket) => {
    if (socket.data.deviceStatus !== 'pending') socket.join(`user:${socket.userId}`);
    if (socket.deviceId) socket.join(`device:${socket.deviceId}`);

    socket.on('typing', async ({ to, state } = {}) => {
      if (socket.data.deviceStatus === 'pending') return;
      if (!to || !state || !mongoose.isValidObjectId(to)) return;

      const now = Date.now();
      const times = (socket.data.typingTimes ||= []);
      while (times.length && now - times[0] >= TYPING_WINDOW_MS) times.shift();
      if (times.length >= TYPING_MAX) return;
      times.push(now);

      // Checked after the rate limit so a flood costs at most one lookup per relayed event.
      let allowed;
      try {
        allowed = (await canAccessPeer(socket.userId, to)) === 'ok';
      } catch {
        return;
      }
      if (!allowed) return;

      let sender;
      try {
        sender = await User.findById(socket.userId).select('settings.typingIndicators').lean();
      } catch {
        return;
      }
      if (sender?.settings?.typingIndicators === false) return;

      socket.to(`user:${to}`).emit('typing', { from: socket.userId, state: Boolean(state) });
    });

    // Identity bundles travel only after certification, from the pairing's named
    // approver to that pairing's certified new device. The server relays, never
    // inspects or stores the encrypted bundle or its signature.
    socket.on('device:keys', async (payload) => {
      if (!allowDeviceEvent(socket.userId)) return;
      const { pairId, toDeviceId, bundle, signature } = payload || {};
      if (!socket.deviceId || typeof pairId !== 'string' || typeof toDeviceId !== 'string') return;
      if (bundle == null || typeof signature !== 'string' || !signature) return;

      try {
        const pairing = await Pairing.findOne({
          userId: socket.userId,
          pairId,
          newDeviceId: toDeviceId,
          approverDeviceId: socket.deviceId,
          expiresAt: { $gt: new Date() }
        }).lean();
        if (!pairing) return;

        const [sender, target] = await Promise.all([
          Device.findOne({ userId: socket.userId, deviceId: socket.deviceId, status: 'certified' })
            .select('_id')
            .lean(),
          Device.findOne({ userId: socket.userId, deviceId: toDeviceId, status: 'certified' })
            .select('_id')
            .lean()
        ]);
        if (!sender || !target) return;

        io.to(`device:${toDeviceId}`).emit('device:keys', {
          pairId,
          fromDeviceId: socket.deviceId,
          toDeviceId,
          bundle,
          signature
        });
      } catch {
        // Generic relay failure; never surface key material or reasons.
      }
    });

    // The new device proves it received the bundle with its own key; only then
    // does the pairing end and the approver get told.
    socket.on('device:keys-ack', async (payload) => {
      if (!allowDeviceEvent(socket.userId)) return;
      const { pairId, signature } = payload || {};
      if (!socket.deviceId || typeof pairId !== 'string' || typeof signature !== 'string' || !signature) {
        return;
      }

      try {
        const pairing = await Pairing.findOne({
          userId: socket.userId,
          pairId,
          newDeviceId: socket.deviceId,
          expiresAt: { $gt: new Date() }
        }).lean();
        if (!pairing) return;

        const newDevice = await Device.findOne({
          userId: socket.userId,
          deviceId: socket.deviceId,
          status: 'certified'
        }).lean();
        if (!newDevice) return;

        const canonical = canon('cipher-keyack-v1', pairId, pairing.newDeviceId);
        if (!verifyEcdsa(newDevice.signSpki, canonical, signature)) return;

        const deleted = await Pairing.deleteOne({ _id: pairing._id });
        if (deleted.deletedCount !== 1) return;

        io.to(`device:${pairing.approverDeviceId}`).emit('device:keys-ack', {
          pairId,
          fromDeviceId: pairing.newDeviceId,
          toDeviceId: pairing.approverDeviceId,
          signature
        });
      } catch {
        // Generic relay failure; never surface key material or reasons.
      }
    });
  });
}
