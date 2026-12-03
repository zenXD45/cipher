import mongoose from 'mongoose';
import { verifyToken } from '../utils/token.js';
import { User } from '../models/User.js';
import { canAccessPeer } from '../utils/access.js';

const TYPING_WINDOW_MS = 1000;
const TYPING_MAX = 15;

export default function initSockets(io) {
  io.use(async (socket, next) => {
    const token = socket.handshake.auth?.token;
    const payload = typeof token === 'string' ? verifyToken(token) : null;
    if (!payload) return next(new Error('You must be signed in'));
    let user;
    try {
      user = await User.findById(payload.sub).select('_id tokenVersion').lean();
    } catch (err) {
      return next(err);
    }
    if (!user) return next(new Error('Account no longer exists'));
    if ((payload.tv ?? 0) !== (user.tokenVersion ?? 0)) return next(new Error('Session expired'));
    socket.userId = payload.sub;
    next();
  });

  io.on('connection', (socket) => {
    const room = `user:${socket.userId}`;
    socket.join(room);

    socket.on('typing', async ({ to, state } = {}) => {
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
  });
}
