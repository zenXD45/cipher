import { verifyToken } from '../utils/token.js';
import { User } from '../models/User.js';
import { activeSession } from '../utils/sessions.js';

export async function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  const payload = token ? verifyToken(token) : null;
  if (!payload) {
    return res.status(401).json({ error: 'You must be signed in' });
  }
  let user;
  try {
    user = await User.findById(payload.sub).lean();
  } catch {
    return res.status(401).json({ error: 'Session invalid' });
  }
  if (!user) {
    return res.status(401).json({ error: 'Account no longer exists' });
  }
  if ((payload.tv ?? 0) !== (user.tokenVersion ?? 0)) {
    return res.status(401).json({ error: 'Session expired' });
  }
  // Tokens minted before per-device sessions carry no sid; keep them valid
  // until tokenVersion changes or they expire.
  if (payload.sid) {
    let session;
    try {
      session = await activeSession(payload.sid, payload.sub);
    } catch {
      return res.status(401).json({ error: 'Session invalid' });
    }
    if (!session) return res.status(401).json({ error: 'Session expired' });
    req.sessionId = payload.sid;
    req.session = session;
  }
  req.userId = String(user._id);
  req.user = user;
  next();
}

export async function optionalAuth(req, _res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  const payload = token ? verifyToken(token) : null;
  if (!payload) return next();

  try {
    const user = await User.findById(payload.sub).lean();
    if (user && (payload.tv ?? 0) === (user.tokenVersion ?? 0)) {
      if (payload.sid) {
        const session = await activeSession(payload.sid, payload.sub);
        if (!session) return next();
        req.sessionId = payload.sid;
        req.session = session;
      }
      req.userId = String(user._id);
      req.user = user;
    }
  } catch {
    // Treat an unresolvable session as anonymous.
  }
  next();
}
