import jwt from 'jsonwebtoken';
import config from '../config/index.js';

const algorithm = 'HS256';

export function signToken(userId, tokenVersion = 0, sessionId = null) {
  const payload = {
    sub: String(userId),
    tv: Number(tokenVersion) || 0,
    iat: Math.floor(Date.now() / 1000)
  };
  if (sessionId) payload.sid = sessionId;
  return jwt.sign(payload, config.jwtSecret, {
    algorithm,
    expiresIn: `${config.jwtTtlDays}d`
  });
}

export function verifyToken(token) {
  try {
    const payload = jwt.verify(token, config.jwtSecret, { algorithms: [algorithm] });
    return typeof payload?.sub === 'string' ? payload : null;
  } catch {
    return null;
  }
}
