import bcrypt from 'bcryptjs';
import { User } from '../models/User.js';
import { signToken } from '../utils/token.js';
import { issueBootstrapToken } from '../utils/bootstrap.js';
import { verifyGoogleCredential, GoogleAuthError } from '../utils/google.js';
import { disconnectSessionSockets, disconnectUserSockets } from '../sockets/index.js';
import { createSession, revokeSession, revokeUserSessions } from '../utils/sessions.js';

const BCRYPT_ROUNDS = 10;

const USERNAME_RE = /^[a-z0-9_-]{3,24}$/;

const DUMMY_HASH = bcrypt.hashSync('cipher-dummy-password', BCRYPT_ROUNDS);

export function sanitizeAvatar(value) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) return '';
  let url;
  try {
    url = new URL(trimmed);
  } catch {
    return '';
  }
  if (url.protocol !== 'https:') return '';
  if (url.username || url.password) return '';
  return url.href;
}

export function userSettings(user) {
  return {
    readReceipts: user?.settings?.readReceipts !== false,
    typingIndicators: user?.settings?.typingIndicators !== false
  };
}

function publicUser(user) {
  return {
    id: String(user._id),
    username: user.username,
    email: user.email || null,
    avatar: user.avatar || '',
    google: Boolean(user.googleId),
    hasKey: Boolean(user.identity || user.activeKey),
    settings: userSettings(user),
    createdAt: user.createdAt
  };
}

export async function signup(req, res) {
  const username = typeof req.body.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';

  const usernameError = validateUsername(username);
  if (usernameError) return res.status(400).json({ error: usernameError });
  if (password.length < 8 || password.length > 72) {
    return res.status(400).json({ error: 'Password must be 8–72 characters' });
  }

  if (await User.exists({ username })) {
    return res.status(409).json({ error: 'That username is taken' });
  }
  if (email) {
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      return res.status(400).json({ error: 'Enter a valid email address' });
    }
    if (await User.exists({ email })) {
      return res.status(409).json({ error: 'That email is already in use' });
    }
  }

  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const user = await User.create({
    username,
    email: email || undefined,
    passwordHash,
    avatar: sanitizeAvatar(req.body.avatar)
  });

  const sid = await createSession(user._id);
  const token = signToken(user._id, user.tokenVersion || 0, sid);
  const payload = { token, user: publicUser(user) };
  if (!user.identity && !user.activeKey) {
    payload.bootstrapToken = await issueBootstrapToken(user._id);
  }
  res.status(201).json(payload);
}

export function validateUsername(username) {
  if (!USERNAME_RE.test(username)) {
    return 'Usernames are 3–24 characters: letters, numbers, _ or -';
  }
  return null;
}

export async function login(req, res) {
  const username = typeof req.body.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  const user = await User.findOne({ username });
  const hash = user?.passwordHash || DUMMY_HASH;
  const ok = await bcrypt.compare(password, hash);
  if (!user || !user.passwordHash || !ok) {
    return res.status(401).json({ error: 'Wrong username or password' });
  }

  const sid = await createSession(user._id);
  const token = signToken(user._id, user.tokenVersion || 0, sid);
  const payload = { token, user: publicUser(user) };
  if (!user.identity && !user.activeKey) {
    payload.bootstrapToken = await issueBootstrapToken(user._id);
  }
  res.json(payload);
}

export async function me(req, res) {
  res.json({ user: publicUser(req.user) });
}

const SETTINGS_KEYS = ['readReceipts', 'typingIndicators'];

export async function updateSettings(req, res) {
  const body = req.body;
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return res.status(400).json({ error: 'Settings must be an object' });
  }
  const keys = Object.keys(body);
  if (keys.length === 0) {
    return res.status(400).json({ error: 'Provide at least one setting' });
  }
  const patch = {};
  for (const key of keys) {
    if (!SETTINGS_KEYS.includes(key)) {
      return res.status(400).json({ error: `Unknown setting "${key}"` });
    }
    if (typeof body[key] !== 'boolean') {
      return res.status(400).json({ error: `${key} must be a boolean` });
    }
    patch[`settings.${key}`] = body[key];
  }

  const user = await User.findByIdAndUpdate(req.userId, { $set: patch }, { new: true }).lean();
  res.json({ settings: userSettings(user) });
}

export async function storeKey(_req, res) {
  // `activeKey` no longer rotates; public keys are managed per device (D14).
  res.status(410).json({ error: 'Public keys are now managed per device' });
}

export async function googleLogin(req, res) {
  const token = req.body?.credential || req.body?.idToken;

  let verified;
  try {
    verified = await verifyGoogleCredential(token);
  } catch (err) {
    if (err instanceof GoogleAuthError) return res.status(err.status).json({ error: err.message });
    throw err;
  }
  const { email, googleId } = verified;

  let user = await User.findOne({ googleId });
  if (!user) {
    if (email && (await User.exists({ email }))) {
      return res
        .status(409)
        .json({ error: 'That email is already registered. Sign in with your password.' });
    }
    const username = email
      ? email.split('@')[0].replace(/[^a-z0-9_-]/g, '').slice(0, 24) || 'user'
      : `user${googleId.slice(0, 8)}`;
    const base = username;
    let candidate = base;
    let n = 1;
    while (await User.exists({ username: candidate })) candidate = `${base}${n++}`;
    user = await User.create({ username: candidate, email: email || undefined, googleId });
    await User.updateOne(
      { _id: user._id },
      { $set: { googleId, email: email || undefined } }
    );
  }

  const sid = await createSession(user._id);
  const jwt = signToken(user._id, user.tokenVersion || 0, sid);
  const payload = { token: jwt, user: publicUser(user) };
  if (!user.identity && !user.activeKey) {
    payload.bootstrapToken = await issueBootstrapToken(user._id);
  }
  res.json(payload);
}

export async function logout(req, res) {
  const io = req.app.get('io');
  if (req.sessionId) {
    await revokeSession(req.sessionId, req.userId);
    await disconnectSessionSockets(io, req.sessionId);
    return res.json({ ok: true });
  }
  // Tokens minted before per-device sessions: fall back to the old
  // account-wide invalidation.
  await User.updateOne({ _id: req.userId }, { $inc: { tokenVersion: 1 } });
  io?.in(`user:${req.userId}`).disconnectSockets(true);
  await disconnectUserSockets(io, req.userId);
  res.json({ ok: true });
}

export async function changePassword(req, res) {
  const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
  if (newPassword.length < 8 || newPassword.length > 72) {
    return res.status(400).json({ error: 'Password must be 8–72 characters' });
  }
  if (!req.user.passwordHash) {
    return res.status(400).json({ error: 'This account uses Google sign-in' });
  }
  if (!(await bcrypt.compare(currentPassword, req.user.passwordHash))) {
    return res.status(401).json({ error: 'Current password is incorrect' });
  }

  const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
  const tokenVersion = (req.user.tokenVersion || 0) + 1;
  const deviceId = req.session?.deviceId ?? null;
  await User.updateOne({ _id: req.userId }, { $set: { passwordHash }, $inc: { tokenVersion: 1 } });
  await revokeUserSessions(req.userId);
  const sid = await createSession(req.userId, deviceId);
  const io = req.app.get('io');
  io?.in(`user:${req.userId}`).disconnectSockets(true);
  await disconnectUserSockets(io, req.userId);
  res.json({ token: signToken(req.userId, tokenVersion, sid) });
}
