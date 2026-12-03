import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { User } from '../models/User.js';
import { signToken } from '../utils/token.js';
import { profilePeers } from './users.controller.js';
import config from '../config/index.js';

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
    hasKey: Boolean(user.activeKey),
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

  const token = signToken(user._id, user.tokenVersion || 0);
  res.status(201).json({ token, user: publicUser(user) });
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

  const token = signToken(user._id, user.tokenVersion || 0);
  res.json({ token, user: publicUser(user) });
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

export async function storeKey(req, res) {
  const spki = req.body?.spki;
  if (typeof spki !== 'string' || !/^[\w+/]+={0,2}$/.test(spki)) {
    return res.status(400).json({ error: 'A public key in base64 DER (SPKI) is required' });
  }
  let der;
  try {
    der = Buffer.from(spki, 'base64');
  } catch {
    return res.status(400).json({ error: 'Public key is not valid base64' });
  }
  if (der.length === 0 || der.length > 2048) {
    return res.status(400).json({ error: 'Public key has an invalid length' });
  }
  const fingerprint = crypto.createHash('sha256').update(der).digest('hex');
  if (fingerprint.length !== 64) return res.status(500).json({ error: 'Could not fingerprint key' });

  const changed = req.user.activeKey?.fingerprint !== fingerprint;
  await User.updateOne(
    { _id: req.userId },
    { $set: { activeKey: { spki, fingerprint, updatedAt: new Date() } } }
  );

  // Peers only need to hear about an actual rotation. Re-uploads happen on every sign-in.
  const io = req.app.get('io');
  if (changed && io) {
    const peers = await profilePeers(req.userId);
    const payload = {
      id: req.userId,
      username: req.user.username,
      avatar: req.user.avatar || '',
      publicKey: { spki, fingerprint }
    };
    for (const peerId of peers) io.to(`user:${peerId}`).emit('profile:update', payload);
  }

  res.status(201).json({ fingerprint });
}

export async function googleLogin(req, res) {
  if (!config.googleClientId || !config.googleClientSecret) {
    return res.status(501).json({ error: 'Google sign-in is not configured on this server' });
  }
  const token = req.body?.credential || req.body?.idToken;
  if (!token) return res.status(400).json({ error: 'Google credential is required' });

  let profile;
  try {
    const response = await fetch('https://oauth2.googleapis.com/tokeninfo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ id_token: token })
    });
    if (!response.ok) return res.status(401).json({ error: 'Google rejected the credential' });
    profile = await response.json();
  } catch {
    return res.status(502).json({ error: 'Could not reach Google' });
  }

  if (profile.aud !== config.googleClientId) {
    return res.status(401).json({ error: 'Credential is for a different application' });
  }
  if (profile.email_verified !== true && profile.email_verified !== 'true') {
    return res.status(401).json({ error: 'Google account email is not verified' });
  }
  if (profile.iss && profile.iss !== 'accounts.google.com' && profile.iss !== 'https://accounts.google.com') {
    return res.status(401).json({ error: 'Credential was not issued by Google' });
  }
  const email = String(profile.email || '').toLowerCase();
  const googleId = String(profile.sub);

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

  const jwt = signToken(user._id, user.tokenVersion || 0);
  res.json({ token: jwt, user: publicUser(user) });
}

export async function logout(req, res) {
  await User.updateOne({ _id: req.userId }, { $inc: { tokenVersion: 1 } });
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
  await User.updateOne({ _id: req.userId }, { $set: { passwordHash }, $inc: { tokenVersion: 1 } });
  res.json({ token: signToken(req.userId, tokenVersion) });
}
