import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { rateLimit } from 'express-rate-limit';
import config from './config/index.js';
import { requireAuth, optionalAuth } from './middleware/auth.js';
import { requireDeviceSignature, requireDeviceSignatureIfIdentity } from './middleware/deviceAuth.js';
import * as auth from './controllers/auth.controller.js';
import * as users from './controllers/users.controller.js';
import * as messages from './controllers/messages.controller.js';
import * as invites from './controllers/invites.controller.js';
import * as push from './controllers/push.controller.js';
import * as devices from './controllers/devices.controller.js';
import * as verifications from './controllers/verifications.controller.js';
import { handleSentryTunnel } from './instrument.js';

const staticDir = path.join(config.root, '..', 'frontend', 'dist');

export function createApp(overrides = {}) {
  const cfg = { ...config, ...overrides };
  const app = express();
  app.disable('x-powered-by');
  if (cfg.isProduction) app.set('trust proxy', 1);

  const cspDirectives = {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'"],
    fontSrc: ["'self'"],
    imgSrc: ["'self'", 'data:', 'https:'],
    connectSrc: [
      "'self'",
      'ws:',
      'wss:',
      'https://*.ingest.sentry.io',
      'https://*.ingest.us.sentry.io'
    ],
    workerSrc: ["'self'"],
    objectSrc: ["'none'"],
    baseUri: ["'self'"],
    formAction: ["'self'"],
    frameAncestors: ["'none'"]
  };
  app.use(
    helmet({
      contentSecurityPolicy: { directives: cspDirectives },
      xFrameOptions: { action: 'deny' }
    })
  );

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin || origin === cfg.frontendUrl) return callback(null, true);
        return callback(null, false);
      },
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: [
        'Content-Type',
        'Authorization',
        'sentry-trace',
        'baggage',
        'X-Cipher-Device',
        'X-Cipher-Timestamp',
        'X-Cipher-Nonce',
        'X-Cipher-Signature'
      ]
    })
  );

  const apiLimiter = rateLimit({
    windowMs: 60_000,
    limit: 300,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const authLimiter = rateLimit({
    windowMs: 15 * 60_000,
    limit: cfg.testRatelimit ? 6 : 20,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  app.use('/api/', apiLimiter);
  app.use('/api/auth', authLimiter);

  const inviteCreateLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 10,
    keyGenerator: (req) => req.userId,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const invitePreviewLimiter = rateLimit({
    windowMs: 60_000,
    limit: cfg.testRatelimit ? 2 : 60,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const inviteAcceptLimiter = rateLimit({
    windowMs: 15 * 60_000,
    limit: cfg.testRatelimit ? 2 : 30,
    keyGenerator: (req) => req.userId,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const pushLimiter = rateLimit({
    windowMs: 60_000,
    limit: cfg.testRatelimit ? 3 : 30,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const sentryTunnelLimiter = rateLimit({
    windowMs: 60_000,
    limit: cfg.testRatelimit ? 2 : 30,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });

  const deviceRegisterLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 20,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const identityChallengeLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 10,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const identityBootstrapLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 10,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const identityResetLimiter = rateLimit({
    windowMs: 24 * 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 3,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const accountDeleteLimiter = rateLimit({
    windowMs: 24 * 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 3,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const deviceRenameLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 60,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const pairStartLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 10,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const pairFetchLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 20,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const certifyLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 10,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const revokeLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 10,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  const verificationLimiter = rateLimit({
    windowMs: 60 * 60_000,
    limit: cfg.testRatelimit ? 2 : 60,
    keyGenerator: (req) => String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: () => cfg.isTest && !cfg.testRatelimit
  });
  // Signed thread reads: 60/minute/device once the account has identity.
  const signedThreadLimiter = rateLimit({
    windowMs: 60_000,
    limit: cfg.testRatelimit ? 2 : 60,
    keyGenerator: (req) => req.get('X-Cipher-Device') || String(req.userId),
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skip: (req) => !req.user?.identity || (cfg.isTest && !cfg.testRatelimit)
  });

  app.use('/api/invites', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('X-Robots-Tag', 'noindex, nofollow');
    next();
  });
  // Device, identity and verification reads are per-session and must never be
  // served from a shared cache.
  for (const prefix of ['/api/devices', '/api/identity', '/api/verifications']) {
    app.use(prefix, (_req, res, next) => {
      res.set('Cache-Control', 'no-store');
      next();
    });
  }

  app.use('/api/invites', (req, res, next) => {
    const length = Number(req.headers['content-length']);
    if (Number.isFinite(length) && length > 2048) {
      return res.status(413).json({ error: 'Payload too large' });
    }
    next();
  });

  app.use('/api/invites', express.json({ limit: '2kb', type: ['application/json'] }));
  app.use('/api/invites', express.urlencoded({ limit: '2kb', extended: false }));

  app.use('/api/devices', (req, res, next) => {
    const length = Number(req.headers['content-length']);
    if (Number.isFinite(length) && length > 4096) {
      return res.status(413).json({ error: 'Payload too large' });
    }
    next();
  });
  app.use(
    '/api/devices',
    express.json({
      limit: '4kb',
      type: ['application/json'],
      verify: (req, _res, buf) => {
        req.rawBody = buf;
      }
    })
  );
  app.use('/api/identity', (req, res, next) => {
    const length = Number(req.headers['content-length']);
    if (Number.isFinite(length) && length > 12 * 1024) {
      return res.status(413).json({ error: 'Payload too large' });
    }
    next();
  });
  app.use('/api/identity', express.json({ limit: '12kb', type: ['application/json'] }));
  app.use('/api/verifications', (req, res, next) => {
    const length = Number(req.headers['content-length']);
    if (Number.isFinite(length) && length > 2048) {
      return res.status(413).json({ error: 'Payload too large' });
    }
    next();
  });
  app.use(
    '/api/verifications',
    express.json({
      limit: '2kb',
      type: ['application/json'],
      verify: (req, _res, buf) => {
        req.rawBody = buf;
      }
    })
  );

  app.use('/api/messages', (req, res, next) => {
    const length = Number(req.headers['content-length']);
    if (Number.isFinite(length) && length > 96 * 1024) {
      return res.status(413).json({ error: 'Payload too large' });
    }
    next();
  });
  app.use(
    '/api/messages',
    express.json({
      limit: '96kb',
      type: ['application/json'],
      verify: (req, _res, buf) => {
        req.rawBody = buf;
      }
    })
  );

  // Raw envelope forwarder; must be registered before the JSON body parsers.
  app.post('/api/sentry-tunnel', sentryTunnelLimiter, handleSentryTunnel);

  app.use(
    express.json({
      limit: cfg.bodyLimitBytes,
      type: ['application/json'],
      verify: (req, _res, buf) => {
        req.rawBody = buf;
      }
    })
  );
  app.use(express.urlencoded({ extended: false }));

  app.get('/health', (_req, res) =>
    res.json({ ok: true, uptime: process.uptime(), version: 'cipher/1.0.0' })
  );

  const api = express.Router();
  api.post('/auth/signup', auth.signup);
  api.post('/auth/login', auth.login);
  api.post('/auth/google', auth.googleLogin);

  api.get('/auth/me', requireAuth, auth.me);
  api.put('/auth/settings', requireAuth, auth.updateSettings);
  api.put('/auth/keys', requireAuth, auth.storeKey);
  api.post('/auth/logout', requireAuth, auth.logout);
  api.put('/auth/password', requireAuth, auth.changePassword);

  api.get('/users/blocked', requireAuth, users.listBlocked);
  api.get('/users/:id', requireAuth, users.getUser);
  api.post('/users/:id/block', requireAuth, users.blockUser);
  api.delete('/users/:id/block', requireAuth, users.unblockUser);
  api.post('/users/:id/remove', requireAuth, users.removeConnection);
  api.patch('/account', requireAuth, users.updateAccount);
  api.delete('/account', requireAuth, accountDeleteLimiter, users.deleteAccount);

  api.post('/invites', requireAuth, inviteCreateLimiter, invites.createInvite);
  api.post('/invites/preview', invitePreviewLimiter, optionalAuth, invites.previewInvite);
  api.post('/invites/accept', requireAuth, inviteAcceptLimiter, invites.acceptInvite);
  api.get('/invites', requireAuth, invites.listInvites);
  api.delete('/invites/:id', requireAuth, invites.revokeInvite);

  api.get('/conversations', requireAuth, messages.listConversations);
  api.put(
    '/conversations/:peerId/disappearing',
    requireAuth,
    requireDeviceSignatureIfIdentity(),
    messages.setDisappearing
  );
  api.get(
    '/messages/:userId',
    requireAuth,
    requireDeviceSignatureIfIdentity(),
    signedThreadLimiter,
    messages.getThread
  );
  api.post('/messages/:userId', requireAuth, messages.send);
  api.post('/messages/:id/read', requireAuth, messages.markRead);
  api.delete(
    '/messages/:id',
    requireAuth,
    requireDeviceSignatureIfIdentity(),
    messages.deleteMessage
  );

  api.get('/push/public-key', requireAuth, push.getPublicKey);
  api.post(
    '/push/subscribe',
    requireAuth,
    pushLimiter,
    requireDeviceSignatureIfIdentity(),
    push.subscribe
  );
  api.delete('/push/subscribe', requireAuth, pushLimiter, push.unsubscribe);

  api.post('/devices', requireAuth, deviceRegisterLimiter, devices.registerDevice);
  api.get('/devices', requireAuth, devices.listDevices);
  api.patch(
    '/devices/:id',
    requireAuth,
    deviceRenameLimiter,
    (req, res, next) => {
      const length = Number(req.headers['content-length']);
      if (Number.isFinite(length) && length > 2048) {
        return res.status(413).json({ error: 'Payload too large' });
      }
      next();
    },
    requireDeviceSignature({ allow: ['pending', 'certified'], mustMatchParam: 'id' }),
    devices.renameDevice
  );
  api.post(
    '/devices/:id/pair',
    requireAuth,
    pairStartLimiter,
    requireDeviceSignature({ allow: ['certified'] }),
    devices.startPairing
  );
  api.get('/devices/:id/pair', requireAuth, pairFetchLimiter, devices.getPairing);
  api.post(
    '/devices/:id/pair/join',
    requireAuth,
    pairFetchLimiter,
    requireDeviceSignature({ allow: ['pending'], mustMatchParam: 'id' }),
    devices.joinPairing
  );
  api.post(
    '/devices/:id/certify',
    requireAuth,
    certifyLimiter,
    requireDeviceSignature({ allow: ['certified'] }),
    devices.certifyDevice
  );
  api.delete(
    '/devices/:id',
    requireAuth,
    revokeLimiter,
    requireDeviceSignature({ allow: ['certified'] }),
    devices.revokeDevice
  );
  api.post('/identity/challenge', requireAuth, identityChallengeLimiter, devices.createBootstrapChallenge);
  api.post('/identity/reauth-challenge', requireAuth, identityChallengeLimiter, devices.createReauthChallenge);
  api.post('/identity/bootstrap', requireAuth, identityBootstrapLimiter, devices.bootstrapIdentity);
  api.post('/identity/reset', requireAuth, identityResetLimiter, devices.resetIdentity);
  api.get('/verifications', requireAuth, verifications.listVerifications);
  api.put(
    '/verifications/:peerId',
    requireAuth,
    verificationLimiter,
    requireDeviceSignature({ allow: ['certified'] }),
    verifications.putVerification
  );

  app.use('/api', api);

  app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found' }));

  if (fs.existsSync(staticDir)) {
    app.use(express.static(staticDir, { index: 'index.html', maxAge: '1h' }));
    app.use((req, res, next) => {
      if (req.method !== 'GET') return next();
      res.sendFile(path.join(staticDir, 'index.html'));
    });
  }

  app.use((err, _req, res, _next) => {
    const status =
      err.type === 'entity.too.large'
        ? 413
        : Number.isInteger(err.status) && err.status >= 400 && err.status <= 499
          ? err.status
          : 500;
    const message =
      status === 413
        ? 'Payload too large'
        : status < 500
          ? err.message || 'Bad request'
          : cfg.isProduction
            ? 'Something went wrong'
            : err.message;
    if (status >= 500 && !cfg.isTest) console.error(err);
    res.status(status).json({ error: message });
  });

  return app;
}