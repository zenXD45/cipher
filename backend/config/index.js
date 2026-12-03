import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function readEnv(name, fallback = '') {
  const value = process.env[name];
  return value === undefined || String(value).trim() === '' ? fallback : String(value).trim();
}

const env = readEnv('NODE_ENV', 'development');
const port = Number(readEnv('PORT', '5001'));
const isProduction = env === 'production';
const isTest = env === 'test';
const isDevelopment = !isProduction && !isTest;
const usesDevSecret = env === 'development' || env === 'test';
const jwtTtlDays = Math.min(Math.max(Number.parseInt(readEnv('JWT_TTL_DAYS', '7'), 10) || 7, 1), 30);
const vapidPublicKey = readEnv('VAPID_PUBLIC_KEY');
const vapidPrivateKey = readEnv('VAPID_PRIVATE_KEY');
const vapidSubject = readEnv('VAPID_SUBJECT');

const config = {
  root,
  env,
  isProduction,
  isTest,
  isDevelopment,
  port,
  mongoUrl: readEnv('MONGODB_URL', 'mongodb://127.0.0.1:27017/cipher'),
  frontendUrl: readEnv('FRONTEND_URL', 'http://localhost:5173'),
  jwtSecret: readEnv(
    'JWT_SECRET',
    usesDevSecret ? 'cipher-dev-only-secret-not-for-prod' : ''
  ),
  jwtTtlDays,
  googleClientId: readEnv('GOOGLE_CLIENT_ID'),
  googleClientSecret: readEnv('GOOGLE_CLIENT_SECRET'),
  vapidPublicKey,
  vapidPrivateKey,
  vapidSubject,
  pushEnabled: Boolean(vapidPublicKey && vapidPrivateKey && vapidSubject),
  bodyLimitBytes: 96 * 1024,
  firefoxCspFallback: true
};

if (!config.jwtSecret) {
  throw new Error(`JWT_SECRET is required when NODE_ENV=${env}`);
}
if (config.googleClientId || config.googleClientSecret) {
  if (!config.googleClientId || !config.googleClientSecret) {
    throw new Error('Both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required together');
  }
}

export default config;