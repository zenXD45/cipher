// env is absent under `node --test`, where api.js is imported directly.
const env = import.meta.env || {};
const raw = String(env.VITE_API_URL || '').trim();

export const API_BASE = raw || (env.DEV ? 'http://localhost:5001' : '');
export const IS_DEV = Boolean(env.DEV);
export const GOOGLE_CLIENT_ID = String(env.VITE_GOOGLE_CLIENT_ID || '').trim();