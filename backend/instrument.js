import * as Sentry from '@sentry/node';

const dsn = process.env.SENTRY_DSN?.trim();
const enabled = Boolean(dsn) && process.env.NODE_ENV !== 'test';

const REDACTED = '[redacted]';
const GENERIC_CRYPTO_ERROR = 'Cryptographic operation failed';
// Keys whose values are key material, proofs, or single-use secrets.
const SENSITIVE_KEY = /(cert|signature|bundle|challenge|spki|secret|password|token|nonce|private)/i;
// A long base64/base64url run is certificate, signature, key, or ciphertext.
const BASE64_RUN = /[A-Za-z0-9+/_-]{64,}={0,2}/g;
// Free text such as "signature: <base64>" in an error message.
const LABELLED_SECRET =
  /((?:certificate|signature|bundle|challenge|spki|secret|token|nonce|private)[a-z]*\s*[:=]\s*)\S+/gi;

function redactText(value) {
  return value.replace(BASE64_RUN, REDACTED).replace(LABELLED_SECRET, `$1${REDACTED}`);
}

// Redact by key name and by content at every level of a Sentry payload branch.
function scrubValue(value, depth = 0) {
  if (typeof value === 'string') return redactText(value);
  if (Array.isArray(value)) return value.map((item) => scrubValue(item, depth + 1));
  if (value && typeof value === 'object' && depth < 12) {
    for (const key of Object.keys(value)) {
      value[key] = SENSITIVE_KEY.test(key) ? REDACTED : scrubValue(value[key], depth + 1);
    }
    return value;
  }
  return depth >= 12 ? REDACTED : value;
}

// Never send request bodies, headers, cookies, query strings, user data,
// certificates/signatures/bundles/challenges, or stack-frame locals: they can
// contain ciphertext metadata, tokens, or keys. A crypto failure's text is
// replaced wholesale, so no key material or signature survives in it.
export function scrubSentryEvent(event) {
  delete event.user;
  if (event.request) {
    delete event.request.data;
    delete event.request.headers;
    delete event.request.cookies;
    delete event.request.query_string;
    if (typeof event.request.url === 'string') {
      event.request.url = event.request.url.split('?')[0];
    }
  }
  for (const exception of event.exception?.values ?? []) {
    for (const frame of exception.stacktrace?.frames ?? []) delete frame.vars;
    if (typeof exception.value === 'string') {
      const redacted = redactText(exception.value);
      if (redacted !== exception.value) exception.value = GENERIC_CRYPTO_ERROR;
    }
  }
  if (typeof event.message === 'string') event.message = redactText(event.message);
  for (const field of ['extra', 'contexts', 'tags', 'breadcrumbs', 'modules']) {
    if (event[field] !== undefined) event[field] = scrubValue(event[field]);
  }
  return event;
}

if (enabled) {
  Sentry.init({
    dsn,
    environment: process.env.SENTRY_ENVIRONMENT || process.env.NODE_ENV || 'development',
    release: process.env.SENTRY_RELEASE || undefined,
    tracesSampleRate: Number(process.env.SENTRY_TRACES_SAMPLE_RATE ?? 0.1),
    traceLifecycle: 'static',
    enableLogs: true,
    integrations: [
      Sentry.serveTunnelIntegration({
        allowedDsns: [process.env.SENTRY_WEB_DSN?.trim()].filter(Boolean),
        intercept: false,
        path: '/api/sentry-tunnel'
      })
    ],
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      graphQL: { document: false, variables: false },
      genAI: { inputs: false, outputs: false },
      mcp: { inputs: false, outputs: false },
      databaseQueryData: false,
      queues: false,
      stackFrameVariables: false,
      frameContextLines: 0
    },
    beforeSend: scrubSentryEvent,
    beforeSendTransaction: scrubSentryEvent
  });
}

export const sentryEnabled = enabled;

// The browser SDK posts envelopes here so ad blockers cannot drop them.
// Closed entirely when Sentry is disabled (including the test suite).
export function handleSentryTunnel(req, res) {
  if (!enabled) return res.status(404).json({ error: 'Not found' });
  return Sentry.handleTunnelRequest(req, res);
}
