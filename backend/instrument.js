import * as Sentry from '@sentry/node';

const dsn = process.env.SENTRY_DSN?.trim();
const enabled = Boolean(dsn) && process.env.NODE_ENV !== 'test';

// Never send request bodies, headers, cookies, query strings, user data, or
// stack-frame locals: they can contain ciphertext metadata, tokens, or keys.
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
