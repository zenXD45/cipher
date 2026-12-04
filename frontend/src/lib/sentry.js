import * as Sentry from '@sentry/react';
import { API_BASE } from './config.js';

const dsn = String(import.meta.env.VITE_SENTRY_DSN || '').trim();
const enabled = Boolean(dsn);

// Keep Sentry to diagnostics only: no DOM replay, request bodies, headers,
// cookies, query strings, user identity, or stack-frame locals (which can hold
// decrypted text or key material).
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
    environment: import.meta.env.VITE_SENTRY_ENVIRONMENT || import.meta.env.MODE,
    release: import.meta.env.VITE_SENTRY_RELEASE || undefined,
    integrations: [Sentry.browserTracingIntegration()],
    tracesSampleRate: Number(import.meta.env.VITE_SENTRY_TRACES_SAMPLE_RATE ?? 0.1),
    traceLifecycle: 'static',
    tracePropagationTargets: ['localhost', /^\//, ...(API_BASE ? [API_BASE] : [])],
    // Same-origin-to-our-API tunnel; ad blockers drop direct Sentry ingest.
    tunnel: API_BASE ? `${API_BASE}/api/sentry-tunnel` : '/api/sentry-tunnel',
    transportOptions: { fetchOptions: { credentials: 'omit' } },
    enableLogs: true,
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
    ignoreErrors: [/ResizeObserver loop/i, /^Script error\.?$/],
    denyUrls: [/^chrome-extension:\/\//, /^moz-extension:\/\//],
    beforeSend: scrubSentryEvent,
    beforeSendTransaction: scrubSentryEvent
  });
}

export const sentryEnabled = enabled;
