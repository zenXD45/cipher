import './lib/sentry.js';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import * as Sentry from '@sentry/react';
import App from './App.jsx';
import { initTheme } from './lib/theme.js';
import { captureInvite, getStoredInvite } from './lib/invite.js';
import { registerPushWorker } from './lib/push.js';
import './index.css';

function CrashFallback() {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center gap-3 bg-bg px-6 text-center text-ink">
      <h1 className="font-serif text-[22px] font-semibold">Something went wrong</h1>
      <p className="max-w-[360px] text-[14px] leading-relaxed text-ink-muted">
        The error was reported. Reload to continue; your messages stay encrypted in this browser.
      </p>
      <button
        type="button"
        onClick={() => window.location.reload()}
        className="h-10 rounded-[9px] bg-brand px-4 text-primary-foreground"
      >
        Reload
      </button>
    </div>
  );
}

initTheme();
registerPushWorker();

const initialInvite = captureInvite() ?? getStoredInvite();

createRoot(document.getElementById('root'), {
  onUncaughtError: Sentry.reactErrorHandler(),
  onCaughtError: Sentry.reactErrorHandler(),
  onRecoverableError: Sentry.reactErrorHandler()
}).render(
  <StrictMode>
    <Sentry.ErrorBoundary fallback={<CrashFallback />}>
      <App initialInvite={initialInvite} />
    </Sentry.ErrorBoundary>
  </StrictMode>
);
