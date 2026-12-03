import { useState } from 'react';
import Icon from '../components/Icon.jsx';
import { Button } from '../components/ui/button.jsx';
import { Input } from '../components/ui/input.jsx';
import { useAuth } from '../context/AuthContext.jsx';

export default function Login({ onSwitch, invite }) {
  const { login, authError } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function onSubmit(event) {
    event.preventDefault();
    if (busy) return;
    setError('');
    setBusy(true);
    try {
      await login({ username, password });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="grain min-h-[100dvh] bg-bg text-ink lg:grid lg:grid-cols-2">
      <section className="flex flex-col gap-6 border-b border-line px-5 py-8 sm:px-8 lg:min-h-[100dvh] lg:justify-between lg:gap-10 lg:border-r lg:border-b-0 lg:px-14 lg:py-14">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-[14px] bg-brand text-primary-foreground" aria-hidden="true">
            <Icon name="lock" size={20} />
          </span>
          <p className="font-serif text-2xl font-semibold tracking-[-0.015em] text-ink">Cipher</p>
        </div>

        <div className="hidden lg:block">
          <p className="text-[11px] font-semibold tracking-[0.09em] text-ink-faint uppercase">
            Private correspondence
          </p>
          <p className="mt-4 max-w-[13ch] font-serif text-[34px] leading-[1.12] font-semibold tracking-[-0.02em] text-ink xl:text-[38px]">
            A quiet room for what you&rsquo;d rather not say.
          </p>
          <p className="mt-6 max-w-[38ch] text-[14.5px] leading-[1.55] text-ink-muted">
            End-to-end encrypted chat. Messages are sealed twice — once for you, once for the
            recipient. The server never sees a word.
          </p>
        </div>

        <p className="max-w-[42ch] text-[12.5px] leading-[1.55] text-ink-faint lg:text-[13px]">
          Your decryption key lives in this browser, under your account.{' '}
          <strong className="font-semibold text-ink-muted">No server can recover it — hold your key.</strong>
        </p>
      </section>

      <section className="flex items-center justify-center px-5 py-12 sm:px-8 lg:px-14 lg:py-16" aria-labelledby="auth-title">
        <div className="w-full max-w-[400px]">
          {invite ? (
            <div
              className="invite-banner mb-6 rounded-[9px] border border-line bg-surface-raised px-4 py-3 text-[13px] leading-[1.5] text-ink-muted shadow-card"
              role="note"
            >
              <strong className="block font-semibold text-ink">
                You've been invited to a private conversation.
              </strong>
              <span className="mt-1 block">Sign in to accept. This invite works once.</span>
            </div>
          ) : null}

          <h1
            id="auth-title"
            className="font-serif text-[30px] leading-[1.15] font-semibold tracking-[-0.02em] text-ink"
          >
            Welcome back.
          </h1>
          <p className="mt-2 text-[14px] leading-[1.5] text-ink-muted">
            Sign in to open your conversations.
          </p>

          <form className="mt-8 grid gap-4" onSubmit={onSubmit} noValidate>
            {error || authError ? (
              <p id="auth-error" className="text-[13px] leading-[1.45] text-danger" role="alert" aria-live="polite">
                {error || authError}
              </p>
            ) : null}

            <label className="field">
              <span className="text-xs font-semibold text-ink-muted">Username</span>
              <Input
                name="username"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck="false"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                className="h-11 rounded-[9px] border-line-control bg-bg px-3 text-ink placeholder:text-ink-faint dark:bg-bg"
              />
            </label>

            <label className="field">
              <span className="text-xs font-semibold text-ink-muted">Password</span>
              <Input
                name="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="h-11 rounded-[9px] border-line-control bg-bg px-3 text-ink placeholder:text-ink-faint dark:bg-bg"
              />
            </label>

            <Button
              type="submit"
              disabled={busy}
              className="mt-1 h-11 w-full rounded-[9px] bg-brand font-semibold text-primary-foreground hover:bg-[var(--accent-hover)]"
            >
              {busy ? 'Signing in…' : 'Log in'}
            </Button>
          </form>

          <p className="mt-6 text-[13.5px] leading-[1.5] text-ink-muted">
            No account yet?{' '}
            <button
              type="button"
              onClick={onSwitch}
              className="font-semibold text-brand underline underline-offset-[3px] hover:text-[var(--accent-hover)]"
            >
              Sign up
            </button>
          </p>
        </div>
      </section>
    </main>
  );
}
