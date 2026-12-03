import { useState } from 'react';
import Icon from '../components/Icon.jsx';
import { Button } from '../components/ui/button.jsx';
import { Input } from '../components/ui/input.jsx';
import { useAuth } from '../context/AuthContext.jsx';

export default function Signup({ onSwitch, invite }) {
  const { signup, authError } = useAuth();
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [avatar, setAvatar] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function onSubmit(event) {
    event.preventDefault();
    if (busy) return;
    setError('');
    setBusy(true);
    try {
      await signup({ username, password, email, avatar });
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
            New correspondence
          </p>
          <p className="mt-4 max-w-[13ch] font-serif text-[34px] leading-[1.12] font-semibold tracking-[-0.02em] text-ink xl:text-[38px]">
            Begin a private correspondence.
          </p>
          <p className="mt-6 max-w-[38ch] text-[14.5px] leading-[1.55] text-ink-muted">
            Signed, sealed, delivered. Your key is generated on this device the moment your account
            exists.
          </p>
        </div>

        <p className="max-w-[42ch] text-[12.5px] leading-[1.55] text-ink-faint lg:text-[13px]">
          Your key stays in this browser, under your account.{' '}
          <strong className="font-semibold text-ink-muted">Nothing recoverable is sent to the server.</strong>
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
              <span className="mt-1 block">Create an account to accept. This invite works once.</span>
            </div>
          ) : null}

          <h1
            id="auth-title"
            className="font-serif text-[30px] leading-[1.15] font-semibold tracking-[-0.02em] text-ink"
          >
            Create your account.
          </h1>
          <p className="mt-2 text-[14px] leading-[1.5] text-ink-muted">
            One account, one key, on this device.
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
              <span className="text-xs font-semibold text-ink-muted">Email</span>
              <Input
                name="email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="h-11 rounded-[9px] border-line-control bg-bg px-3 text-ink placeholder:text-ink-faint dark:bg-bg"
              />
            </label>

            <label className="field">
              <span className="text-xs font-semibold text-ink-muted">Password</span>
              <Input
                name="password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="h-11 rounded-[9px] border-line-control bg-bg px-3 text-ink placeholder:text-ink-faint dark:bg-bg"
              />
              <small className="field-hint">8 to 72 characters</small>
            </label>

            <label className="field">
              <span className="text-xs font-semibold text-ink-muted">Avatar URL</span>
              <Input
                name="avatar"
                type="url"
                placeholder="https://…  (optional)"
                value={avatar}
                onChange={(e) => setAvatar(e.target.value)}
                className="h-11 rounded-[9px] border-line-control bg-bg px-3 text-ink placeholder:text-ink-faint dark:bg-bg"
              />
            </label>

            <Button
              type="submit"
              disabled={busy}
              className="mt-1 h-11 w-full rounded-[9px] bg-brand font-semibold text-primary-foreground hover:bg-[var(--accent-hover)]"
            >
              {busy ? 'Creating account…' : 'Sign up'}
            </Button>
          </form>

          <p className="mt-6 text-[13.5px] leading-[1.5] text-ink-muted">
            Already have an account?{' '}
            <button
              type="button"
              onClick={onSwitch}
              className="font-semibold text-brand underline underline-offset-[3px] hover:text-[var(--accent-hover)]"
            >
              Log in
            </button>
          </p>
        </div>
      </section>
    </main>
  );
}
