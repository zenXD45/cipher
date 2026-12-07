import { useEffect, useRef, useState } from 'react';
import { XIcon } from 'lucide-react';
import { Dialog as DialogPrimitive } from 'radix-ui';
import {
  Dialog,
  DialogClose,
  DialogOverlay,
  DialogPortal,
  DialogTitle
} from './ui/dialog.jsx';
import { Button } from './ui/button.jsx';
import { Input } from './ui/input.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { api } from '../lib/api.js';
import { requestGoogleCredential } from '../lib/google.js';

const inputClass = 'h-11 rounded-[9px] border-line-control bg-bg text-ink dark:bg-bg';

export default function ResetIdentityDialog({ onClose }) {
  const { user, resetIdentity } = useAuth();
  const [password, setPassword] = useState('');
  const [credential, setCredential] = useState('');
  const [googleNonce, setGoogleNonce] = useState('');
  const [googleError, setGoogleError] = useState('');
  const [googleBusy, setGoogleBusy] = useState(false);
  const [confirmUsername, setConfirmUsername] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const confirmRef = useRef(null);
  const google = Boolean(user?.google);

  // Only a Google account needs a re-auth nonce, and only when this dialog is
  // actually open. The credential requested with it is bound to this reset.
  useEffect(() => {
    if (!google) return undefined;
    let active = true;
    api
      .reauthChallenge()
      .then((data) => {
        if (active) setGoogleNonce(data?.nonce || '');
      })
      .catch((err) => {
        if (active) setGoogleError(err.message);
      });
    return () => {
      active = false;
    };
  }, [google]);

  const confirmed = confirmUsername.trim() === (user?.username || '');
  const hasProof = google ? Boolean(credential) : Boolean(password);
  const ready = confirmed && hasProof && !busy;

  async function signInWithGoogle() {
    if (googleBusy || !googleNonce) return;
    setGoogleBusy(true);
    setError('');
    try {
      setCredential(await requestGoogleCredential(googleNonce));
    } catch (err) {
      setError(err.message);
    } finally {
      setGoogleBusy(false);
    }
  }

  async function submit(event) {
    event.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError('');
    try {
      await resetIdentity({
        ...(google ? { googleCredential: credential } : { password })
      });
      onClose();
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogPortal>
        <DialogOverlay className="bg-[rgb(48_40_22_/_0.32)]" />
        <DialogPrimitive.Content
          role="dialog"
          aria-labelledby="reset-title"
          aria-describedby={undefined}
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            confirmRef.current?.focus();
          }}
          className="fixed top-1/2 left-1/2 z-50 flex w-[480px] max-w-[calc(100vw-32px)] max-h-[min(760px,calc(100dvh-32px))] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-[10px] border border-line bg-surface-raised p-0 shadow-modal outline-none duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95"
        >
          <header className="flex shrink-0 items-center justify-between border-b border-line-soft px-6 py-4">
            <DialogTitle
              id="reset-title"
              className="font-serif text-[22px] font-semibold leading-[1.25] tracking-[-0.01em] text-ink"
            >
              Reset identity
            </DialogTitle>
            <DialogClose asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label="Close"
                className="size-8 shrink-0 text-ink-muted hover:text-ink"
              >
                <XIcon className="size-[18px]" />
              </Button>
            </DialogClose>
          </header>

          <form className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-5" onSubmit={submit}>
            <p className="rounded-[9px] border border-danger-soft px-3 py-2.5 text-[12.5px] leading-relaxed text-danger">
              This replaces your identity and device keys with a brand-new set. Contacts must
              re-verify your safety number, and this browser will no longer read old messages.
            </p>

            {google ? (
              <div className="space-y-2">
                {credential ? (
                  <p
                    className="rounded-[9px] border border-accent-line px-3 py-2 text-[12.5px] text-accent-text"
                    role="status"
                  >
                    Google re-authentication is ready. Confirm below to reset.
                  </p>
                ) : (
                  <>
                    <Button
                      type="button"
                      variant="outline"
                      className="google-reauth h-9 rounded-[9px] px-3 text-[12.5px] font-semibold"
                      onClick={signInWithGoogle}
                      disabled={googleBusy || !googleNonce}
                    >
                      {googleBusy ? 'Opening Google…' : 'Continue with Google'}
                    </Button>
                    {googleError ? (
                      <p className="text-[12.5px] text-danger" role="alert">
                        {googleError}
                      </p>
                    ) : null}
                    <p className="text-[11.5px] leading-relaxed text-ink-faint">
                      Sign in with Google again. This requests a credential bound to this reset
                      request, so it cannot be replayed.
                    </p>
                  </>
                )}
              </div>
            ) : (
              <label className="field grid gap-1.5">
                <span className="text-[12px] font-semibold text-ink-muted">Password</span>
                <Input
                  name="resetPassword"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  className={inputClass}
                />
              </label>
            )}

            <label className="field grid gap-1.5">
              <span className="text-[12px] font-semibold text-ink-muted">
                Type <strong className="font-mono text-ink">{user?.username}</strong> to confirm
              </span>
              <Input
                ref={confirmRef}
                name="confirmUsername"
                autoCapitalize="none"
                spellCheck="false"
                value={confirmUsername}
                onChange={(event) => setConfirmUsername(event.target.value)}
                className={inputClass}
              />
            </label>

            {error ? (
              <p className="text-[12.5px] text-danger" role="alert">
                {error}
              </p>
            ) : null}

            <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
              <DialogClose asChild>
                <Button
                  type="button"
                  variant="ghost"
                  className="h-9 rounded-[9px] px-3 text-ink-muted hover:text-ink"
                >
                  Cancel
                </Button>
              </DialogClose>
              <Button
                type="submit"
                disabled={!ready}
                className="reset-confirm h-9 rounded-[9px] bg-danger px-4 font-semibold text-primary-foreground hover:bg-danger/90"
              >
                {busy ? 'Resetting…' : 'Reset identity'}
              </Button>
            </div>
          </form>
        </DialogPrimitive.Content>
      </DialogPortal>
    </Dialog>
  );
}
