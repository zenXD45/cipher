import { useState } from 'react';
import Icon from './Icon.jsx';
import { Button } from './ui/button.jsx';
import ResetIdentityDialog from './ResetIdentityDialog.jsx';
import { useAuth } from '../context/AuthContext.jsx';

const COPY = {
  revoked: {
    title: 'This device was removed',
    body: 'Access from this browser was removed from your account. Sign in again, or reset the account identity to keep using this browser.',
    warning:
      'Resetting replaces your identity and device keys. Contacts must re-verify your safety number, and this browser will not read old messages.'
  },
  'lost-key': {
    title: 'This browser cannot unlock this account',
    body: 'This account was set up on a browser that holds its key. Sign in from that browser and migrate it first, or reset the account identity to continue here.',
    warning:
      'Resetting creates a brand-new identity and device keys on this browser. Contacts must re-verify your safety number, and old messages stay only on the devices that already have them.'
  }
};

// Shown instead of the chat when this device has no usable access: revoked by
// another device, or a legacy account whose original key this browser lacks.
export default function DeviceBlocked({ reason = 'revoked' }) {
  const { logout } = useAuth();
  const [resetOpen, setResetOpen] = useState(false);
  const copy = COPY[reason] ?? COPY.revoked;

  return (
    <main className="grain flex min-h-[100dvh] items-center justify-center bg-bg px-5 py-12 text-ink">
      <section
        className="device-blocked w-full max-w-[440px] rounded-[14px] border border-line bg-surface px-6 py-8 shadow-card"
        aria-labelledby="device-blocked-title"
      >
        <span
          className="flex h-10 w-10 items-center justify-center rounded-[14px] bg-danger-soft text-danger"
          aria-hidden="true"
        >
          <Icon name="lock" size={20} />
        </span>

        <h1
          id="device-blocked-title"
          className="mt-5 font-serif text-[26px] leading-[1.15] font-semibold tracking-[-0.02em]"
        >
          {copy.title}
        </h1>
        <p className="mt-2 text-[14px] leading-[1.55] text-ink-muted">{copy.body}</p>

        <p className="mt-5 rounded-[9px] border border-danger-soft px-3 py-2.5 text-[12.5px] leading-relaxed text-danger">
          {copy.warning}
        </p>

        <div className="mt-6 flex flex-wrap items-center gap-3">
          <Button type="button" variant="outline" onClick={logout}>
            Sign in again
          </Button>
          <Button
            type="button"
            variant="ghost"
            className="text-danger hover:bg-transparent hover:text-danger"
            onClick={() => setResetOpen(true)}
          >
            Reset identity
          </Button>
        </div>
      </section>

      {resetOpen ? <ResetIdentityDialog onClose={() => setResetOpen(false)} /> : null}
    </main>
  );
}
