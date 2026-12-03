import { useEffect, useRef, useState } from 'react';
import Avatar from '../components/Avatar.jsx';
import Icon from '../components/Icon.jsx';
import { api } from '../lib/api.js';
import { forgetInvite } from '../lib/invite.js';
import { useAuth } from '../context/AuthContext.jsx';
import { useChat } from '../context/ChatContext.jsx';

const HEADINGS = {
  ok: 'invited you.',
  connected: 'Already connected.',
  self: 'This is your own invite.',
  invalid: 'This invite is no longer valid.',
  error: "Couldn't open the invitation."
};

const BODIES = {
  ok: 'Accept to open a private conversation. Messages are end-to-end encrypted — the server never sees them.',
  connected: 'already have a conversation. Nothing was used from this invite.',
  self: 'Send the link to the person you want to talk to. It can be used once.',
  invalid:
    'It may have expired, already been used, or been revoked. Ask the person who invited you for a new link.',
  error: 'Check your connection and try again.'
};

function formatExpiry(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export default function InviteScreen({ token, onDone }) {
  const { user, logout } = useAuth();
  const { openPeer, refreshConversations } = useChat();
  const [status, setStatus] = useState('loading');
  const [inviter, setInviter] = useState(null);
  const [expiresAt, setExpiresAt] = useState(null);
  const [attempt, setAttempt] = useState(0);
  const [accepting, setAccepting] = useState(false);
  const [acceptError, setAcceptError] = useState(false);
  const headingRef = useRef(null);

  useEffect(() => {
    let cancelled = false;
    setStatus('loading');
    setAcceptError(false);

    api
      .previewInvite(token)
      .then((data) => {
        if (cancelled) return;
        setInviter(data?.inviter ?? null);
        setExpiresAt(data?.expiresAt ?? null);
        setStatus(['ok', 'connected', 'self'].includes(data?.state) ? data.state : 'invalid');
      })
      .catch((err) => {
        if (cancelled) return;
        setStatus(err?.status === 410 ? 'invalid' : 'error');
      });

    return () => {
      cancelled = true;
    };
  }, [token, attempt]);

  useEffect(() => {
    if (status !== 'loading') headingRef.current?.focus();
  }, [status]);

  function finish() {
    forgetInvite();
    onDone();
  }

  async function accept() {
    if (accepting) return;
    setAccepting(true);
    setAcceptError(false);
    try {
      const { peer } = await api.acceptInvite(token);
      forgetInvite();
      await refreshConversations();
      await openPeer(peer.id);
      onDone();
    } catch (err) {
      if (err?.status === 400 || err?.status === 410) {
        setStatus('invalid');
      } else {
        setAcceptError(true);
      }
    } finally {
      setAccepting(false);
    }
  }

  async function openConversation() {
    if (inviter?.id) await openPeer(inviter.id);
    finish();
  }

  const username = inviter?.username ?? 'someone';
  const heading =
    status === 'ok' ? `${username} ${HEADINGS.ok}` : HEADINGS[status] ?? HEADINGS.error;
  const body =
    status === 'ok'
      ? BODIES.ok
      : status === 'connected'
        ? `You and ${username} ${BODIES.connected}`
        : BODIES[status] ?? BODIES.error;

  function primaryAction() {
    if (status === 'ok') {
      return (
        <button
          type="button"
          className="invite-accept h-11 w-full rounded-[9px] bg-brand font-semibold text-primary-foreground transition-colors hover:bg-[var(--accent-hover)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand disabled:opacity-60"
          onClick={accept}
          disabled={accepting}
        >
          {accepting ? 'Accepting…' : 'Accept invite'}
        </button>
      );
    }
    if (status === 'connected') {
      return (
        <button
          type="button"
          className="h-11 w-full rounded-[9px] bg-brand font-semibold text-primary-foreground transition-colors hover:bg-[var(--accent-hover)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
          onClick={openConversation}
        >
          Open conversation
        </button>
      );
    }
    if (status === 'self' || status === 'invalid') {
      return (
        <button
          type="button"
          className="h-11 w-full rounded-[9px] bg-brand font-semibold text-primary-foreground transition-colors hover:bg-[var(--accent-hover)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
          onClick={finish}
        >
          Go to conversations
        </button>
      );
    }
    return (
      <button
        type="button"
        className="invite-retry h-11 w-full rounded-[9px] bg-brand font-semibold text-primary-foreground transition-colors hover:bg-[var(--accent-hover)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
        onClick={() => setAttempt((n) => n + 1)}
      >
        Try again
      </button>
    );
  }

  return (
    <main className="grain flex min-h-[100dvh] items-center justify-center bg-bg px-5 py-10 text-ink sm:px-8 lg:px-14 lg:py-16">
      <section className="invite-card w-full max-w-[420px] rounded-[14px] border border-line bg-surface-raised p-6 shadow-card sm:p-8">
        <div className="flex items-center gap-3">
          <span
            className="flex h-10 w-10 items-center justify-center rounded-[14px] bg-brand text-primary-foreground"
            aria-hidden="true"
          >
            <Icon name="lock" size={20} />
          </span>
          <p className="font-serif text-2xl font-semibold tracking-[-0.015em] text-ink">Cipher</p>
        </div>

        {status === 'loading' ? (
          <p role="status" className="mt-10 text-[14px] leading-[1.5] text-ink-muted">
            Opening the invitation…
          </p>
        ) : (
          <div className="mt-8">
            {status === 'ok' && inviter ? (
              <Avatar
                name={inviter.username}
                src={inviter.avatar}
                size={44}
                className="invite-avatar mb-4"
              />
            ) : null}

            <h1
              id="invite-heading"
              ref={headingRef}
              tabIndex={-1}
              className="invite-inviter font-serif text-[28px] leading-[1.15] font-semibold tracking-[-0.02em] text-ink focus:outline-none sm:text-[30px]"
            >
              {heading}
            </h1>
            <p
              role={status === 'error' ? 'alert' : undefined}
              className={`mt-3 text-[14px] leading-[1.55] text-ink-muted ${
                status === 'error' ? 'invite-error' : ''
              }`}
            >
              {body}
            </p>

            {status === 'ok' ? (
              <p className="mt-4 text-[12px] leading-[1.5] text-ink-faint">
                Single use
                {formatExpiry(expiresAt) ? ` · expires ${formatExpiry(expiresAt)}` : ''}
              </p>
            ) : null}

            {acceptError ? (
              <div className="mt-4">
                <p className="invite-error text-[13px] leading-[1.45] text-danger" role="alert">
                  Check your connection and try again.
                </p>
                <button
                  type="button"
                  className="invite-retry mt-2 text-[13px] font-semibold text-brand underline underline-offset-[3px] hover:text-[var(--accent-hover)] disabled:opacity-60"
                  onClick={accept}
                  disabled={accepting}
                >
                  Try again
                </button>
              </div>
            ) : null}

            <div className="mt-8 grid gap-3">
              {primaryAction()}
              {status === 'ok' ? (
                <button
                  type="button"
                  className="invite-decline h-11 w-full rounded-[9px] border border-line bg-bg font-semibold text-ink transition-colors hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
                  onClick={finish}
                >
                  Not now
                </button>
              ) : null}
            </div>

            <p className="invite-account mt-6 border-t border-line pt-4 text-[12.5px] leading-[1.5] text-ink-faint">
              {user?.username ? (
                <>
                  Signed in as {user.username} <span aria-hidden="true">·</span>{' '}
                </>
              ) : null}
              <button
                type="button"
                className="font-semibold text-brand underline underline-offset-[3px] hover:text-[var(--accent-hover)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
                onClick={logout}
              >
                Sign out
              </button>
            </p>
          </div>
        )}
      </section>
    </main>
  );
}
